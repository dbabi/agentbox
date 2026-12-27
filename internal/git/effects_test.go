package git

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"agentbox/internal/ids"
)

// fakeGitHub is the REST endpoints the service uses, for one repo acme/app.
type fakeGitHub struct {
	mu       sync.Mutex
	comments map[int64][]Item
	prs      []Item
	posts    int
	head     string                              // the head.sha of the pull requests it opens
	fail     func(r *http.Request) (int, string) // a forced reply, or 0
}

func (f *fakeGitHub) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if r.Header.Get("Authorization") != "Bearer tok" {
		w.WriteHeader(401)
		return
	}
	if f.fail != nil {
		if st, body := f.fail(r); st != 0 {
			w.WriteHeader(st)
			w.Write([]byte(body))
			return
		}
	}
	out := func(st int, v any) { w.WriteHeader(st); json.NewEncoder(w).Encode(v) }
	p := r.URL.Path
	switch {
	case r.Method == "GET" && p == "/user":
		out(200, map[string]string{"login": "bot"})
	case r.Method == "GET" && p == "/repos/acme/app":
		out(200, map[string]string{"node_id": "R_1", "visibility": "private"})
	case r.Method == "POST" && p == "/repos/acme/app/pulls":
		var in map[string]string
		json.NewDecoder(r.Body).Decode(&in)
		f.posts++
		it := Item{Number: int64(len(f.prs) + 1), URL: "https://github.com/acme/app/pull/" + strconv.Itoa(len(f.prs)+1), Body: in["body"]}
		it.User.Login, it.Head.SHA = "bot", f.head
		f.prs = append(f.prs, it)
		out(201, it)
	case r.Method == "GET" && p == "/repos/acme/app/pulls":
		out(200, f.prs)
	case strings.HasPrefix(p, "/repos/acme/app/issues/") && strings.HasSuffix(p, "/comments"):
		n, _ := strconv.ParseInt(strings.Split(p, "/")[5], 10, 64)
		if r.Method == "POST" {
			var in map[string]string
			json.NewDecoder(r.Body).Decode(&in)
			f.posts++
			it := Item{ID: int64(1000 + f.posts), URL: fmt.Sprintf("https://github.com/acme/app/issues/%d#c%d", n, f.posts), Body: in["body"]}
			it.User.Login = "bot"
			f.comments[n] = append(f.comments[n], it)
			out(201, it)
			return
		}
		page, _ := strconv.Atoi(r.URL.Query().Get("page"))
		l := f.comments[n]
		from, to := min((page-1)*100, len(l)), min(page*100, len(l))
		out(200, l[from:to])
	default:
		w.WriteHeader(404)
	}
}

func newGitHub(t *testing.T) (*fakeGitHub, *GitHub) {
	f := &fakeGitHub{comments: map[int64][]Item{}}
	srv := httptest.NewServer(f)
	t.Cleanup(srv.Close)
	return f, &GitHub{API: srv.URL, HTTP: srv.Client(), Token: func() (string, error) { return "tok", nil }}
}

func TestGitHubClient(t *testing.T) {
	f, g := newGitHub(t)
	ctx := context.Background()
	info, err := g.Repo(ctx, "acme", "app")
	if err != nil || info.NodeID != "R_1" || info.Visibility != "private" {
		t.Fatalf("repo %+v %v", info, err)
	}
	id := ids.New(ids.Pending)
	pr, err := g.CreatePR(ctx, "acme", "app", "t", "agent/claude/x", "main", "body"+Marker(id))
	if err != nil || pr.Number != 1 {
		t.Fatalf("pr %+v %v", pr, err)
	}
	if it, found, err := g.FindPR(ctx, "acme", "app", "agent/claude/x", "main", id); err != nil || !found || it.Number != 1 {
		t.Fatalf("find pr %+v %v %v", it, found, err)
	}
	// 150 comments: the marked one on page 2; another user's comment with the same marker never matches
	for i := range 150 {
		it := Item{ID: int64(i), Body: "c" + strconv.Itoa(i)}
		it.User.Login = "bot"
		if i == 120 {
			it.Body += Marker(id)
		}
		if i == 10 {
			it.Body, it.User.Login = "forged"+Marker(id), "attacker"
		}
		f.comments[7] = append(f.comments[7], it)
	}
	if it, found, err := g.FindComment(ctx, "acme", "app", 7, time.Now(), id); err != nil || !found || it.ID != 120 {
		t.Fatalf("find comment %+v %v %v", it, found, err)
	}
	if _, found, _ := g.FindComment(ctx, "acme", "app", 7, time.Now(), ids.New(ids.Pending)); found {
		t.Fatal("an unmarked op was found")
	}
	// a page over 8 MiB reads, one item at a time: the marked comment is its last of 100 (F2.31)
	for i := range 100 {
		it := Item{ID: int64(i), Body: strings.Repeat("x", 90<<10)}
		it.User.Login = "bot"
		if i == 99 {
			it.Body += Marker(id)
		}
		f.comments[8] = append(f.comments[8], it)
	}
	if it, found, err := g.FindComment(ctx, "acme", "app", 8, time.Now(), id); err != nil || !found || it.ID != 99 {
		t.Fatalf("find comment on a 9 MiB page: %d %v %v", it.ID, found, err)
	}
	// one item, or a whole reply, over 8 MiB is too large, never cut short; a POST's may have been stored
	f.comments[9] = []Item{{ID: 1, Body: strings.Repeat("x", 9<<20)}}
	f.fail = func(r *http.Request) (int, string) {
		if r.Method == "GET" && strings.HasSuffix(r.URL.Path, "/comments") {
			return 0, ""
		}
		return 200, `{"node_id":"R_1","visibility":"private","body":"` + strings.Repeat("x", 9<<20) + `"}`
	}
	_, _, err1 := g.FindComment(ctx, "acme", "app", 9, time.Now(), id)
	_, err2 := g.Repo(ctx, "acme", "app")
	_, err3 := g.Comment(ctx, "acme", "app", 9, "b")
	for i, err := range []error{err1, err2, err3} {
		var ae *APIError
		if !errors.As(err, &ae) || ae.What != "other" || !strings.Contains(ae.Detail, "too large") || ae.Unknown != (i == 2) {
			t.Errorf("a reply over 8 MiB, %d: %+v", i, err)
		}
	}
	f.fail = nil
	for _, c := range []struct {
		st   int
		body string
		hdr  string
		what string
	}{{422, `{"message":"Validation Failed","errors":[{"message":"A pull request already exists for acme:x."}]}`, "", "pr_exists"},
		{422, `{"message":"Validation Failed","errors":[{"message":"No commits between main and x"}]}`, "", "no_commits"},
		{404, `{"message":"Not Found"}`, "", "not_found"}, {403, `{"message":"API rate limit exceeded"}`, "", "rate_limited"},
		{429, `{}`, "", "rate_limited"}, {502, `bad gateway`, "", "unreachable"}, {422, `{"message":"Validation Failed"}`, "", "other"}} {
		f.fail = func(*http.Request) (int, string) { return c.st, c.body }
		_, err := g.CreatePR(ctx, "acme", "app", "t", "agent/claude/x", "main", "b")
		var ae *APIError
		if !errors.As(err, &ae) || ae.What != c.what || !strings.Contains(ae.Detail, strconv.Itoa(c.st)) {
			t.Errorf("%d %s: %v", c.st, c.body, err)
		}
	}
	f.fail = nil
	g.Token = func() (string, error) { return "", errNoToken }
	if _, err := g.Repo(ctx, "acme", "app"); err == nil || !strings.Contains(err.Error(), "no GitHub token") {
		t.Fatalf("no token: %v", err)
	}
	g2 := &GitHub{API: "http://127.0.0.1:1", HTTP: http.DefaultClient, Token: func() (string, error) { return "tok", nil }}
	var ae *APIError
	if _, err := g2.Repo(ctx, "acme", "app"); !errors.As(err, &ae) || ae.What != "unreachable" {
		t.Fatalf("unreachable: %v", err)
	}
}

func execLine(s *Server, m map[string]any) map[string]any {
	b, _ := json.Marshal(m)
	return s.Control(b)
}

// exec runs an op once, and keeps its outcome, which a reconcile of the op answers. With no outcome kept (the service
// stopped while the write ran), reconcile finds it by its marker, and finds nothing for an op that never ran.
func TestExecReconcileComment(t *testing.T) {
	f, g := newGitHub(t)
	b := newHTTPBox(t)
	b.s.GitHub = g
	id := ids.New(ids.Pending)
	bound := Bound{Remote: "origin", URL: "https://github.com/acme/app", NodeID: "R_1", Project: "app", Number: 7, Marker: id}
	req := map[string]any{"call": "exec", "id": id, "name": "gh.pr.comment", "agent": "claude", "bound": bound,
		"args": map[string]any{"remote": "origin", "number": 7, "body": "hi" + Marker(id)}}
	r := execLine(b.s, req)
	out, _ := r["outputs"].(map[string]any)
	if r["ok"] != true || out["remote"] != "origin" || out["url"] == "" {
		t.Fatalf("exec: %v", r)
	}
	if r := execLine(b.s, req); r["ok"] == true || f.posts != 1 {
		t.Fatalf("a second exec of the same op ran: %v, %d posts", r, f.posts)
	}
	reconcile := func(id string) map[string]any {
		return execLine(b.s, map[string]any{"call": "reconcile", "id": id, "name": "gh.pr.comment", "agent": "claude", "bound": bound,
			"since": time.Now().UnixMilli()})
	}
	for _, c := range []struct{ label, id, key string }{{"the outcome exec kept", id, "done"}, {"the marked comment", ids.New(ids.Pending), "found"}} {
		rc := reconcile(c.id)
		ro, _ := rc["outputs"].(map[string]any)
		if rc["ok"] != true || rc[c.key] != true || ro["url"] != out["url"] || fmt.Sprint(ro["id"]) != fmt.Sprint(out["id"]) {
			t.Fatalf("reconcile, %s: %v (exec gave %v)", c.label, rc, out)
		}
	}
	bound.Marker = ids.New(ids.Pending)
	if rc := reconcile(bound.Marker); rc["ok"] != true || rc["found"] != false {
		t.Fatalf("reconcile of an op that never ran: %v", rc)
	}
	// GitHub's refusal: the what for the task, GitHub's text for humans only
	f.fail = func(*http.Request) (int, string) { return 422, `{"message":"boom sk-secret"}` }
	r = execLine(b.s, map[string]any{"call": "exec", "id": ids.New(ids.Pending), "name": "gh.issue.comment", "agent": "claude", "bound": bound,
		"args": map[string]any{"body": "x"}})
	if r["ok"] == true || r["what"] != "other" || !strings.Contains(fmt.Sprint(r["detail"]), "422") {
		t.Fatalf("refused exec: %v", r)
	}
}

// #350: a pull request's headOid is GitHub's head.sha, from the exec and from a reconcile that finds it, never the bound
// OID; a head.sha that is no OID is "". rootd compares it with the OID the human signed.
func TestPRHeadOID(t *testing.T) {
	f, g := newGitHub(t)
	b := newHTTPBox(t)
	b.s.GitHub = g
	oidA, oidB := strings.Repeat("a", 40), strings.Repeat("b", 40)
	for i, c := range []struct{ head, want string }{{oidB, oidB}, {"not an oid", ""}} {
		f.head = c.head
		id := ids.New(ids.Pending)
		bound := Bound{Remote: "origin", URL: "https://github.com/acme/app", NodeID: "R_1", Project: "app", OID: oidA,
			Ref: fmt.Sprintf("refs/heads/agent/claude/h%d", i), Base: "main", Marker: id}
		r := execLine(b.s, map[string]any{"call": "exec", "id": id, "name": "gh.pr.create", "agent": "claude", "bound": bound,
			"args": map[string]any{"title": "t", "body": "b" + Marker(id)}})
		if out, _ := r["outputs"].(map[string]any); r["ok"] != true || out["headOid"] != c.want {
			t.Errorf("exec, GitHub's head %q: %v", c.head, r)
		}
		// a reconcile with no kept outcome finds the pull request by its marker
		rc := execLine(b.s, map[string]any{"call": "reconcile", "id": ids.New(ids.Pending), "name": "gh.pr.create", "agent": "claude", "bound": bound})
		if out, _ := rc["outputs"].(map[string]any); rc["found"] != true || out["headOid"] != c.want {
			t.Errorf("reconcile, GitHub's head %q: %v", c.head, rc)
		}
	}
}

func TestMergeEffect(t *testing.T) {
	b := newHTTPBox(t)
	bare := Repo(b.s.Root, "claude", "app")
	w := work(t, "a.txt", "a\n")
	src := gitIn(t, w, "rev-parse", "HEAD")
	gitIn(t, w, "push", "-q", bare, "HEAD:refs/heads/agent/claude/x")
	merge := func(src, dst string) map[string]any {
		return execLine(b.s, map[string]any{"call": "exec", "id": ids.New(ids.Pending), "name": "repo.merge", "agent": "claude", "task": b.t.id,
			"bound": Bound{Project: "app", SrcOID: src, DstOID: dst}})
	}
	// main doesn't exist yet: it becomes the source, untainted
	r := merge(src, "")
	if out, _ := r["outputs"].(map[string]any); r["ok"] != true || out["oid"] != src || out["tainted"] != false {
		t.Fatalf("first merge: %v", r)
	}
	// a stale dst is refused, and main stays
	if r := merge(src, strings.Repeat("1", 40)); r["stale"] != "ref_moved" {
		t.Fatalf("stale merge: %v", r)
	}
	// a tainted branch: diverged from main, its commit recorded tainted by pre-receive
	gitIn(t, w, "checkout", "-q", "-b", "t")
	tc := commit(t, w, "b.txt", "b\n")
	gitIn(t, w, "push", "-q", bare, "HEAD:refs/heads/agent/claude/t")
	gitIn(t, w, "checkout", "-q", "main")
	commit(t, w, "c.txt", "c\n")
	gitIn(t, w, "push", "-q", bare, "HEAD:refs/heads/agent/claude/m")
	markTainted(b.s.store, "claude/app", b.t.id, []string{"refs/heads/agent/claude/t"}, []string{tc}, 1)
	gitIn(t, bare, "update-ref", "refs/heads/main", gitIn(t, w, "rev-parse", "HEAD"))
	dst := gitIn(t, bare, "rev-parse", "refs/heads/main")
	// auditd NACKs the merge's TAINT (F1.27): the merge fails, and main neither moves nor is recorded tainted
	b.audit.set(func(m map[string]any) map[string]any {
		if m["type"] == "TAINT" {
			return map[string]any{"ok": false, "code": "AUDIT_UNAVAILABLE"}
		}
		return map[string]any{"ok": true}
	}, 0)
	r = merge(tc, dst)
	refs, _ := taintedRefs(b.s.store, "claude/app")
	if r["ok"] != false || r["failed"] != true || gitIn(t, bare, "rev-parse", "refs/heads/main") != dst || slices.Contains(refs, "refs/heads/main") {
		t.Fatalf("a merge whose TAINT auditd NACKed: %v; main %s, tainted refs %v", r, gitIn(t, bare, "rev-parse", "refs/heads/main"), refs)
	}
	// ACKed, the TAINT comes while main is still at dst: no fetch sees the merged main untainted
	var mu sync.Mutex
	var atTaint []string // main's commit as auditd takes each TAINT
	b.audit.set(func(m map[string]any) map[string]any {
		if m["type"] == "TAINT" {
			out, _ := gitTry(bare, nil, "rev-parse", "refs/heads/main")
			mu.Lock()
			atTaint = append(atTaint, strings.TrimSpace(out))
			mu.Unlock()
		}
		return map[string]any{"ok": true}
	}, 0)
	r = merge(tc, dst)
	out, _ := r["outputs"].(map[string]any)
	if r["ok"] != true || out["tainted"] != true {
		t.Fatalf("tainted merge: %v", r)
	}
	mu.Lock()
	seen := fmt.Sprint(atTaint)
	mu.Unlock()
	if seen != "["+dst+"]" {
		t.Fatalf("main at each TAINT: %s, want only %s, from before it moved", seen, dst)
	}
	parents := strings.Fields(gitIn(t, bare, "rev-list", "--parents", "-n", "1", "refs/heads/main"))
	if len(parents) != 3 || parents[0] != out["oid"] || parents[1] != dst || parents[2] != tc {
		t.Fatalf("merge commit %v", parents)
	}
	ta := b.audit.seen("type", "TAINT") // the NACKed one, then this one
	if len(ta) != 2 || ta[1]["subject"] != "ref:claude/app:refs/heads/main" || ta[1]["source"] != "merge:"+tc {
		t.Fatalf("TAINT %v", ta)
	}
	if refs, _ := taintedRefs(b.s.store, "claude/app"); !strings.Contains(fmt.Sprint(refs), "refs/heads/main") {
		t.Fatalf("main not recorded tainted: %v", refs)
	}
	rc := execLine(b.s, map[string]any{"call": "reconcile", "name": "repo.merge", "agent": "claude", "bound": Bound{Project: "app", SrcOID: tc, DstOID: dst}})
	if rc["found"] != true {
		t.Fatalf("reconcile merge: %v", rc)
	}
	// a conflict: nothing moves
	gitIn(t, w, "checkout", "-q", "-b", "k", dst)
	k1 := commit(t, w, "b.txt", "other\n")
	gitIn(t, w, "push", "-q", bare, "HEAD:refs/heads/agent/claude/k")
	main := gitIn(t, bare, "rev-parse", "refs/heads/main")
	if r := merge(k1, main); r["failed"] != true || gitIn(t, bare, "rev-parse", "refs/heads/main") != main {
		t.Fatalf("conflicting merge: %v", r)
	}
}

// srcTainted's two kinds of taint (§6.3 Merge taint, F1.27), each alone: a tainted commit the merge brings into main
// that is not the source's tip, and a source at the tip of a ref a tainted push updated with no new commit. Either
// taints main, with a TAINT; a clean source does neither.
func TestMergeSrcTaint(t *testing.T) {
	for _, c := range []struct {
		label         string
		ancestor, tip bool
	}{{"clean", false, false}, {"a tainted ancestor", true, false}, {"the tip of a tainted ref", false, true}} {
		b := newHTTPBox(t)
		bare := Repo(b.s.Root, "claude", "app")
		w := work(t, "a.txt", "a\n")
		base := gitIn(t, w, "rev-parse", "HEAD")
		gitIn(t, w, "push", "-q", bare, "HEAD:refs/heads/agent/claude/base")
		gitIn(t, bare, "update-ref", "refs/heads/main", base)
		mid := commit(t, w, "b.txt", "b\n")
		src := commit(t, w, "c.txt", "c\n")
		gitIn(t, w, "push", "-q", bare, "HEAD:refs/heads/agent/claude/x")
		var refs, commits []string
		if c.ancestor {
			commits = []string{mid}
		}
		if c.tip {
			refs = []string{"refs/heads/agent/claude/x"}
		}
		if err := markTainted(b.s.store, "claude/app", b.t.id, refs, commits, 1); err != nil {
			t.Fatal(err)
		}
		want := c.ancestor || c.tip
		check := map[string]any{"call": "repo.check", "agent": "claude", "project": "app", "oid": src, "ref": "refs/heads/main", "merge": true}
		if r := execLine(b.s, check); r["taintsMain"] != want { // #959: what the person who signs the merge reads
			t.Errorf("%s: before the merge: %v", c.label, r)
		}
		r := execLine(b.s, map[string]any{"call": "exec", "id": ids.New(ids.Pending), "name": "repo.merge", "agent": "claude", "task": b.t.id,
			"bound": Bound{Project: "app", SrcOID: src, DstOID: base}})
		taints := len(b.audit.seen("type", "TAINT"))
		out, _ := r["outputs"].(map[string]any)
		mainRefs, _ := taintedRefs(b.s.store, "claude/app")
		if r["ok"] != true || out["oid"] != src || out["tainted"] != want || (taints == 1) != want || taints > 1 ||
			slices.Contains(mainRefs, "refs/heads/main") != want {
			t.Errorf("%s: %v; %d TAINTs, tainted refs %v", c.label, r, taints, mainRefs)
		}
		check["oid"] = strings.Repeat("e", 40)
		if r := execLine(b.s, check); r["ok"] != true || r["contains"] != false || r["taintsMain"] != nil {
			t.Errorf("%s: a commit that the repo lacks: %v", c.label, r)
		}
		check["oid"], check["merge"] = src, false
		if r := execLine(b.s, check); r["ok"] != true || r["taintsMain"] != nil {
			t.Errorf("%s: nobody asked: %v", c.label, r)
		}
		check["merge"] = true
		b.s.store.Exec(`ALTER TABLE tainted_refs RENAME TO gone`)
		if r := execLine(b.s, check); r["ok"] != false {
			t.Errorf("%s: a store that can't be read: %v", c.label, r)
		}
	}
}

// repo.merge answers only once refs/heads is synced with main moved in it: git fsyncs a ref's file, not its rename into
// the dir, and rootd records RESULT executed on the answer. A sync that fails leaves the effect's fate to reconcile.
func TestMergeSyncsMain(t *testing.T) {
	b := newHTTPBox(t)
	bare := Repo(b.s.Root, "claude", "app")
	w := work(t, "a.txt", "a\n")
	src := gitIn(t, w, "rev-parse", "HEAD")
	gitIn(t, w, "push", "-q", bare, "HEAD:refs/heads/agent/claude/x")
	merge := func(src, dst string) map[string]any {
		return execLine(b.s, map[string]any{"call": "exec", "id": ids.New(ids.Pending), "name": "repo.merge", "agent": "claude", "task": b.t.id,
			"bound": Bound{Project: "app", SrcOID: src, DstOID: dst}})
	}
	orig := syncDir
	t.Cleanup(func() { syncDir = orig })
	var synced []string // each synced dir, with main's commit when it was synced
	syncDir = func(dir string) error {
		synced = append(synced, dir+" "+gitIn(t, bare, "rev-parse", "-q", "--verify", "refs/heads/main"))
		return nil
	}
	if r := merge(src, ""); r["ok"] != true || fmt.Sprint(synced) != "["+filepath.Join(bare, "refs", "heads")+" "+src+"]" {
		t.Fatalf("merge: %v, synced %v", r, synced)
	}
	// the sync fails: main has moved, so the answer is unknown, and reconcile finds the merge
	next := commit(t, w, "b.txt", "b\n")
	gitIn(t, w, "push", "-q", bare, "HEAD:refs/heads/agent/claude/x")
	syncDir = func(string) error { return errors.New("input/output error") }
	if r := merge(next, src); r["ok"] == true || r["unknown"] != true {
		t.Fatalf("merge with a failed sync: %v", r)
	}
	rc := execLine(b.s, map[string]any{"call": "reconcile", "name": "repo.merge", "agent": "claude", "bound": Bound{Project: "app", SrcOID: next, DstOID: src}})
	if out, _ := rc["outputs"].(map[string]any); rc["found"] != true || out["oid"] != next {
		t.Fatalf("reconcile: %v", rc)
	}
}

// Every git the service runs writes its objects and refs to disk before it reports them written
// (core.fsync=committed,reference, core.fsyncMethod=fsync; git's default syncs packs only): git's own trace2 fsync
// counters, for each git that writes behind a push over smart HTTP and an approved repo.merge.
func TestGitFsyncs(t *testing.T) {
	trace := t.TempDir()
	traced := func(bin string) string { // bin, with each git process's trace2 events in a file of its own under trace
		p := filepath.Join(t.TempDir(), filepath.Base(bin))
		if err := os.WriteFile(p, []byte("#!/bin/sh\nGIT_TRACE2_EVENT='"+trace+"' exec '"+bin+"' \"$@\"\n"), 0o755); err != nil {
			t.Fatal(err)
		}
		return p
	}
	b := newHTTPBox(t)
	b.s.Backend = traced(b.s.Backend) // http-backend and the receive-pack and index-pack it starts
	env := []string{"GIT_TERMINAL_PROMPT=0"}
	w := work(t, "a.txt", "a\n")
	gitIn(t, w, "checkout", "-q", "-b", "side")
	src := commit(t, w, "b.txt", "b\n")
	gitIn(t, w, "checkout", "-q", "main")
	dst := commit(t, w, "c.txt", "c\n")
	for _, ref := range []string{"main:refs/heads/agent/claude/m", "side:refs/heads/agent/claude/s"} {
		if out, err := gitTry(w, env, "push", b.url+"/app", ref); err != nil {
			t.Fatalf("push %s: %v\n%s", ref, err, out)
		}
	}
	real, err := exec.LookPath("git")
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", filepath.Dir(traced(real))+string(os.PathListSeparator)+os.Getenv("PATH")) // the service's own git calls
	for _, m := range [][2]string{{dst, ""}, {src, dst}} {                                      // main made, then a two-parent merge into it
		if r := execLine(b.s, map[string]any{"call": "exec", "id": ids.New(ids.Pending), "name": "repo.merge", "agent": "claude", "task": b.t.id,
			"bound": Bound{Project: "app", SrcOID: m[0], DstOID: m[1]}}); r["ok"] != true {
			t.Fatalf("merge %v: %v", m, r)
		}
	}
	files, _ := os.ReadDir(trace)
	seen := map[string]bool{}
	for _, f := range files {
		data, err := os.ReadFile(filepath.Join(trace, f.Name()))
		if err != nil {
			t.Fatal(err)
		}
		var name, argv string
		n := 0
		for _, l := range strings.Split(string(data), "\n") {
			var e struct {
				Event, Name, Category string
				Argv                  []string
				Count                 int
			}
			if json.Unmarshal([]byte(l), &e) != nil {
				continue
			}
			switch {
			case e.Event == "start":
				argv = strings.Join(e.Argv, " ")
			case e.Event == "cmd_name":
				name = e.Name
			case e.Event == "counter" && e.Category == "fsync":
				n += e.Count
			}
		}
		switch {
		case name == "receive-pack" && strings.Contains(argv, "--http-backend-info-refs"), name == "receive-pack" && strings.Contains(argv, "--advertise-refs"):
			// the listing a push starts with writes nothing
		case name == "receive-pack" || name == "unpack-objects" || name == "index-pack" || name == "merge-tree" || name == "commit-tree" || name == "update-ref":
			seen[name] = true
			if n == 0 {
				t.Errorf("no fsync in a git that writes: %s", argv)
			}
		}
	}
	for _, name := range []string{"receive-pack", "index-pack", "merge-tree", "commit-tree", "update-ref"} {
		if !seen[name] {
			t.Errorf("no git %s traced", name)
		}
	}
}

func TestRemoteURL(t *testing.T) {
	for u, want := range map[string]string{"https://github.com/acme/app": "acme/app", "https://github.com/acme/app.git": "acme/app",
		"https://github.com/Acme-1/my.repo": "Acme-1/my.repo"} {
		o, r, err := ParseRemoteURL(u)
		if err != nil || o+"/"+r != want {
			t.Errorf("%s: %s/%s %v", u, o, r, err)
		}
	}
	for _, u := range []string{"http://github.com/a/b", "https://evil.example/a/b", "https://github.com/a", "https://github.com/a/b/c",
		"https://u@github.com/a/b", "https://github.com/a/b?x=1", "https://github.com:8443/a/b", "ssh://github.com/a/b", "https://github.com//b",
		"git@github.com:a/b.git", "https://github.com/a/.b", "https://github.com/a/b%2fc", "https://github.com/a/b#x"} {
		if _, _, err := ParseRemoteURL(u); err == nil {
			t.Errorf("%s: accepted", u)
		}
	}
	for _, r := range []string{"refs/heads/agent/claude/x", "refs/heads/agent/claude/a/b-1.2"} {
		if !InNamespace("claude", r) {
			t.Errorf("%s: not in the namespace", r)
		}
	}
	for _, r := range []string{"refs/heads/agent/claude/", "refs/heads/agent/claude", "refs/heads/agent/claudex/y", "refs/heads/main",
		"refs/heads/agent/claude/a..b", "refs/heads/agent/claude/x.lock", "refs/heads/agent/claude/x@{1}", "refs/tags/agent/claude/x",
		"refs/heads/agent/claude//x", "refs/heads/agent/claude/x/", "refs/heads/agent/claude/a b", "refs/heads/agent/claude/x\r",
		"refs/heads/agent/claude/x\u00a0"} {
		if InNamespace("claude", r) {
			t.Errorf("%s: in the namespace", r)
		}
	}
	// a name in the namespace is one that git takes, or the branch would be refused only after the hook had recorded its commits
	for _, tail := range []string{"a/.b", "a/b/.c/d", ".a", "a/.", "a/./b", "a.lock/b", "a/b.lock", "a.lock", "a./b", "a.", "a.locks/b", "a.b/c.d", "-a", "a/-b", "a--b", "_a/_b", "a.lock.b"} {
		_, err := gitTry(".", nil, "check-ref-format", Namespace("claude")+tail)
		b, base := Branch(tail)
		if in := InNamespace("claude", Namespace("claude")+tail); in && err != nil || in != (err == nil && tail[0] != '-') || base != in || b != tail {
			t.Errorf("%s: in the namespace %v, a base branch %v, and git says %v", tail, in, base, err)
		}
	}
}

func TestStore(t *testing.T) {
	db, err := OpenStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	now := time.Date(2026, 11, 26, 23, 59, 0, 0, time.UTC)
	if err := addToday(db, "a", 60, 100, now); err != nil {
		t.Fatal(err)
	}
	if err := addToday(db, "a", 50, 100, now); !errors.Is(err, errDayCap) {
		t.Fatalf("over the cap: %v", err)
	}
	if err := addToday(db, "b", 100, 100, now); err != nil {
		t.Fatal("another agent's cap is its own:", err)
	}
	if err := addToday(db, "a", 50, 100, now.Add(2*time.Minute)); err != nil {
		t.Fatal("a new UTC day starts at 0:", err)
	}
	id := ids.New(ids.Pending)
	if err := startOp(db, id, "repo.push", 1); err != nil {
		t.Fatal(err)
	}
	if err := startOp(db, id, "repo.push", 2); !errors.Is(err, errOpSeen) {
		t.Fatalf("second start: %v", err)
	}
}

// fakeRemote is a Remote whose push fails after it may have moved the ref (#331).
type fakeRemote struct {
	moved  bool  // the push moves the ref before it fails
	refErr error // the read-back fails
	ref    string
}

func (f *fakeRemote) Push(_ context.Context, _, _, oid, _ string) error {
	if f.moved {
		f.ref = oid
	}
	return &APIError{What: "unreachable", Detail: "git push: signal: killed"}
}

func (f *fakeRemote) RemoteRef(context.Context, string, string, string) (string, error) {
	return f.ref, f.refErr
}

// A repo.push whose git push errors (#331): a ref that reads back at the bound OID is executed, an unreadable one is
// unknown, so rootd reconciles it, and only a ref that reads back and differs is REMOTE_REJECTED.
func TestPushOutcome(t *testing.T) {
	b := newHTTPBox(t)
	oid := strings.Repeat("a", 40)
	push := func(f *fakeRemote) map[string]any {
		b.s.Pusher = f
		return execLine(b.s, map[string]any{"call": "exec", "id": ids.New(ids.Pending), "name": "repo.push", "agent": "claude",
			"bound": Bound{Remote: "origin", URL: "https://github.com/acme/app", Project: "app", OID: oid, Ref: "refs/heads/agent/claude/x"}})
	}
	if r := push(&fakeRemote{moved: true}); r["ok"] != true || r["outputs"].(map[string]any)["oid"] != oid {
		t.Errorf("the ref moved before the error: %v", r)
	}
	if r := push(&fakeRemote{moved: true, refErr: errors.New("reset")}); r["ok"] != false || r["unknown"] != true {
		t.Errorf("the read-back failed: %v", r)
	}
	if r := push(&fakeRemote{ref: strings.Repeat("b", 40)}); r["ok"] != false || r["unknown"] != nil || r["what"] != "unreachable" {
		t.Errorf("the ref did not move: %v", r)
	}
}

// A repo.push whose git never ran (F3.15): rootd's resolver is down, so Push fails before git starts, and the
// read-back can't resolve github.com either. Nothing left the box, so the push failed: REMOTE_REJECTED{unreachable},
// not an unknown outcome for rootd to reconcile.
func TestPushNeverRan(t *testing.T) {
	b := newHTTPBox(t)
	b.s.Pusher = Pusher{Sock: filepath.Join(shortDir(t), "none.sock")}
	r := execLine(b.s, map[string]any{"call": "exec", "id": ids.New(ids.Pending), "name": "repo.push", "agent": "claude",
		"bound": Bound{Remote: "origin", URL: "https://github.com/acme/app", Project: "app", OID: strings.Repeat("a", 40), Ref: "refs/heads/agent/claude/x"}})
	if r["ok"] != false || r["unknown"] != nil || r["what"] != "unreachable" {
		t.Fatalf("a push whose git never ran: %v", r)
	}
}

// heldRemote is a Remote whose Push waits for release, then moves the ref to oid, or fails with fail. RemoteRef
// reads the ref, or fails with refErr.
type heldRemote struct {
	started, release chan struct{}
	fail             error
	mu               sync.Mutex
	ref              string
	refErr           error
}

func (f *heldRemote) Push(_ context.Context, _, _, oid, _ string) error {
	close(f.started)
	<-f.release
	if f.fail != nil {
		return f.fail
	}
	f.set(oid)
	return nil
}

func (f *heldRemote) RemoteRef(context.Context, string, string, string) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.ref, f.refErr
}

func (f *heldRemote) set(oid string) {
	f.mu.Lock()
	f.ref, f.refErr = oid, nil
	f.mu.Unlock()
}

// A rootd restart while agentbox-git runs a push (F2.12): the new rootd's reconcile must not read the remote ref
// before the push ends. While the exec runs, reconcile answers retry (ok false, no what), so rootd asks again later.
// Once it ends, reconcile answers the outcome the exec kept: executed, though a later push has moved the ref on
// since, or the refusal, though the ref now reads differently. An unknown outcome is looked for on the remote.
func TestReconcileRunningPush(t *testing.T) {
	b := newHTTPBox(t)
	a, c := strings.Repeat("a", 40), strings.Repeat("c", 40)
	bound := Bound{Remote: "origin", URL: "https://github.com/acme/app", Project: "app", OID: a, Ref: "refs/heads/agent/claude/x"}
	run := func(fail, refErr error, after func(*heldRemote)) (id string, exec, running, ended map[string]any) {
		t.Helper()
		f := &heldRemote{started: make(chan struct{}), release: make(chan struct{}), fail: fail, refErr: refErr}
		b.s.Pusher = f
		id = ids.New(ids.Pending)
		done := make(chan map[string]any)
		go func() {
			done <- execLine(b.s, map[string]any{"call": "exec", "id": id, "name": "repo.push", "agent": "claude", "bound": bound})
		}()
		<-f.started
		rc := func() map[string]any {
			return execLine(b.s, map[string]any{"call": "reconcile", "id": id, "name": "repo.push", "agent": "claude", "bound": bound})
		}
		running = rc()
		close(f.release)
		exec = <-done
		after(f)
		return id, exec, running, rc()
	}
	_, ex, running, ended := run(nil, nil, func(f *heldRemote) { f.set(c) })
	if running["ok"] != false || running["what"] != nil || running["found"] != nil || running["unknown"] != nil {
		t.Errorf("reconcile of a running push: %v", running)
	}
	if out, _ := ended["outputs"].(map[string]any); ex["ok"] != true || ended["ok"] != true || ended["done"] != true || out["oid"] != a {
		t.Errorf("reconcile of the push that ended: %v (exec gave %v)", ended, ex)
	}
	refusal := &APIError{What: "ruleset", Detail: "git push: GH013 github-text"}
	_, ex, _, ended = run(refusal, nil, func(f *heldRemote) { f.set(a) })
	if ex["what"] != "ruleset" || ended["ok"] != false || ended["done"] != true || ended["what"] != "ruleset" || ended["detail"] != ex["detail"] {
		t.Errorf("reconcile of the push that was refused: %v (exec gave %v)", ended, ex)
	}
	// the push failed and its read-back too: unknown, so reconcile reads the remote ref, which the push had moved
	_, ex, _, ended = run(&APIError{What: "unreachable", Detail: "git push: signal: killed"}, errors.New("reset"), func(f *heldRemote) { f.set(a) })
	if ex["unknown"] != true || ended["found"] != true || ended["done"] != nil {
		t.Errorf("a push whose outcome was unknown: exec %v, reconcile %v", ex, ended)
	}
}

// repo.merge's compare-and-swap (F3.17): only a main that moved is STALE{ref_moved}. A swap git refuses for another
// reason, here a main.lock left behind, is EFFECT_FAILED with git's text in the detail, and main stays.
func TestMergeSwapFails(t *testing.T) {
	b := newHTTPBox(t)
	bare := Repo(b.s.Root, "claude", "app")
	w := work(t, "a.txt", "a\n")
	src := gitIn(t, w, "rev-parse", "HEAD")
	gitIn(t, w, "push", "-q", bare, "HEAD:refs/heads/agent/claude/x")
	next := commit(t, w, "b.txt", "b\n")
	gitIn(t, w, "push", "-q", bare, "HEAD:refs/heads/agent/claude/x")
	gitIn(t, bare, "update-ref", "refs/heads/main", src)
	b.s.clearStale(bare) // as an earlier push did: the first since the service's start clears an older lock (#829)
	lock := filepath.Join(bare, "refs", "heads", "main.lock")
	if err := os.WriteFile(lock, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	r := execLine(b.s, map[string]any{"call": "exec", "id": ids.New(ids.Pending), "name": "repo.merge", "agent": "claude", "task": b.t.id,
		"bound": Bound{Project: "app", SrcOID: next, DstOID: src}})
	if r["ok"] != false || r["stale"] != nil || r["failed"] != true || !strings.Contains(fmt.Sprint(r["detail"]), "main.lock") {
		t.Fatalf("a swap git refused for a lock: %v", r)
	}
	if got := gitIn(t, bare, "rev-parse", "refs/heads/main"); got != src {
		t.Fatalf("main moved to %s", got)
	}
}

// Two approved merges into the same main (F3.17): each was bound at main X, and the tainted one taints main before it
// swaps. Each repo's merges run one at a time from the main check to the swap, so the one that comes second finds
// main moved before it taints anything: main is tainted only if it holds the tainted commit. Here the tainted merge
// waits in its TAINT while the clean one comes.
func TestMergeConcurrent(t *testing.T) {
	b := newHTTPBox(t)
	bare := Repo(b.s.Root, "claude", "app")
	w := work(t, "a.txt", "a\n")
	x := gitIn(t, w, "rev-parse", "HEAD")
	gitIn(t, w, "push", "-q", bare, "HEAD:refs/heads/agent/claude/base")
	gitIn(t, bare, "update-ref", "refs/heads/main", x)
	gitIn(t, w, "checkout", "-q", "-b", "t")
	tc := commit(t, w, "t.txt", "t\n")
	gitIn(t, w, "push", "-q", bare, "HEAD:refs/heads/agent/claude/t")
	gitIn(t, w, "checkout", "-q", "-b", "c", x)
	cc := commit(t, w, "c.txt", "c\n")
	gitIn(t, w, "push", "-q", bare, "HEAD:refs/heads/agent/claude/c")
	markTainted(b.s.store, "claude/app", b.t.id, []string{"refs/heads/agent/claude/t"}, []string{tc}, 1)
	inTaint, release := make(chan struct{}), make(chan struct{})
	b.audit.reply = func(m map[string]any) map[string]any {
		if m["type"] == "TAINT" {
			close(inTaint)
			<-release
		}
		return map[string]any{"ok": true}
	}
	merge := func(src string, out chan<- map[string]any) {
		out <- execLine(b.s, map[string]any{"call": "exec", "id": ids.New(ids.Pending), "name": "repo.merge", "agent": "claude", "task": b.t.id,
			"bound": Bound{Project: "app", SrcOID: src, DstOID: x}})
	}
	tr, cr := make(chan map[string]any, 1), make(chan map[string]any, 1)
	go merge(tc, tr)
	<-inTaint
	go merge(cc, cr)
	var c1 map[string]any
	select { // without the lock the clean merge doesn't wait for the tainted one, and moves main
	case c1 = <-cr:
	case <-time.After(500 * time.Millisecond):
	}
	close(release)
	t1 := <-tr
	if c1 == nil {
		c1 = <-cr
	}
	main := gitIn(t, bare, "rev-parse", "refs/heads/main")
	refs, _ := taintedRefs(b.s.store, "claude/app")
	_, err := gitTry(bare, nil, "merge-base", "--is-ancestor", tc, main)
	if slices.Contains(refs, "refs/heads/main") && err != nil {
		t.Fatalf("main %s is tainted but doesn't hold the tainted commit: tainted merge %v, clean merge %v", main, t1, c1)
	}
	if t1["ok"] != true || c1["stale"] != "ref_moved" {
		t.Fatalf("tainted merge %v, clean merge %v", t1, c1)
	}
}
