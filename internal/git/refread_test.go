package git

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"math/rand/v2"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"agentbox/internal/ids"
)

// refReply is a reply to a ref.* call as rootd reads it. commits is a number in ref.open's and a list in ref.log's.
type refReply struct {
	OK      bool            `json:"ok"`
	Error   string          `json:"error"`
	TooMuch string          `json:"tooMuch"`
	OID     string          `json:"oid"`
	Base    string          `json:"base"`
	Commits json.RawMessage `json:"commits"`
	Files   []refPath       `json:"files"`
	Refs    []refRow        `json:"refs"`
	More    bool            `json:"more"`
	Size    int64           `json:"size"`
	Data    *[]byte         `json:"data"`
	SHA256  string          `json:"sha256"`
}

type refRow struct{ Project, Ref, OID string }

type refPath struct {
	Path     string
	PathB64  []byte
	PathSize int64
	Status   string
	OldMode  string
	NewMode  string
	OldOID   string
	NewOID   string
}

type refLogged struct {
	OID         string
	Parents     []string
	ParentsSize int
	Author      string
	AuthorB64   []byte
	AuthorTime  string
	Committer   string
	Headers     string
	HeadersSize int64
	Message     string
	MessageB64  []byte
	MessageSize int64
	Tainted     bool
}

// refDial serves s on a real svc-git.sock, and gives what sends one call on it, each on a connection of its own.
func refDial(t *testing.T, s *Server) func(m map[string]any) refReply {
	t.Helper()
	conn := refConns(t, s)
	return func(m map[string]any) refReply {
		t.Helper()
		c := conn()
		defer c.Close()
		return refAsk(t, c, m)
	}
}

// refConns serves s on a real svc-git.sock, and gives what connects to it.
func refConns(t *testing.T, s *Server) func() net.Conn {
	t.Helper()
	p := filepath.Join(shortDir(t), "svc.sock")
	l, err := net.Listen("unix", p)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	s.Peer = func(net.Conn) (uint32, error) { return 0, nil }
	go s.ServeControl(l)
	return func() net.Conn {
		t.Helper()
		c, err := net.Dial("unix", p)
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
}

// refAsk is the reply to one call on c, which has to fit rootd's 1 MiB, or 2 MiB for a blob.
func refAsk(t *testing.T, c net.Conn, m map[string]any) refReply {
	t.Helper()
	b, _ := json.Marshal(m)
	c.Write(append(b, '\n'))
	line, err := bufio.NewReader(c).ReadBytes('\n')
	if err != nil {
		t.Fatalf("%s: %v", b, err)
	}
	most := 1 << 20
	if m["call"] == "ref.blob" {
		most = 2 << 20
	}
	if len(line) > most {
		t.Errorf("%s: a reply of %d bytes", b, len(line))
	}
	var r refReply
	if err := json.Unmarshal(line, &r); err != nil {
		t.Fatalf("%s: %v", b, err)
	}
	return r
}

// refAll is every entry of a list, page after page.
func refAll[T any](t *testing.T, call func(map[string]any) refReply, m map[string]any, of func(refReply) []T) (all []T, pages int) {
	t.Helper()
	m = maps.Clone(m)
	for {
		m["after"] = len(all)
		r := call(m)
		l := of(r)
		if !r.OK || r.More && len(l) == 0 {
			t.Fatalf("%v: %s, %d entries, more %v", m, r.Error, len(l), r.More)
		}
		all = append(all, l...)
		if pages++; !r.More {
			return all, pages
		}
		if n := len(r.Refs); n > 0 { // whose next page starts after a name
			m["project"], m["ref"] = r.Refs[n-1].Project, r.Refs[n-1].Ref
		}
	}
}

func refCommitsOf(t *testing.T) func(refReply) []refLogged {
	return func(r refReply) (l []refLogged) {
		t.Helper()
		if r.OK {
			if err := json.Unmarshal(r.Commits, &l); err != nil {
				t.Fatal(err)
			}
		}
		return l
	}
}

// history is commits that name their parents by place. The first parent is the commit's own line.
type history struct {
	parents [][]int
	tainted []bool
	ids     []string
}

// reach is i and every commit below it.
func (h history) reach(i int) map[int]bool {
	in := map[int]bool{i: true}
	for _, p := range h.parents[i] {
		maps.Copy(in, h.reach(p))
	}
	return in
}

// base searches for what ref.open has to answer for i, from the test's own parents. -1 is none.
func (h history) base(i int) int {
	for {
		bad := false
		for c := range h.reach(i) {
			bad = bad || h.tainted[c]
		}
		if !bad {
			return i
		}
		if len(h.parents[i]) == 0 {
			return -1
		}
		i = h.parents[i][0]
	}
}

// check asks for branch, whose commit is i, and compares its base and its commits with the search's.
func (h history) check(t *testing.T, call func(map[string]any) refReply, m map[string]any, i, limit int) {
	t.Helper()
	m = maps.Clone(m)
	m["call"] = "ref.open"
	r := call(m)
	want := h.reach(i)
	base, b := "", h.base(i)
	if b >= 0 {
		base = h.ids[b]
		for c := range h.reach(b) {
			delete(want, c)
		}
	}
	if n := fmt.Sprint(len(want)); !r.OK || r.OID != h.ids[i] || r.Base != base || string(r.Commits) != n {
		t.Fatalf("%v: %+v with %s commits, want base %q and %s commits: parents %v, tainted %v", m["ref"], r, r.Commits, base, n, h.parents, h.tainted)
	}
	delete(m, "ref")
	m["call"], m["oid"], m["base"], m["limit"] = "ref.log", r.OID, r.Base, limit
	log, _ := refAll(t, call, m, refCommitsOf(t))
	at := map[string]int{}
	for n, c := range log {
		at[c.OID] = n
	}
	if len(log) != len(want) || len(at) != len(want) {
		t.Fatalf("%v: ref.log has %d commits, want %d", r.OID, len(log), len(want))
	}
	for c := range want {
		n, in := at[h.ids[c]]
		if !in {
			t.Fatalf("%v: ref.log lacks commit %d %s", r.OID, c, h.ids[c])
		}
		parents := []string{}
		for _, p := range h.parents[c] {
			parents = append(parents, h.ids[p])
			if after, in := at[h.ids[p]]; in && after > n {
				t.Errorf("%v: ref.log has commit %d before its parent %d", r.OID, c, p)
			}
		}
		if !slices.Equal(log[n].Parents, parents) || log[n].Tainted != h.tainted[c] {
			t.Errorf("%v: ref.log has %+v for commit %d, want parents %v, tainted %v", r.OID, log[n], c, parents, h.tainted[c])
		}
	}
}

// fastImport runs a git fast-import stream in repo and gives the id of each mark.
func fastImport(t *testing.T, repo, stream string) map[string]string {
	t.Helper()
	marks := filepath.Join(t.TempDir(), "marks")
	c := exec.Command("git", "-C", repo, "fast-import", "--quiet", "--force", "--export-marks="+marks)
	c.Env, c.Stdin = Env(), strings.NewReader(stream)
	if out, err := c.CombinedOutput(); err != nil {
		t.Fatalf("fast-import: %v\n%s", err, out)
	}
	b, err := os.ReadFile(marks)
	if err != nil {
		t.Fatal(err)
	}
	m := map[string]string{}
	for l := range strings.Lines(string(b)) {
		mark, id, _ := strings.Cut(strings.TrimSpace(l), " ")
		m[mark] = id
	}
	return m
}

// taint gives commits a row each, as the hook does for a tainted push.
func taint(t *testing.T, s *Server, name string, refs, commits []string) {
	t.Helper()
	if err := markTainted(s.store, name, "tsk_x", refs, commits, 1); err != nil {
		t.Fatal(err)
	}
}

// #956: a branch's base is the newest commit on its own line that reaches no commit of a tainted push, and ref.log lists every
// commit after it. The repos are real and every push goes through the real hook. The empty tree is always a safe base, so each case
// names its own.
func TestRefBase(t *testing.T) {
	b := newHTTPBox(t)
	call := refDial(t, b.s)
	env := []string{"GIT_TERMINAL_PROMPT=0"}
	w := t.TempDir()
	gitIn(t, w, "init", "-q", "-b", "main")
	const ns = "refs/heads/agent/claude/"
	push := func(project, branch string, tainted bool) string {
		t.Helper()
		b.taintedPush = tainted
		if out, err := gitTry(w, env, "push", b.url+"/"+project, "HEAD:"+ns+branch); err != nil {
			t.Fatalf("push %s: %v\n%s", branch, err, out)
		}
		return gitIn(t, w, "rev-parse", "HEAD")
	}
	at := func(oid string) { t.Helper(); gitIn(t, w, "checkout", "-q", "--detach", oid) }
	merge := func(oid string) { t.Helper(); gitIn(t, w, "merge", "-q", "--no-ff", "-m", "merge", oid) }
	toMain := func(project, oid, was string) string {
		t.Helper()
		r := execLine(b.s, map[string]any{"call": "exec", "id": ids.New(ids.Pending), "name": "repo.merge", "agent": "claude", "task": b.t.id,
			"bound": Bound{Project: project, SrcOID: oid, DstOID: was}})
		if r["ok"] != true {
			t.Fatalf("repo.merge of %s: %v", oid, r)
		}
		return r["outputs"].(map[string]any)["oid"].(string)
	}
	want := func(label, project, ref, base string, commits ...string) {
		t.Helper()
		m := map[string]any{"call": "ref.open", "agent": "claude", "project": project, "ref": ref}
		r := call(m)
		if !r.OK || r.Base != base || string(r.Commits) != fmt.Sprint(len(commits)) {
			t.Errorf("%s: base %q and %s commits (%s), want %q and %d", label, r.Base, r.Commits, r.Error, base, len(commits))
			return
		}
		log, _ := refAll(t, call, map[string]any{"call": "ref.log", "agent": "claude", "project": project, "oid": r.OID, "base": r.Base}, refCommitsOf(t))
		var got []string
		for _, c := range log {
			got = append(got, c.OID)
		}
		slices.Sort(got)
		slices.Sort(commits)
		if !slices.Equal(got, commits) {
			t.Errorf("%s: ref.log has %v, want %v", label, got, commits)
		}
	}
	gone := func(oid string) {
		t.Helper()
		if r, err := b.s.store.Exec(`DELETE FROM tainted_commits WHERE oid=?`, oid); err != nil {
			t.Fatal(err)
		} else if n, _ := r.RowsAffected(); n == 0 {
			t.Fatalf("%s has no row", oid)
		}
	}

	testRepo(t, b.s.Root, "claude", "cloned")
	root := commit(t, w, "root.txt", "root\n")
	next := commit(t, w, "next.txt", "next\n")
	push("cloned", "all", true)
	want("no clean commit", "cloned", ns+"all", "", root, next)

	push("app", "clean", false)
	main := toMain("app", next, "")
	want("a clean branch", "app", ns+"clean", next)
	t1 := commit(t, w, "t1.txt", "t1\n")
	push("app", "t", true)
	want("one tainted commit on a clean main", "app", ns+"t", next, t1)
	t2 := commit(t, w, "t2.txt", "t2\n")
	push("app", "t", true)
	want("two of them", "app", ns+"t", next, t1, t2)
	c3 := commit(t, w, "c3.txt", "c3\n")
	push("app", "t3", false)
	want("a clean commit on them", "app", ns+"t3", next, t1, t2, c3)

	at(next)
	own := commit(t, w, "own.txt", "own\n")
	merge(t2)
	m := push("app", "merged", false)
	want("a merged side branch", "app", ns+"merged", own, t1, t2, m)

	push("app", "own", false)
	b.taintedPush = true
	if out, err := gitTry(w, env, "push", b.url+"/app", next+":"+ns+"moved"); err != nil {
		t.Fatalf("push moved: %v\n%s", err, out)
	}
	want("a branch that was only moved", "app", ns+"moved", next)

	main = toMain("app", t2, main)
	want("main after a fast-forward", "app", "refs/heads/main", next, t1, t2)
	testRepo(t, b.s.Root, "claude", "lib")
	at(own)
	push("lib", "own", false)
	libMain := toMain("lib", own, "")
	at(next)
	side := commit(t, w, "side.txt", "side\n")
	push("lib", "side", true)
	want("main before its merge", "lib", "refs/heads/main", own)
	libMain = toMain("lib", side, libMain)
	want("main after a merge commit", "lib", "refs/heads/main", own, side, libMain)

	gone(t1)
	want("a commit on the line whose row is gone", "app", ns+"t", t1, t2)
	want("a commit on a side line whose row is gone", "app", ns+"merged", own, t1, t2, m)
	gone(t2)
	want("every row on the side line is gone", "app", ns+"merged", m)

	// a commit whose date is before its parent's: by the dates alone, git prints it before that one
	testRepo(t, b.s.Root, "claude", "dates")
	dates := fastImport(t, Repo(b.s.Root, "claude", "dates"), "commit "+ns+"d\nmark :1\ncommitter a <a@b> 2000 +0000\ndata 0\n\n"+
		"commit "+ns+"d\nmark :2\ncommitter a <a@b> 1000 +0000\ndata 0\n\n"+
		"commit "+ns+"e\nmark :3\ncommitter a <a@b> 3000 +0000\ndata 0\n\nfrom :1\n"+
		"commit "+ns+"d\nmark :4\ncommitter a <a@b> 4000 +0000\ndata 0\n\nfrom :2\nmerge :3\n")
	taint(t, b.s, "claude/dates", nil, []string{dates[":1"]})
	want("dates that run backwards", "dates", ns+"d", "", dates[":1"], dates[":2"], dates[":3"], dates[":4"])

	// a side branch whose second commit has a date after 2106, which git's commit-graph cuts to 32 bits. It then lists the last merge
	// before that branch's next commit, so the newest merge without one of its own tainted parents would pass for clean
	testRepo(t, b.s.Root, "claude", "late")
	late := fastImport(t, Repo(b.s.Root, "claude", "late"), "commit "+ns+"m\nmark :1\ncommitter a <a@b> 1000 +0000\ndata 0\n\n"+
		"commit "+ns+"m\nmark :2\ncommitter a <a@b> 2000 +0000\ndata 0\n\n"+
		"commit "+ns+"s\nmark :3\ncommitter a <a@b> 2500 +0000\ndata 0\n\nfrom :1\n"+
		"commit "+ns+"s\nmark :4\ncommitter a <a@b> 4294967301 +0000\ndata 0\n\n"+
		"commit "+ns+"m\nmark :5\ncommitter a <a@b> 3000 +0000\ndata 0\n\nmerge :4\n"+
		"commit "+ns+"c\nmark :6\ncommitter a <a@b> 2100 +0000\ndata 0\n\nfrom :2\n"+
		"commit "+ns+"m\nmark :7\ncommitter a <a@b> 3100 +0000\ndata 0\n\nmerge :6\n"+
		"commit "+ns+"s\nmark :8\ncommitter a <a@b> 9000 +0000\ndata 0\n\n"+
		"commit "+ns+"m\nmark :9\ncommitter a <a@b> 3200 +0000\ndata 0\n\nmerge :8\n")
	taint(t, b.s, "claude/late", nil, []string{late[":3"], late[":4"], late[":8"]})
	for _, how := range []string{"no commit-graph", "a commit-graph"} {
		want("a date after 2106, "+how, "late", ns+"m", late[":2"], late[":3"], late[":4"], late[":5"], late[":6"], late[":7"], late[":8"], late[":9"])
		gitIn(t, Repo(b.s.Root, "claude", "late"), "commit-graph", "write", "--reachable")
	}

	taint(t, b.s, "claude/gone", []string{ns + "x"}, nil) // its repo isn't there
	rows, _ := refAll(t, call, map[string]any{"call": "ref.list", "agent": "claude"}, func(r refReply) []refRow { return r.Refs })
	if got, want := rows, []refRow{{"app", "refs/heads/main", main}, {"app", ns + "moved", next}, {"app", ns + "t", t2},
		{"cloned", ns + "all", next}, {"lib", "refs/heads/main", libMain}, {"lib", ns + "side", side}}; !slices.Equal(got, sortRows(want)) {
		t.Errorf("ref.list has %v, want %v", got, want)
	}
	if r := call(map[string]any{"call": "ref.list", "agent": "claude", "project": "cloned", "ref": ns + "all"}); !slices.Equal(r.Refs, rows[len(rows)-2:]) {
		t.Errorf("ref.list after the branch of cloned: %+v, want lib's of %v", r, rows)
	}
	gitIn(t, Repo(b.s.Root, "claude", "app"), "update-ref", "-d", ns+"moved")
	for _, r := range call(map[string]any{"call": "ref.list", "agent": "claude"}).Refs {
		if r.Ref == ns+"moved" {
			t.Error("ref.list has a deleted branch")
		}
	}
	if r := call(map[string]any{"call": "ref.list", "agent": "other"}); !r.OK || len(r.Refs) != 0 {
		t.Errorf("ref.list of an agent with no tainted branch: %+v", r)
	}
}

func sortRows(l []refRow) []refRow {
	slices.SortFunc(l, func(a, b refRow) int { return strings.Compare(a.Project+" "+a.Ref, b.Project+" "+b.Ref) })
	return l
}

// The same for 500 random histories, against a search that uses the parents the test made and not git's.
func TestRefBaseRandom(t *testing.T) {
	s := &Server{Root: t.TempDir()}
	if err := s.Open(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.store.Close() })
	testRepo(t, s.Root, "claude", "app")
	call := refDial(t, s)
	rnd := rand.New(rand.NewPCG(9, 56))
	var stream strings.Builder
	const branch = "refs/heads/agent/claude/h"
	all := make([]history, 500)
	for n := range all {
		h := &all[n]
		size := 1 + rnd.IntN(14)
		for i := range size {
			date := 1700000000 + rnd.IntN(100)
			if n%2 == 1 { // any that a push takes; a commit-graph cuts one to 32 bits, or to 34
				date = []int{1, 1700000000, 1<<32 - 1, 1 << 32, 1<<32 + 5, 1 << 34, 1<<34 + 1, 1<<63 - 1}[rnd.IntN(8)]
			}
			fmt.Fprintf(&stream, "reset %s%d\ncommit %s%d\nmark :%d\ncommitter a <a@b> %d +0000\ndata <<E\n%d of %d\nE\n",
				branch, n, branch, n, n*20+i+1, date, i, n)
			var parents []int
			for range min(i, []int{0, 1, 1, 1, 1, 1, 2, 2, 2, 3}[rnd.IntN(10)]) {
				p := max(i-1-rnd.IntN(4), 0)
				if slices.Contains(parents, p) {
					continue
				}
				fmt.Fprintf(&stream, "%s :%d\n", map[bool]string{true: "from", false: "merge"}[len(parents) == 0], n*20+p+1)
				parents = append(parents, p)
			}
			h.parents = append(h.parents, parents)
			h.tainted = append(h.tainted, rnd.IntN(4) == 0)
		}
	}
	marks := fastImport(t, Repo(s.Root, "claude", "app"), stream.String())
	var bad []string
	bases := map[string]int{}
	for n := range all {
		h := &all[n]
		for i := range h.parents {
			id := marks[fmt.Sprintf(":%d", n*20+i+1)]
			h.ids = append(h.ids, id)
			if h.tainted[i] {
				bad = append(bad, id)
			}
		}
		switch b := h.base(len(h.ids) - 1); b {
		case -1:
			bases["none"]++
		case len(h.ids) - 1:
			bases["itself"]++
		default:
			bases["older"]++
		}
	}
	if len(bases) != 3 || bases["older"] < 50 {
		t.Fatalf("the histories have the bases %v", bases)
	}
	taint(t, s, "claude/app", nil, bad)
	for half := range 2 {
		if half == 1 { // git walks another way in a repo that has a commit-graph, which its maintenance writes on the box
			gitIn(t, Repo(s.Root, "claude", "app"), "commit-graph", "write", "--reachable")
		}
		var wg sync.WaitGroup
		for k := range 8 {
			wg.Go(func() {
				for n := half*250 + k; n < half*250+250 && !t.Failed(); n += 8 {
					h := all[n]
					h.check(t, call, map[string]any{"agent": "claude", "project": "app", "ref": fmt.Sprint(branch, n)}, len(h.ids)-1, []int{2000, 0, 5, 2000, 2000}[n%5])
				}
			})
		}
		wg.Wait()
	}
}

// A long history is looked up a batch at a time, so a commit's parent can be in the batch before it, or be the first of its own.
func TestRefBaseBatches(t *testing.T) {
	s := &Server{Root: t.TempDir()}
	if err := s.Open(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.store.Close() })
	testRepo(t, s.Root, "claude", "app")
	call := refDial(t, s)
	var stream strings.Builder
	for i := range 1600 {
		fmt.Fprintf(&stream, "commit refs/heads/main\nmark :%d\ncommitter a <a@b> 1700000000 +0000\ndata 0\n\n", i+1)
	}
	marks := fastImport(t, Repo(s.Root, "claude", "app"), stream.String())
	id := func(n int) string { return marks[fmt.Sprint(":", n)] }
	for _, first := range []int{1537, 1536, 1025, 1024, 514, 513, 512, 511, 2} { // each older than the one before
		taint(t, s, "claude/app", nil, []string{id(first)})
		r := call(map[string]any{"call": "ref.open", "agent": "claude", "project": "app", "ref": "refs/heads/main"})
		if !r.OK || r.Base != id(first-1) || string(r.Commits) != fmt.Sprint(1601-first) {
			t.Errorf("the first tainted commit is number %d: base %s and %s commits (%s), want %s and %d", first, r.Base, r.Commits, r.Error, id(first-1), 1601-first)
		}
	}
	log, pages := refAll(t, call, map[string]any{"call": "ref.log", "agent": "claude", "project": "app", "oid": id(1600), "base": id(1), "limit": 5000}, refCommitsOf(t))
	if len(log) != 1599 || pages != 2 || log[0].OID != id(2) || log[1598].OID != id(1600) {
		t.Errorf("ref.log has %d commits on %d pages", len(log), pages)
	}
}

// What a commit holds, as ref.log sends it: a text that isn't UTF-8 as its bytes, and one that is too long with its whole size.
// git log shows neither the committer nor a header it doesn't know.
func TestRefLogTexts(t *testing.T) {
	s := &Server{Root: t.TempDir()}
	if err := s.Open(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.store.Close() })
	testRepo(t, s.Root, "claude", "app")
	call := refDial(t, s)
	repo := Repo(s.Root, "claude", "app")
	tree := gitIn(t, repo, "hash-object", "-w", "-t", "tree", "/dev/null")
	put := func(body string) string {
		t.Helper()
		c := exec.Command("git", "-C", repo, "hash-object", "-w", "-t", "commit", "--stdin")
		c.Env, c.Stdin = Env(), strings.NewReader("tree "+tree+"\n"+body)
		out, err := c.CombinedOutput()
		if err != nil {
			t.Fatalf("hash-object: %v\n%s", err, out)
		}
		return strings.TrimSpace(string(out))
	}
	const who = "author Ann <ann@x> 1700000000 +0100\ncommitter Ann <ann@x> 1700000000 +0100\n"
	first := put(who + "\nplain\n")
	many := strings.Repeat("parent "+first+"\n", 1003)
	long := strings.Repeat("\x01", 64<<10)
	for _, c := range []struct {
		label, body string
		want        refLogged
	}{
		{"plain", who + "\nplain\n", refLogged{Parents: []string{}, Author: "Ann <ann@x>", AuthorTime: "1700000000 +0100", Message: "plain\n"}},
		{"another committer", "author Ann <ann@x> 1700000000 +0100\ncommitter Bob <bob@x> 1700000001 +0100\n\nm", refLogged{Parents: []string{},
			Author: "Ann <ann@x>", AuthorTime: "1700000000 +0100", Committer: "Bob <bob@x> 1700000001 +0100", Message: "m"}},
		{"an unknown header", who + "note <b> & more\n two\n\nm", refLogged{Parents: []string{}, Author: "Ann <ann@x>", AuthorTime: "1700000000 +0100",
			Headers: "note <b> & more\n two\n", Message: "m"}},
		{"bytes that are no UTF-8", strings.ReplaceAll(who, "Ann", "An\xff") + "\nm\xfe", refLogged{Parents: []string{}, AuthorB64: []byte("An\xff <ann@x>"),
			AuthorTime: "1700000000 +0100", MessageB64: []byte("m\xfe")}},
		{"a byte too much", who + "x " + long + "\n\n" + long + "\x01", refLogged{Parents: []string{}, Author: "Ann <ann@x>", AuthorTime: "1700000000 +0100",
			Headers: "x " + long[2:], HeadersSize: 64<<10 + 3, Message: long, MessageSize: 64<<10 + 1}},
		{"all that a message may have", who + "\n" + long, refLogged{Parents: []string{}, Author: "Ann <ann@x>", AuthorTime: "1700000000 +0100", Message: long}},
		{"many parents", many + who + "\nm", refLogged{Parents: slices.Repeat([]string{first}, 1000), ParentsSize: 1003, Author: "Ann <ann@x>",
			AuthorTime: "1700000000 +0100", Message: "m"}},
	} {
		c.want.OID = put(c.body)
		r := call(map[string]any{"call": "ref.log", "agent": "claude", "project": "app", "oid": c.want.OID, "limit": 1000})
		l := refCommitsOf(t)(r)
		if len(l) == 0 {
			t.Errorf("%s: %+v", c.label, r)
			continue
		}
		if got, want := fmt.Sprintf("%+v", l[len(l)-1]), fmt.Sprintf("%+v", c.want); got != want {
			t.Errorf("%s:\n%.2000q\nwant\n%.2000q", c.label, got, want)
		}
	}
}

// What two commits don't have alike, as ref.files sends it: git diff doesn't show a text with a NUL byte, and git archive leaves
// out what the branch's own .gitattributes names.
func TestRefFiles(t *testing.T) {
	s := &Server{Root: t.TempDir()}
	if err := s.Open(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.store.Close() })
	testRepo(t, s.Root, "claude", "app")
	call := refDial(t, s)
	repo := Repo(s.Root, "claude", "app")
	id := func(body string) string {
		c := exec.Command("git", "hash-object", "--stdin")
		c.Env, c.Stdin = Env(), strings.NewReader(body)
		out, err := c.Output()
		if err != nil {
			t.Fatal(err)
		}
		return strings.TrimSpace(string(out))
	}
	file := func(mode, path, body string) string {
		return fmt.Sprintf("M %s inline %s\ndata %d\n%s\n", mode, path, len(body), body)
	}
	sub := strings.Repeat("ab", 20)
	deep := strings.TrimSuffix(strings.Repeat(strings.Repeat("d", 200)+"/", 21), "/")
	const by = "committer a <a@b> 1700000000 +0000\ndata 0\n\n"
	marks := fastImport(t, repo, "commit refs/heads/main\nmark :1\n"+by+
		file("100644", "same.txt", "same")+file("100644", "dir/same.txt", "same")+file("100644", "gone/a.txt", "a")+file("100644", "text", "old")+
		file("100644", "tool", "run")+file("100644", "turns", "file")+
		"commit refs/heads/main\nmark :2\n"+by+
		"D gone/a.txt\n"+file("100644", "text", "new\x00")+file("100755", "tool", "run")+"D turns\n"+file("100644", "turns/in", "a directory")+
		file("120000", "link", "/etc/passwd")+"M 160000 "+sub+" module\n"+file("100644", ".gitattributes", "secret export-ignore\n")+
		file("100644", "secret", "s")+file("100644", `"n\377"`, "n")+file("100644", deep, "deep"))
	if out := gitIn(t, repo, "diff", marks[":1"], marks[":2"], "--", "text"); !strings.Contains(out, "Binary files") {
		t.Fatalf("git diff shows a text with a NUL byte:\n%s", out)
	}
	if out := gitIn(t, repo, "archive", marks[":2"]); strings.Contains(out, "secret\x00") {
		t.Fatal("git archive has the file that .gitattributes leaves out")
	}
	added := func(path, mode, id string) refPath {
		return refPath{Path: path, Status: "added", NewMode: mode, NewOID: id}
	}
	want := []refPath{
		added(".gitattributes", "100644", id("secret export-ignore\n")),
		{Path: deep[:4096], PathSize: int64(len(deep)), Status: "added", NewMode: "100644", NewOID: id("deep")},
		{Path: "gone/a.txt", Status: "deleted", OldMode: "100644", OldOID: id("a")},
		added("link", "120000", id("/etc/passwd")),
		added("module", "160000", sub),
		{PathB64: []byte("n\xff"), Status: "added", NewMode: "100644", NewOID: id("n")},
		added("secret", "100644", id("s")),
		{Path: "text", Status: "changed", OldMode: "100644", OldOID: id("old"), NewMode: "100644", NewOID: id("new\x00")},
		{Path: "tool", Status: "changed", OldMode: "100644", OldOID: id("run"), NewMode: "100755", NewOID: id("run")},
		{Path: "turns", Status: "deleted", OldMode: "100644", OldOID: id("file")},
		added("turns/in", "100644", id("a directory")),
	}
	files := func(r refReply) []refPath { return r.Files }
	m := map[string]any{"call": "ref.files", "agent": "claude", "project": "app", "from": marks[":1"], "to": marks[":2"]}
	got, _ := refAll(t, call, m, files)
	if fmt.Sprintf("%+v", got) != fmt.Sprintf("%+v", want) {
		t.Errorf("ref.files:\n%+v\nwant\n%+v", got, want)
	}
	m["after"] = len(want) - 1
	if r := call(m); fmt.Sprintf("%+v", r.Files) != fmt.Sprintf("%+v", want[len(want)-1:]) || r.More {
		t.Errorf("the last one of ref.files: %+v", r)
	}
	delete(m, "from")
	all, _ := refAll(t, call, m, files)
	names := map[string]bool{}
	for _, f := range all {
		if names[f.Path] = true; f.Status != "added" {
			t.Errorf("without from: %+v", f)
		}
	}
	if len(all) != 11 || !names["same.txt"] || !names["dir/same.txt"] {
		t.Errorf("without from: %+v", all)
	}
}

// Every list fits rootd's line, page by page, and none leaves an entry out: 4,096 tainted branches with the longest names, and
// 20,000 changed files (refDial measures the lines).
func TestRefPages(t *testing.T) {
	s := &Server{Root: t.TempDir()}
	if err := s.Open(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.store.Close() })
	project := strings.Repeat("p", 64)
	testRepo(t, s.Root, "claude", project)
	call := refDial(t, s)
	repo := Repo(s.Root, "claude", project)
	var stream strings.Builder
	stream.WriteString("blob\nmark :1\ndata 1\nx\ncommit refs/heads/main\nmark :2\ncommitter a <a@b> 1700000000 +0000\ndata 0\n\n")
	for i := range 20000 {
		fmt.Fprintf(&stream, "M 100644 :1 %05d-%s\n", i, strings.Repeat("n", 90))
	}
	oid := fastImport(t, repo, stream.String())[":2"]
	files, pages := refAll(t, call, map[string]any{"call": "ref.files", "agent": "claude", "project": project, "to": oid}, func(r refReply) []refPath { return r.Files })
	for i, f := range files {
		if !strings.HasPrefix(f.Path, fmt.Sprintf("%05d-", i)) {
			t.Fatalf("ref.files has %q as number %d", f.Path, i)
		}
	}
	if len(files) != 20000 || pages < 4 {
		t.Errorf("ref.files has %d files on %d pages", len(files), pages)
	}
	var refs []string
	var packed strings.Builder
	for i := range 4096 {
		refs = append(refs, fmt.Sprintf("refs/heads/agent/claude/%0200d", i))
		fmt.Fprintf(&packed, "%s %s\n", oid, refs[i])
	}
	if err := os.WriteFile(filepath.Join(repo, "packed-refs"), []byte(packed.String()), 0o600); err != nil {
		t.Fatal(err)
	}
	taint(t, s, "claude/"+project, refs, nil)
	rows, pages := refAll(t, call, map[string]any{"call": "ref.list", "agent": "claude"}, func(r refReply) []refRow { return r.Refs })
	for i, r := range rows {
		if r != (refRow{project, refs[i], oid}) {
			t.Fatalf("ref.list has %v as number %d", r, i)
		}
	}
	if len(rows) != 4096 || pages < 2 {
		t.Errorf("ref.list has %d branches on %d pages", len(rows), pages)
	}
	// branches that are deleted between two pages move no other out of the list, not even the one that a page ended with
	first := call(map[string]any{"call": "ref.list", "agent": "claude"}).Refs
	n := len(first)
	if err := os.WriteFile(filepath.Join(repo, "packed-refs"), []byte(strings.Join(strings.SplitAfter(packed.String(), "\n")[n:], "")), 0o600); err != nil {
		t.Fatal(err)
	}
	if r := call(map[string]any{"call": "ref.list", "agent": "claude", "after": n, "project": project, "ref": first[n-1].Ref}); len(r.Refs) == 0 || r.Refs[0] != rows[n] {
		t.Errorf("the page after %d branches that are gone: ok %v %s, %d branches, the first is not %v", n, r.OK, r.Error, len(r.Refs), rows[n])
	}
}

func TestRefBlob(t *testing.T) {
	s := &Server{Root: t.TempDir()}
	if err := s.Open(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.store.Close() })
	testRepo(t, s.Root, "claude", "app")
	call := refDial(t, s)
	put := func(b []byte) string {
		t.Helper()
		c := exec.Command("git", "-C", Repo(s.Root, "claude", "app"), "hash-object", "-w", "--stdin")
		c.Env, c.Stdin = Env(), bytes.NewReader(b)
		out, err := c.Output()
		if err != nil {
			t.Fatal(err)
		}
		return strings.TrimSpace(string(out))
	}
	big := bytes.Repeat([]byte("\xff\x00<"), 1<<20)
	for _, n := range []int{0, 1, 1 << 20, 1<<20 + 1, 3 << 20} {
		id, digest := put(big[:n]), sha256.Sum256(big[:n])
		for _, sum := range []bool{false, true} {
			r := call(map[string]any{"call": "ref.blob", "agent": "claude", "project": "app", "oid": id, "sum": sum})
			want := map[bool]string{true: hex.EncodeToString(digest[:])}[sum && n > 1<<20]
			if !r.OK || r.Size != int64(n) || (r.Data != nil) != (n <= 1<<20) || r.Data != nil && !bytes.Equal(*r.Data, big[:n]) || r.SHA256 != want {
				t.Errorf("a blob of %d bytes, sum %v: ok %v %s, size %d, sum %q, want %q", n, sum, r.OK, r.Error, r.Size, r.SHA256, want)
			}
		}
	}
	id := put([]byte("real")) // a fetch gives this one, whatever a replace ref shows in its place
	gitIn(t, Repo(s.Root, "claude", "app"), "replace", id, put([]byte("another")))
	if r := call(map[string]any{"call": "ref.blob", "agent": "claude", "project": "app", "oid": id}); !r.OK || r.Data == nil || string(*r.Data) != "real" {
		t.Errorf("a blob with a replace ref: %+v", r)
	}
}

// The calls of one connection share a git, until one is about another repo. None gets what an earlier one left: a new git follows on
// a blob that wasn't read to its end, a call that failed and one that took too long. The last one ends with the connection.
func TestRefSharedGit(t *testing.T) {
	s := &Server{Root: t.TempDir()}
	if err := s.Open(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.store.Close() })
	large := strings.Repeat("a", 3<<20)
	marks := map[string]map[string]string{}
	for _, p := range []string{"app", "lib"} {
		testRepo(t, s.Root, "claude", p)
		marks[p] = fastImport(t, Repo(s.Root, "claude", p), fmt.Sprintf("blob\nmark :1\ndata 3\n%s\nblob\nmark :2\ndata %d\n%s\n"+
			"commit refs/heads/main\nmark :3\ncommitter a <a@b> 1700000000 +0000\ndata 3\n%s\nM 100644 :1 %s.txt\n", p, len(large), large, p, p))
	}
	defer func(d time.Duration, p string) { refTime = d; os.Setenv("PATH", p) }(refTime, os.Getenv("PATH"))
	bin := t.TempDir()
	real, err := exec.LookPath("git")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(bin, "git"), []byte("#!/bin/sh\ncase \"$*\" in *cat-file*) echo $$ >>'"+bin+"/pids';; esac\nexec '"+real+"' \"$@\"\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	os.Setenv("PATH", bin+":"+os.Getenv("PATH"))
	pids := func() (l []int) {
		b, _ := os.ReadFile(filepath.Join(bin, "pids"))
		for _, w := range strings.Fields(string(b)) {
			n, _ := strconv.Atoi(w)
			l = append(l, n)
		}
		return l
	}
	c := refConns(t, s)()
	defer c.Close()
	small := func(p string) func(r refReply) bool {
		return func(r refReply) bool { return r.OK && r.Size == 3 && r.Data != nil && string(*r.Data) == p }
	}
	for i, x := range []struct {
		project, call, mark string
		first               func()
		is                  func(r refReply) bool
		gits                int
	}{
		{"app", "ref.files", ":3", nil, func(r refReply) bool { return r.OK && len(r.Files) == 1 && r.Files[0].Path == "app.txt" }, 1},
		{"app", "ref.blob", ":1", nil, small("app"), 1},
		{"app", "ref.log", ":3", nil, func(r refReply) bool { l := refCommitsOf(t)(r); return len(l) == 1 && l[0].Message == "app" }, 1},
		{"lib", "ref.blob", ":1", nil, small("lib"), 2},
		{"app", "ref.blob", ":1", nil, small("app"), 3},
		{"app", "ref.blob", ":2", nil, func(r refReply) bool { return r.OK && r.Size == 3<<20 && r.Data == nil && r.SHA256 == "" }, 3},
		{"app", "ref.blob", ":1", nil, small("app"), 4},
		{"app", "ref.blob", "missing", nil, func(r refReply) bool { return strings.HasSuffix(r.Error, " is missing") }, 4},
		{"app", "ref.blob", ":1", nil, small("app"), 5},
		{"app", "ref.blob", ":1", func() { refTime = time.Second }, small("app"), 5},
		{"app", "ref.blob", ":1", func() { time.Sleep(2 * refTime) }, small("app"), 5}, // the time of a call ends with it
		{"app", "ref.blob", ":1", func() { l := pids(); syscall.Kill(l[len(l)-1], syscall.SIGSTOP) }, func(r refReply) bool { return !r.OK && r.TooMuch == slowGit() }, 5},
		{"app", "ref.blob", ":1", func() { refTime = time.Minute }, small("app"), 6},
	} {
		if x.first != nil {
			x.first()
		}
		id := marks[x.project][x.mark]
		if id == "" {
			id = strings.Repeat("e", 40)
		}
		m := map[string]any{"call": x.call, "agent": "claude", "project": x.project, "oid": id}
		if x.call == "ref.files" {
			delete(m, "oid")
			m["to"] = id
		}
		if r := refAsk(t, c, m); !x.is(r) || len(pids()) != x.gits {
			t.Errorf("%d: %v: ok %v %q, size %d, commits %s; %d gits, want %d", i, m, r.OK, r.Error, r.Size, r.Commits, len(pids()), x.gits)
		}
	}
	c.Close()
	for _, pid := range pids() {
		for end := time.Now().Add(10 * time.Second); syscall.Kill(pid, 0) == nil; time.Sleep(time.Millisecond) {
			if time.Now().After(end) {
				t.Fatalf("git %d of %v still runs", pid, pids())
			}
		}
	}
}

// What ref.* refuses, each with an error and never with a shorter list.
func TestRefRefused(t *testing.T) {
	s := &Server{Root: t.TempDir()}
	if err := s.Open(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.store.Close() })
	testRepo(t, s.Root, "claude", "app")
	call := refDial(t, s)
	repo := Repo(s.Root, "claude", "app")
	marks := fastImport(t, repo, "blob\nmark :1\ndata 1\nx\ncommit refs/heads/agent/claude/x/y\nmark :2\ncommitter a <a@b> 1700000000 +0000\ndata 0\n\n"+
		"M 100644 :1 a/b\nM 100644 :1 z\n")
	blob, tip := marks[":1"], marks[":2"]
	missing := strings.Repeat("e", 40)
	for _, c := range []struct {
		label string
		m     map[string]any
		want  string
	}{
		{"a missing branch beside x/y", map[string]any{"call": "ref.open", "project": "app", "ref": "refs/heads/agent/claude/x"}, "no_ref"},
		{"a pattern", map[string]any{"call": "ref.open", "project": "app", "ref": "refs/heads/agent/claude/x/*"}, "no_ref"},
		{"a missing repo", map[string]any{"call": "ref.open", "project": "lib", "ref": "refs/heads/main"}, "no_ref"},
		{"a bad project", map[string]any{"call": "ref.open", "project": "../app", "ref": "refs/heads/main"}, "no_ref"},
		{"a list of a bad agent", map[string]any{"call": "ref.list", "agent": "../claude"}, "bad agent"},
		{"after below 0", map[string]any{"call": "ref.list", "after": -1}, "bad after"},
		{"a log of a branch's name", map[string]any{"call": "ref.log", "project": "app", "oid": "refs/heads/agent/claude/x/y"}, "bad oid"},
		{"a log since an option", map[string]any{"call": "ref.log", "project": "app", "oid": tip, "base": "--all"}, "bad oid"},
		{"files of nothing", map[string]any{"call": "ref.files", "project": "app", "from": tip}, "bad oid"},
		{"files since a name", map[string]any{"call": "ref.files", "project": "app", "from": "HEAD", "to": tip}, "bad oid"},
		{"a log of a missing commit", map[string]any{"call": "ref.log", "project": "app", "oid": missing}, "git rev-list: "},
		{"files of a missing commit", map[string]any{"call": "ref.files", "project": "app", "to": missing}, "git cat-file: "},
		{"files of a blob", map[string]any{"call": "ref.files", "project": "app", "to": blob}, "git cat-file: "},
		{"a missing blob", map[string]any{"call": "ref.blob", "project": "app", "oid": missing}, "git cat-file: "},
		{"a commit as a blob", map[string]any{"call": "ref.blob", "project": "app", "oid": tip}, "git cat-file: "},
	} {
		if c.m["agent"] == nil {
			c.m["agent"] = "claude"
		}
		if r := call(c.m); r.OK || !strings.HasPrefix(r.Error, c.want) || len(r.Files)+len(r.Commits)+len(r.Refs) > 0 {
			t.Errorf("%s: %+v, want %q", c.label, r, c.want)
		}
	}
	if r := call(map[string]any{"call": "ref.open", "agent": "claude", "project": "app", "ref": "refs/heads/agent/claude/x/y"}); !r.OK || r.OID != tip {
		t.Errorf("x/y itself: %+v", r)
	}

	// a tree that isn't there: the file before it doesn't pass for the whole list
	part := map[string]any{"call": "ref.files", "agent": "claude", "project": "app", "to": tip}
	if r := call(part); !r.OK || len(r.Files) != 2 {
		t.Fatalf("ref.files: %+v", r)
	}
	lost := gitIn(t, repo, "rev-parse", tip+":a")
	other := fastImport(t, repo, "commit refs/heads/other\nmark :1\ncommitter a <a@b> 1700000000 +0000\ndata 0\n\nM 100644 "+blob+" a.txt\nM 040000 "+lost+" b\n")[":1"]
	drop(t, repo, lost)
	part["to"] = other
	if r := call(part); r.OK || !strings.Contains(r.Error, lost+" is missing") || len(r.Files) != 0 {
		t.Errorf("ref.files with a lost tree: %+v", r)
	}

	// a history with one id too many: each commit counts, and each parent
	next := fastImport(t, repo, "commit refs/heads/next\nmark :1\ncommitter a <a@b> 1700000000 +0000\ndata 0\n\nfrom "+tip+"\n")[":1"]
	defer func(n int) { refWalk = n }(refWalk)
	const long = "has a history of over 2 commits and parents" // rootd tells the person who asks for the review
	for n, want := range map[int]refReply{2: {Error: "git rev-list: " + long, TooMuch: long}, 3: {OK: true, OID: next}} {
		refWalk = n
		if r := call(map[string]any{"call": "ref.open", "agent": "claude", "project": "app", "ref": "refs/heads/next"}); r.OK != want.OK || r.OID != want.OID || r.Error != want.Error || r.TooMuch != want.TooMuch {
			t.Errorf("a history of 3 ids, of at most %d: %+v", n, r)
		}
	}
	deep := fastImport(t, repo, "commit refs/heads/deep\nmark :1\ncommitter a <a@b> 1700000000 +0000\ndata 0\n\nM 100644 "+blob+" "+strings.Repeat("d/", 2049)+"f\n")[":1"]
	const levels = "has directories that are more than 2048 deep in each other"
	if r := call(map[string]any{"call": "ref.files", "agent": "claude", "project": "app", "to": deep}); r.OK || r.Error != "git cat-file: "+levels || r.TooMuch != levels {
		t.Errorf("a tree that is too deep: %+v", r)
	}

	// a repo that the disk doesn't say anything about is no missing one
	testRepo(t, s.Root, "claude", "odd")
	head := filepath.Join(Repo(s.Root, "claude", "odd"), "HEAD")
	if err := errors.Join(os.Remove(head), os.Symlink(head, head)); err != nil {
		t.Fatal(err)
	}
	taint(t, s, "claude/odd", []string{"refs/heads/main"}, nil)
	for _, m := range []map[string]any{{"call": "ref.open", "project": "odd", "ref": "refs/heads/main"}, {"call": "ref.list"}} {
		m["agent"] = "claude"
		if r := call(m); r.OK || !strings.Contains(r.Error, "too many levels of symbolic links") {
			t.Errorf("%v with a disk that fails: %+v", m, r)
		}
	}
	if err := os.Remove(head); err != nil {
		t.Fatal(err)
	}
	if r := call(map[string]any{"call": "ref.list", "agent": "claude"}); !r.OK {
		t.Errorf("ref.list with a repo that is gone: %+v", r)
	}

	// a store that can't be read: a commit without a row would pass for a clean one
	s.store.Close()
	for _, m := range []map[string]any{{"call": "ref.open", "ref": "refs/heads/agent/claude/x/y"}, {"call": "ref.log", "oid": tip}, {"call": "ref.list"}} {
		m["agent"], m["project"] = "claude", "app"
		if r := call(m); r.OK || !strings.Contains(r.Error, "database is closed") {
			t.Errorf("%v without a store: %+v", m, r)
		}
	}

	// a git that hangs
	defer func(d time.Duration, p string) { refTime = d; os.Setenv("PATH", p) }(refTime, os.Getenv("PATH"))
	bin := t.TempDir()
	real, err := exec.LookPath("git")
	if err != nil {
		t.Fatal(err)
	}
	as := func(sh string) { // what a git with one of these words does
		t.Helper()
		if err := os.WriteFile(filepath.Join(bin, "git"), []byte("#!/bin/sh\ncase \"$*\" in "+sh+" esac\nexec '"+real+"' \"$@\"\n"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	as("*rev-list*|*cat-file*) exec sleep 60;;")
	os.Setenv("PATH", bin+":"+os.Getenv("PATH"))
	open := map[string]any{"call": "ref.open", "ref": "refs/heads/agent/claude/x/y"}
	for _, m := range []map[string]any{open, {"call": "ref.log", "oid": tip}, {"call": "ref.files", "to": tip}, {"call": "ref.blob", "oid": blob}} {
		m["agent"], m["project"] = "claude", "app"
		if refTime = 100 * time.Millisecond; m["call"] == "ref.open" {
			refTime = 3 * time.Second // its git for-each-ref has to end in time
		}
		if r := call(m); r.OK || r.TooMuch != slowGit() {
			t.Errorf("%v with a git that hangs: %+v", m, r)
		}
	}
	as("*for-each-ref*) exec sleep 60;;")
	if r := call(open); r.OK || r.Error != "git for-each-ref took over 100ms" {
		t.Errorf("%v with a git that hangs: %+v", open, r)
	}
	// a git that lists a commit before its parent: that one would count too late
	refTime = time.Minute
	as("*--parents*) echo " + next + " " + tip + "; echo " + tip + "; exit;;")
	if r := call(open); r.OK || r.Error != "git rev-list: git listed the commit "+next+" before its parent "+tip {
		t.Errorf("a list in the wrong order: %+v", r)
	}
}

// slowGit is what a call says of a git that took over refTime, as rootd tells it to the person who asks for the review.
func slowGit() string {
	return "takes too long to read (agentbox stops a git after " + refTime.String() + ")"
}

// A client that hangs up ends the git of its call, and a call whose client is gone starts none: the review that somebody ended with
// Ctrl-C and began again would have to wait for both.
func TestRefHungUp(t *testing.T) {
	s := &Server{Root: t.TempDir()}
	if err := s.Open(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.store.Close() })
	var blob string
	for _, p := range []string{"app", "lib"} {
		testRepo(t, s.Root, "claude", p)
		blob = fastImport(t, Repo(s.Root, "claude", p), "blob\nmark :1\ndata 2\na\n\ncommit refs/heads/main\nmark :2\ncommitter a <a@b> 1700000000 +0000\ndata 0\n\n")[":1"]
	}
	defer func(d time.Duration) { refTime = d }(refTime)
	refTime = 15 * time.Second
	conn := refConns(t, s)
	taint(t, s, "claude/app", []string{"refs/heads/main"}, nil)
	for word, m := range map[string]map[string]any{
		"rev-list":               {"call": "ref.open", "ref": "refs/heads/main"},
		"cat-file":               {"call": "ref.blob", "oid": blob},
		"for-each-ref":           {"call": "ref.open", "ref": "refs/heads/main"},
		"for-each-ref of a list": {"call": "ref.list"},
	} {
		t.Run(word, func(t *testing.T) { // PATH has the real git again after it
			git, _, _ := strings.Cut(word, " ")
			pids := slowGitAt(t, "*app.git*"+git+"*) echo $$ >>\"$0.pids\"; exec sleep 60;; *app.git*) echo 0 >>\"$0.pids\";;")
			m["agent"], m["project"] = "claude", "app"
			b, _ := json.Marshal(m)
			runs := conn()
			runs.Write(append(b, '\n'))
			var gits []int // that the first call starts: the last one hangs
			for end := time.Now().Add(10 * time.Second); len(gits) == 0 || gits[len(gits)-1] == 0; gits = pids() {
				if time.Now().After(end) {
					t.Fatal("no git hangs")
				}
				time.Sleep(time.Millisecond)
			}
			start := time.Now()
			runs.Close()
			c := conn()
			r := refAsk(t, c, map[string]any{"call": "ref.open", "agent": "claude", "project": "lib", "ref": "refs/heads/main"})
			c.Close()
			if took, l := time.Since(start), pids(); !r.OK || len(l) != len(gits) || took > 10*time.Second {
				t.Errorf("the next review: ok %v %s after %v; %d gits, and %d after the first call", r.OK, r.Error, took, len(l), len(l)-len(gits))
			}
			if syscall.Kill(gits[len(gits)-1], 0) == nil {
				t.Error("the git of the call whose client hung up still runs")
			}
			gone, hangUp := context.WithCancel(context.Background())
			hangUp()
			if rep := s.control(gone, b, new(objects)); rep["ok"] != false || len(pids()) != len(gits) {
				t.Errorf("a call whose client is gone: %v, and it started %d gits", rep, len(pids())-len(gits))
			}
		})
	}
}

// A connection of svc-git.sock ends when its client asks nothing for ctlIdle, and not while a call takes longer than that.
func TestControlIdle(t *testing.T) {
	s := &Server{Root: t.TempDir(), ctlIdle: 500 * time.Millisecond}
	if err := s.Open(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.store.Close() })
	testRepo(t, s.Root, "claude", "app")
	fastImport(t, Repo(s.Root, "claude", "app"), "commit refs/heads/main\nmark :1\ncommitter a <a@b> 1700000000 +0000\ndata 0\n\n")
	slowGitAt(t, "*rev-list*) sleep 1;;")
	c := refConns(t, s)()
	defer c.Close()
	for i := range 2 {
		if r := refAsk(t, c, map[string]any{"call": "ref.open", "agent": "claude", "project": "app", "ref": "refs/heads/main"}); !r.OK {
			t.Errorf("call %d, which takes 2 s: %+v", i, r)
		}
	}
	c.SetReadDeadline(time.Now().Add(10 * time.Second))
	if n, err := c.Read(make([]byte, 1)); err != io.EOF {
		t.Errorf("an idle connection: %d bytes, %v, want its end", n, err)
	}
}

// slowGitAt puts a git first in PATH that does what sh says, a branch of a shell's case, for some words, and then is the real one. pids
// are what the branch wrote to $0.pids.
func slowGitAt(t *testing.T, sh string) (pids func() []int) {
	t.Helper()
	real, err := exec.LookPath("git")
	if err != nil {
		t.Fatal(err)
	}
	git := filepath.Join(t.TempDir(), "git")
	if err := os.WriteFile(git, []byte("#!/bin/sh\ncase \"$*\" in "+sh+" esac\nexec '"+real+"' \"$@\"\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", filepath.Dir(git)+":"+os.Getenv("PATH"))
	return func() (l []int) {
		b, _ := os.ReadFile(git + ".pids")
		for _, w := range strings.Fields(string(b)) {
			n, _ := strconv.Atoi(w)
			l = append(l, n)
		}
		return l
	}
}

// Two calls never have a git at a time, on whatever connections: one can take 1 GiB of memory.
func TestRefOneAtATime(t *testing.T) {
	s := &Server{Root: t.TempDir()}
	if err := s.Open(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.store.Close() })
	testRepo(t, s.Root, "claude", "app")
	call := refDial(t, s)
	tip := fastImport(t, Repo(s.Root, "claude", "app"), "commit refs/heads/main\nmark :1\ncommitter a <a@b> 1700000000 +0000\ndata 0\n\n")[":1"]
	bin := t.TempDir()
	real, err := exec.LookPath("git")
	if err != nil {
		t.Fatal(err)
	}
	log := filepath.Join(bin, "log")
	if err := os.WriteFile(filepath.Join(bin, "git"), []byte("#!/bin/sh\necho start >>'"+log+"'\nsleep 0.05\n'"+real+"' \"$@\"\ns=$?\necho end >>'"+log+"'\nexit $s\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+":"+os.Getenv("PATH"))
	var wg sync.WaitGroup
	for range 4 {
		wg.Go(func() {
			if r := call(map[string]any{"call": "ref.open", "agent": "claude", "project": "app", "ref": "refs/heads/main"}); !r.OK || r.OID != tip {
				t.Errorf("%+v", r)
			}
		})
	}
	wg.Wait()
	b, err := os.ReadFile(log)
	if got, want := string(b), strings.Repeat("start\nend\n", 4*3); err != nil || got != want { // for-each-ref and two rev-lists
		t.Errorf("%v\n%s", err, got)
	}
}

// treeEntry is an entry of a tree object.
func treeEntry(mode, name, id string) string {
	raw, err := hex.DecodeString(id)
	if err != nil {
		panic(err)
	}
	return mode + " " + name + "\x00" + string(raw)
}

// putObject writes an object that git's own commands don't make.
func putObject(t *testing.T, repo, kind, text string) string {
	t.Helper()
	c := exec.Command("git", "-C", repo, "hash-object", "-w", "-t", kind, "--literally", "--stdin")
	c.Env, c.Stdin = Env(), strings.NewReader(text)
	out, err := c.CombinedOutput()
	if err != nil {
		t.Fatalf("hash-object: %v\n%s", err, out)
	}
	return strings.TrimSpace(string(out))
}

// #956: whatever a push takes, a review reads. The push is real, with every kind of object in it that git takes although it never
// writes one: one that a review couldn't read would leave main without one for good, once it is merged.
func TestRefReadsWhatAPushTakes(t *testing.T) {
	b := newHTTPBox(t)
	call := refDial(t, b.s)
	w := t.TempDir()
	gitIn(t, w, "init", "-q", "-b", "main")
	first := commit(t, w, "root.txt", "root\n")
	push := func(oid, branch string, tainted bool) {
		t.Helper()
		b.taintedPush = tainted
		if out, err := gitTry(w, []string{"GIT_TERMINAL_PROMPT=0"}, "push", b.url+"/app", oid+":refs/heads/agent/claude/"+branch); err != nil {
			t.Fatalf("push %s: %v\n%s", branch, err, out)
		}
	}
	push(first, "clean", false)
	blob := putObject(t, w, "blob", "hi\n")
	dir := putObject(t, w, "tree", treeEntry("100644", "f", blob))
	other := strings.Repeat("ab", 20)
	odd := putObject(t, w, "tree", strings.Join([]string{treeEntry("100600", "a", blob), treeEntry("107777", "b", blob), treeEntry("120001", "c", blob), treeEntry("140000", "d", other),
		treeEntry("1000100644", "e", blob), treeEntry("40755", "f", dir), treeEntry("200040000", "g", dir), treeEntry("1", "h", other), treeEntry(strings.Repeat("7", 60), "i", other)}, ""))
	const who = "A <a@b> 9223372036854775807 +0000"
	second := putObject(t, w, "commit", "tree "+strings.ToUpper(odd)+"\nparent "+strings.ToUpper(first)+"\nauthor "+who+"\ncommitter "+who+"\ncommitter "+who+"\nparent "+first+
		"\nencoding UTF-7\n x\n\n+AEk-\r\n")
	third := putObject(t, w, "commit", "tree "+dir+"\nparent "+second+"\nparent "+second+"\nauthor "+who+"\ncommitter "+who+"\n")
	push(third, "odd", true)

	r := call(map[string]any{"call": "ref.open", "agent": "claude", "project": "app", "ref": "refs/heads/agent/claude/odd"})
	if !r.OK || r.OID != third || r.Base != first || string(r.Commits) != "2" {
		t.Fatalf("ref.open: %+v", r)
	}
	log := refCommitsOf(t)(call(map[string]any{"call": "ref.log", "agent": "claude", "project": "app", "oid": third, "base": first, "limit": 9}))
	const at = "9223372036854775807 +0000"
	if want := []refLogged{{OID: second, Parents: []string{first}, Author: "A <a@b>", AuthorTime: at, Headers: "committer " + who + "\nparent " + first + "\nencoding UTF-7\n x\n", Message: "+AEk-\r\n", Tainted: true},
		{OID: third, Parents: []string{second, second}, Author: "A <a@b>", AuthorTime: at, Tainted: true}}; fmt.Sprintf("%+v", log) != fmt.Sprintf("%+v", want) {
		t.Errorf("ref.log:\n%+v\nwant\n%+v", log, want)
	}
	var got []string
	for _, f := range call(map[string]any{"call": "ref.files", "agent": "claude", "project": "app", "from": first, "to": second}).Files {
		got = append(got, strings.Join([]string{f.Path, f.Status, f.NewMode}, " "))
	}
	if want := []string{"a added 100600", "b added 107777", "c added 120001", "d added 140000", "e added 300644", "f added 40755", "f/f added 100644", "g added 240000", "g/f added 100644",
		"h added 1", "i added 377777", "root.txt deleted "}; !slices.Equal(got, want) {
		t.Errorf("ref.files:\n%q\nwant\n%q", got, want)
	}
}

// drop takes the object id out of repo, whose objects then are all loose.
func drop(t *testing.T, repo, id string) {
	t.Helper()
	packs, _ := filepath.Glob(filepath.Join(repo, "objects", "pack", "*.pack"))
	for _, p := range packs {
		b, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		os.Remove(p)
		os.Remove(strings.TrimSuffix(p, ".pack") + ".idx")
		c := exec.Command("git", "-C", repo, "unpack-objects", "-q")
		c.Env, c.Stdin = Env(), bytes.NewReader(b)
		if out, err := c.CombinedOutput(); err != nil {
			t.Fatalf("unpack-objects: %v\n%s", err, out)
		}
	}
	if err := os.Remove(filepath.Join(repo, "objects", id[:2], id[2:])); err != nil {
		t.Fatal(err)
	}
}
