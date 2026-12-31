package rootd

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/user"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"testing/iotest"
	"time"

	"agentbox/internal/approval"
	"agentbox/internal/git"
	"agentbox/internal/ids"
	"agentbox/internal/rootd/accounts"
)

// cloneRig is a box whose real agentbox-git finds a bundle where rootd puts it, and a person's own clone of a project with two commits.
type cloneRig struct {
	*reviewRig
	clone string
	// check gets the answer to each bundle.check on its way to rootd, and gives what rootd gets: nil for the end of the connection
	check atomic.Pointer[func(answer []byte) []byte]
}

func newCloneRig(t *testing.T) *cloneRig {
	t.Helper()
	r := &cloneRig{reviewRig: newReviewRig(t), clone: t.TempDir()}
	r.gitFn = func(m map[string]any) (map[string]any, error) { return svcCallFor("git", m, time.Minute) }
	must(t, os.Symlink(r.repos, filepath.Join(r.s.attachRoot(), "git")))
	gitIn(t, r.clone, "init", "-q", "-b", "main")
	r.commit(t, "one")
	r.commit(t, "two")
	gitVia(t, func(asked map[string]any, answer []byte) []byte {
		if f := r.check.Load(); f != nil && asked["call"] == "bundle.check" {
			return (*f)(answer)
		}
		return answer
	})
	return r
}

// commit adds a file to the branch that the clone is on, and gives its commit.
func (r *cloneRig) commit(t *testing.T, file string) string {
	t.Helper()
	must(t, os.WriteFile(filepath.Join(r.clone, file), []byte(file+"\n"), 0o644))
	gitIn(t, r.clone, "add", file)
	gitIn(t, r.clone, "commit", "-q", "-m", file)
	return gitIn(t, r.clone, "rev-parse", "HEAD")
}

// bundle is what git bundle create writes for refs of the clone.
func (r *cloneRig) bundle(t *testing.T, refs ...string) []byte {
	t.Helper()
	file := filepath.Join(t.TempDir(), "b")
	gitIn(t, r.clone, append([]string{"bundle", "create", "-q", file}, refs...)...)
	b, err := os.ReadFile(file)
	must(t, err)
	return b
}

// send is agentbox repo import of b into agent's repo, whose first bytes come with the request.
func (r *cloneRig) send(t *testing.T, agent, repo string, b []byte) *reviewer {
	t.Helper()
	first := min(100, len(b))
	v := keepsConn(t, peer{uid: uint32(os.Getuid())}, func(c net.Conn, p peer) {
		r.s.importRepo(c, p, request{Op: opRepoImport, Agent: agent, Repo: repo}, b[:first])
	})
	go func() {
		v.c.Write(b[first:])
		v.c.CloseWrite()
	}()
	return v
}

// imports is the row of an import of the clone's main into claude's repo.
func (r *cloneRig) imports(t *testing.T, repo string) string {
	t.Helper()
	return pendingID(t, r.send(t, "claude", repo, r.bundle(t, "main")).last())
}

// incoming are the ids whose bundle is still there.
func (r *cloneRig) incoming(t *testing.T) (ids []string) {
	t.Helper()
	es, err := os.ReadDir(filepath.Join(r.repos, git.IncomingName))
	if !errors.Is(err, os.ErrNotExist) {
		must(t, err)
	}
	for _, e := range es {
		ids = append(ids, e.Name())
	}
	return ids
}

// main is the commit of main in claude's repo, "" if there is none.
func (r *cloneRig) main(t *testing.T, repo string) string {
	t.Helper()
	tip, err := git.Tip(git.Repo(r.repos, "claude", repo), "refs/heads/main")
	if _, gone := os.Stat(git.Repo(r.repos, "claude", repo)); gone == nil {
		must(t, err)
	}
	return tip
}

// rows is how many imports have a row.
func (r *cloneRig) rows(t *testing.T) (n int) {
	t.Helper()
	must(t, r.s.db.QueryRow(`SELECT count(*) FROM pending WHERE json_extract(op, '$.name')=?`, opRepoImport).Scan(&n))
	return n
}

// #974: a branch of a person's clone becomes main of an agent's new repo once an approver has signed it, who types the whole id of its
// commit. The second time the same command brings main up to date, and once main is there it asks for nothing. The bundle stays while its
// row waits, and goes with the next sweep after it. Nothing of it is a taint.
func TestRepoImport(t *testing.T) {
	r := newCloneRig(t)
	me, err := user.Current()
	must(t, err)
	at := ""
	for _, c := range []struct{ commits, files int }{{2, 2}, {1, 3}} {
		if at != "" {
			r.commit(t, "three")
		}
		oid := gitIn(t, r.clone, "rev-parse", "main")
		last := r.send(t, "claude", "website", r.bundle(t, "main")).last()
		id := pendingID(t, last)
		if want := strings.TrimSpace(string(encode(reply{"ok": true, "branch": "refs/heads/main", "oid": oid, "main": at, "commits": c.commits, "files": c.files,
			"pending": id, "h": r.hOf(id)}))); last != want {
			t.Errorf("the answer is %s\nwant %s", last, want)
		}
		page := r.shownFor(t, id)
		if !slices.Equal(page.Header[1:], []string{"requested by human:" + me.Username, "agent claude"}) || len(page.Prompts) != 1 || page.Prompts[0].Want != oid ||
			!slices.Contains(page.Fields, "git rev-parse refs/heads/main in your own clone must print the same id") ||
			!slices.Contains(page.Fields, fmt.Sprint("bound commits: ", c.commits)) || !slices.Contains(page.Fields, fmt.Sprint("bound files: ", c.files)) {
			t.Errorf("the page: %q, %q, %q", page.Header, page.Fields, page.Prompts)
		}
		r.s.sweep()
		if r.main(t, "website") != at || !slices.Equal(r.incoming(t), []string{id}) {
			t.Errorf("before the signature main is at %q, and there are the bundles of %q", r.main(t, "website"), r.incoming(t))
		}
		var rep reply
		_, records := r.did(func() { rep = r.approve(t, id) })
		if rep["state"] != "executed" || jsonOf(rep["result"]) != `{"oid":"`+oid+`"}` || r.main(t, "website") != oid {
			t.Errorf("the approval: %v, main is at %s, want %s", rep, r.main(t, "website"), oid)
		}
		if want := []string{"INTENT repo.import admin  map[]", "RESULT executed"}; !slices.Equal(records, want) {
			t.Errorf("the audit has %q, want %q", records, want)
		}
		if b := r.body("INTENT", id); b["agent"] != "claude" || jsonOf(b["args"]) != `{"agent":"claude","oid":"`+oid+`","repo":"website"}` {
			t.Errorf("its INTENT: %v", b)
		}
		if r.s.sweep(); len(r.incoming(t)) > 0 {
			t.Errorf("after it there are the bundles of %q", r.incoming(t))
		}
		at = oid
	}
	last := r.send(t, "claude", "website", r.bundle(t, "main")).last()
	if want := `{"branch":"refs/heads/main","main":"` + at + `","oid":"` + at + `","ok":true}`; last != want || r.rows(t) != 2 || len(r.incoming(t)) > 0 {
		t.Errorf("the same commit again: %s, %d rows, the bundles of %q", last, r.rows(t), r.incoming(t))
	}
	old := gitIn(t, r.clone, "rev-parse", "main^")
	gitIn(t, r.clone, "branch", "old", old)
	last = r.send(t, "claude", "website", r.bundle(t, "old")).last()
	if want := `{"branch":"refs/heads/old","main":"` + at + `","oid":"` + old + `","ok":true}`; last != want || r.rows(t) != 2 || len(r.incoming(t)) > 0 {
		t.Errorf("a commit before it: %s, %d rows, the bundles of %q", last, r.rows(t), r.incoming(t))
	}
}

// #974: an import that can't be ends with one reason, and leaves no row, no bundle and no repo. So does one whose agent goes while
// agentbox-git looks, and one whose client does. After each of them the same bundle goes in.
func TestRepoImportRefused(t *testing.T) {
	r := newCloneRig(t)
	good := r.bundle(t, "main")
	lower(t, &maxBundle, 1<<20)
	oid := gitIn(t, r.clone, "rev-parse", "main")
	says := func(old, new string) func([]byte) []byte {
		return func(answer []byte) []byte {
			if !bytes.Contains(answer, []byte(old)) {
				t.Errorf("agentbox-git doesn't say %s: %s", old, answer)
			}
			return bytes.Replace(answer, []byte(old), []byte(new), 1)
		}
	}
	then := func(do func()) func([]byte) []byte { return func(answer []byte) []byte { do(); return answer } }
	answers := func(line string) func([]byte) []byte { return func([]byte) []byte { return []byte(line + "\n") } }
	const shown = `\x1b[2J/(a name holding a github-pat)`
	retire := func() {
		_, err := accounts.Retire(r.s.db, "claude", time.Now(), retireRows("claude"))
		must(t, err)
	}
	back := func() {
		if _, err := accounts.Lookup(r.s.db, "claude"); err != nil {
			_, err := accounts.Add(r.s.db, "claude", 0, time.Now())
			must(t, err)
		}
	}
	fence := func() { r.s.fenced.Store(true) }
	const name = "a repo's name has 1 to 64 lower-case letters, digits, - and _, and begins with a letter or a digit"
	for _, c := range []struct {
		name, agent, repo string
		sent              []byte
		before            func()
		check             func([]byte) []byte
		word, detail      string // the start of the detail
	}{
		{name: "nothing comes", word: "no_bundle", detail: "nothing came. If git bundle create printed an error on your laptop, that is why"},
		{name: "a byte too many", sent: make([]byte, 1<<20+1), word: "too_large", detail: "the bundle has more than 1 MiB, and the box takes no more, as in a push"},
		{name: "as many as it takes", sent: make([]byte, 1<<20), word: "bad_bundle", detail: "what came is no git bundle: "},
		{name: "a capital letter", repo: "Website", sent: good, word: "bad_repo", detail: name},
		{name: "a path", repo: "../website", sent: good, word: "bad_repo", detail: name},
		{name: "no name", repo: "-", sent: good, word: "bad_repo", detail: name},
		{name: "no such agent", agent: "codex", sent: good, word: "no_agent"},
		{name: "a retired agent", sent: good, before: retire, word: "no_agent"},
		{name: "the quota fence", sent: good, before: fence, word: "quota_fence"},
		{name: "two branches", sent: r.bundle(t, "main", "HEAD"), word: "one_branch", detail: "the bundle must have one branch"},
		{name: "agentbox-git is down", sent: good, before: func() { svcDir = t.TempDir() }, word: "git_unavailable", detail: "dial unix"},
		{name: "agentbox-git stops", sent: good, check: func([]byte) []byte { return nil }, word: "git_unavailable", detail: "EOF"},
		{name: "an answer without a branch", sent: good, check: says(`"branch":"refs/heads/main"`, `"branch":""`), word: "git_unavailable", detail: "its answer has no right commit"},
		{name: "an answer with half an id", sent: good, check: says(oid, oid[:20]), word: "git_unavailable", detail: "its answer has no right commit"},
		{name: "an answer with an odd main", sent: good, check: says(`"main":""`, `"main":"x"`), word: "git_unavailable", detail: "its answer has no right commit"},
		{name: "an answer with no commits", sent: good, check: says(`"commits":2`, `"commits":-2`), word: "git_unavailable", detail: "its answer has no right commits"},
		{name: "an answer with no files", sent: good, check: says(`"files":2`, `"file":2`), word: "git_unavailable", detail: "its answer has no right files"},
		{name: "an odd error", sent: good, check: answers(`{"error":` + jsonOf(hostileNames) + `,"ok":false}`), word: "git_unavailable", detail: shown},
		{name: "an odd refusal", sent: good, check: answers(`{"detail":` + jsonOf(hostileNames) + `,"ok":false,"refused":"bad_bundle"}`), word: "bad_bundle", detail: shown},
		{name: "the agent goes meanwhile", sent: good, check: then(retire), word: "no_agent"},
		{name: "another agent gets its name", sent: good, check: then(func() { retire(); back() }), word: "no_agent"},
		{name: "the fence comes meanwhile", sent: good, check: then(fence), word: "quota_fence"},
	} {
		dir := svcDir
		if c.before != nil {
			c.before()
		}
		if c.check != nil {
			r.check.Store(&c.check)
		}
		if c.agent == "" {
			c.agent = "claude"
		}
		if c.repo == "" {
			c.repo = "website"
		}
		last := r.send(t, c.agent, c.repo, c.sent).last()
		want := strings.TrimSuffix(refusal(c.word, c.detail), `","ok":false,"reason":"`+c.word+`"}`)
		if !strings.HasPrefix(last, want) || !strings.HasSuffix(last, `","ok":false,"reason":"`+c.word+`"}`) {
			t.Errorf("%s: %s\nwant %s", c.name, last, refusal(c.word, c.detail))
		}
		svcDir = dir
		r.s.fenced.Store(false)
		r.check.Store(nil)
		back()
		if r.rows(t) > 0 || len(r.incoming(t)) > 0 || r.main(t, "website") != "" {
			t.Errorf("%s: %d rows, the bundles of %q, and main is at %q", c.name, r.rows(t), r.incoming(t), r.main(t, "website"))
		}
	}

	v := keepsConn(t, peer{uid: 4_000_000_000}, func(c net.Conn, p peer) {
		r.s.importRepo(c, p, request{Op: opRepoImport, Agent: "claude", Repo: "website"}, good)
	})
	if last := v.last(); !strings.Contains(last, "uid 4000000000 names no user on this box") || r.rows(t) > 0 {
		t.Errorf("a uid with no user: %s, %d rows", last, r.rows(t))
	}
	full := errors.New("no space left on device")
	id := ids.New(ids.Pending)
	if err := r.s.putBundle(id, io.MultiReader(bytes.NewReader(good[:100]), iotest.ErrReader(full))); err != full {
		t.Errorf("half a bundle: %v", err)
	}
	must(t, r.s.dropBundle(id))
	v = r.send(t, "claude", "website", nil)
	<-v.ended
	v = keepsConn(t, peer{uid: uint32(os.Getuid())}, func(c net.Conn, p peer) {
		r.s.importRepo(c, p, request{Op: opRepoImport, Agent: "claude", Repo: "website"}, good[:100])
	})
	if !eventually(func() bool { return len(r.incoming(t)) == 1 }) {
		t.Error("no bundle comes in")
	}
	v.hangUp()
	if r.rows(t) > 0 || len(r.incoming(t)) > 0 {
		t.Errorf("a client that goes in the middle of its bundle: %d rows, the bundles of %q", r.rows(t), r.incoming(t))
	}
	wait := reviewSend
	reviewSend = 200 * time.Millisecond
	v = keepsConn(t, peer{uid: uint32(os.Getuid())}, func(c net.Conn, p peer) {
		r.s.importRepo(c, p, request{Op: opRepoImport, Agent: "claude", Repo: "website"}, good[:100])
	})
	last := v.last()
	reviewSend = wait
	if !strings.HasPrefix(last, `{"error":"nothing came for 200ms, so the box has ended the call. `) || !strings.HasSuffix(last, `"reason":"silent"}`) || r.rows(t) > 0 || len(r.incoming(t)) > 0 {
		t.Errorf("a client that sends nothing more: %s, %d rows, the bundles of %q", last, r.rows(t), r.incoming(t))
	}
	stops := func([]byte) []byte {
		r.s.reviews.mu.Lock()
		defer r.s.reviews.mu.Unlock()
		for v := range r.s.reviews.open {
			v.end(errStopping)
		}
		return nil
	}
	v = keepsConn(t, peer{uid: uint32(os.Getuid())}, func(c net.Conn, p peer) {
		r.s.importRepo(c, p, request{Op: opRepoImport, Agent: "claude", Repo: "website"}, good[:100])
	})
	if !eventually(func() bool { return len(r.incoming(t)) == 1 }) {
		t.Error("no bundle comes in")
	}
	stops(nil)
	if last := v.last(); last != jsonOf(cutOff) || len(r.incoming(t)) > 0 {
		t.Errorf("rootd stops while a bundle comes in: %s, the bundles of %q", last, r.incoming(t))
	}
	// whoever closes with something unread gives rootd's read an error of its own
	cli, srv := unixPair(t)
	_, err := srv.Write([]byte("x"))
	must(t, err, cli.Close())
	ctx, stop := context.WithCancelCause(t.Context())
	if _, err := (fromClient{&openReview{c: srv, ctx: ctx, stop: stop}}).Read(make([]byte, 1)); err != errHungUp {
		t.Errorf("a client that closes with something unread: %v", err)
	}
	var looks *reviewer
	started := make(chan bool)
	gone := func(answer []byte) []byte { <-started; looks.hangUp(); return answer }
	r.check.Store(&gone)
	looks = r.send(t, "claude", "website", good)
	close(started)
	<-looks.ended
	r.check.Store(nil)
	if r.rows(t) > 0 || len(r.incoming(t)) > 0 {
		t.Errorf("a client that goes while agentbox-git looks: %d rows, the bundles of %q", r.rows(t), r.incoming(t))
	}
	r.check.Store(&stops)
	if last := r.send(t, "claude", "website", good).last(); last != jsonOf(cutOff) || len(r.incoming(t)) > 0 {
		t.Errorf("rootd stops while agentbox-git looks: %s, the bundles of %q", last, r.incoming(t))
	}
	r.check.Store(nil)
	r.s.stopping.Store(true)
	if last := r.send(t, "claude", "website", good).last(); !strings.Contains(last, `"reason":"stopping"`) || len(r.incoming(t)) > 0 {
		t.Errorf("while rootd stops: %s, the bundles of %q", last, r.incoming(t))
	}
	r.s.stopping.Store(false)
	if _, rep := (gitOp{opRepoImport}).Bind(r.s, nil, nil); !strings.Contains(jsonOf(rep), "never_available") {
		t.Errorf("an agent that asks for it: %v", rep)
	}

	if rep := r.approve(t, r.imports(t, "website")); rep["state"] != "executed" || r.main(t, "website") != oid {
		t.Errorf("the good one: %v, main is at %q", rep, r.main(t, "website"))
	}
}

// #974: what an approver signs is one commit for one repo of one agent, with main as it was. Another value anywhere gives another hash,
// and a signature is good for its own row only. If main moves before the effect, the import ends stale and main stays where it moved to.
func TestRepoImportSigned(t *testing.T) {
	r := newCloneRig(t)
	id := r.imports(t, "website")
	hash := func(p *approval.P) string {
		t.Helper()
		b, err := p.Canonical()
		must(t, err)
		return approval.HashHex(b)
	}
	if hash(r.pOf(t, id)) != r.hOf(id) {
		t.Fatal("the hash of the row isn't that of its P")
	}
	for _, change := range []func(p *approval.P){
		func(p *approval.P) { p.Args["agent"] = "codex" }, func(p *approval.P) { p.Args["repo"] = "other" }, func(p *approval.P) { p.Args["oid"] = oidA },
		func(p *approval.P) { p.Bound["project"] = "other" }, func(p *approval.P) { p.Bound["branch"] = "refs/heads/x" },
		func(p *approval.P) { p.Bound["oid"] = oidA }, func(p *approval.P) { p.Bound["dstOid"] = oidA }, func(p *approval.P) { p.Agent = "codex" },
	} {
		p := r.pOf(t, id)
		if change(p); hash(p) == r.hOf(id) {
			t.Errorf("%v %v of agent %s has the same hash", p.Args, p.Bound, p.Agent)
		}
	}
	other := r.imports(t, "other")
	if rep := r.s.pendingAdmin(request{Op: "pending.approve", ID: other, Sig: r.sign(t, r.key, id, approval.Namespace)}, "boxadmin:admin"); rep["ok"] == true {
		t.Errorf("the signature of another import: %v", rep)
	}

	oid := gitIn(t, r.clone, "rev-parse", "main")
	first := gitIn(t, r.clone, "rev-parse", "main^")
	moves := func(repo, to string) {
		gitIn(t, r.clone, "push", "-q", "-f", git.Repo(r.repos, "claude", repo), to+":refs/heads/main")
	}
	stale := func(name, repo, row string, intents int, main string) {
		t.Helper()
		id := r.imports(t, repo)
		if name == "it moves before the signature" || name == "someone makes the repo" {
			if name == "someone makes the repo" {
				r.repo(t, repo)
			}
			moves(repo, main)
		} else {
			git := r.gitFn
			defer func() { r.gitFn = git }()
			r.gitFn = func(m map[string]any) (map[string]any, error) {
				if m["call"] == "exec" {
					moves(repo, main)
				}
				return git(m)
			}
		}
		rep := r.approve(t, id)
		if r.rowKind(id) != "ask "+row+" -" || r.intents(id) != intents || r.main(t, repo) != main {
			t.Errorf("%s: %v, the row %q, %d INTENTs, main is at %s", name, rep, r.rowKind(id), r.intents(id), r.main(t, repo))
		}
	}
	stale("someone makes the repo", "made", "refused STALE:ref_moved", 0, first)
	r.repo(t, "moved")
	moves("moved", first)
	aside := gitIn(t, r.clone, "commit-tree", "-p", first, "-m", "aside", first+"^{tree}")
	stale("it moves before the signature", "moved", "refused STALE:ref_moved", 0, aside)
	moves("moved", first)
	stale("it moves before the effect", "moved", "failed STALE:ref_moved", 1, aside)

	// what agentbox-git says of a failure is for the person who sent the branch
	service := r.gitFn
	r.gitFn = func(m map[string]any) (map[string]any, error) {
		if m["call"] == "exec" {
			return map[string]any{"ok": false, "failed": true, "detail": hostileNames}, nil
		}
		return service(m)
	}
	id = r.imports(t, "fails")
	r.approve(t, id)
	r.gitFn = service
	if rep := r.s.pendingGet(id); rep["state"] != "failed" || rep["reason"] != "EFFECT_FAILED" || rep["error"] != `\x1b[2J/(a name holding a github-pat)` {
		t.Errorf("a failed import: %v, %v, %v", rep["state"], rep["reason"], rep["error"])
	}

	// two that wait: the first one signed wins
	moves("moved", first)
	one, two := r.imports(t, "moved"), r.imports(t, "moved")
	if rep := r.approve(t, two); rep["state"] != "executed" || r.main(t, "moved") != oid {
		t.Errorf("the second of two: %v, main is at %s", rep, r.main(t, "moved"))
	}
	if r.approve(t, one); r.rowKind(one) != "ask refused STALE:ref_moved -" || r.main(t, "moved") != oid {
		t.Errorf("then the first: %q, main is at %s", r.rowKind(one), r.main(t, "moved"))
	}
}

// #974: rootd or agentbox-git stops in the middle of an import's effect. After the next start main has the old or the new commit, the row
// says which, no bundle is left, and the same import works again if it failed.
func TestRepoImportCrash(t *testing.T) {
	lost := errors.New("the connection to agentbox-git is lost")
	for _, c := range []struct {
		name, point string // of rootd, "" for agentbox-git
		after       bool   // agentbox-git stops after main moved
		row         string
		moved       bool
	}{
		{"rootd, before its INTENT", "pending.claimed", false, "refused BUSY", false},
		{"rootd, before the effect", "pending.intent", false, "failed EFFECT_FAILED", false},
		{"rootd, after the effect", "pending.effect", false, "executed ", true},
		{"agentbox-git, before main moves", "", false, "failed EFFECT_FAILED", false},
		{"agentbox-git, after main moved", "", true, "executed ", true},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := newCloneRig(t)
			first, oid := gitIn(t, r.clone, "rev-parse", "main^"), gitIn(t, r.clone, "rev-parse", "main")
			gitIn(t, r.clone, "push", "-q", r.repo(t, "website"), first+":refs/heads/main")
			id := r.imports(t, "website")
			var fired func() bool
			git := r.gitFn
			if c.point != "" {
				fired = r.crashAt(c.point)
			} else {
				var down atomic.Bool
				fired = down.Load
				r.gitFn = func(m map[string]any) (map[string]any, error) {
					if m["call"] == "exec" {
						if c.after {
							git(m)
						}
						down.Store(true)
					}
					if down.Load() {
						return nil, lost
					}
					return git(m)
				}
			}
			r.approveOnly(t, r.key, id)
			if r.wait(); !fired() {
				t.Fatal("nothing stopped")
			}
			if state, _ := r.state(id); state != "executing" || !slices.Equal(r.incoming(t), []string{id}) {
				t.Errorf("then the row is %s, and there are the bundles of %q", state, r.incoming(t))
			}
			r.gitFn = git
			r.restart()
			main := map[bool]string{true: oid, false: first}[c.moved]
			if r.rowKind(id) != "ask "+c.row+" -" || r.main(t, "website") != main || len(r.incoming(t)) > 0 {
				t.Errorf("after the restart the row is %q, main is at %s, want %s, and there are the bundles of %q", r.rowKind(id), r.main(t, "website"), main, r.incoming(t))
			}
			if intent, status, err := r.s.opState(id); err != nil || intent != (c.point != "pending.claimed") || intent && status != strings.Fields(c.row)[0] {
				t.Errorf("auditd has an INTENT: %v, with the RESULT %q, %v", intent, status, err)
			}
			if c.moved {
				return
			}
			if rep := r.s.pendingGet(id); strings.HasPrefix(c.row, "failed") && rep["error"] != "the import was cut off, and main is as it was: run it again" {
				t.Errorf("the person reads %v", rep["error"])
			}
			if rep := r.approve(t, r.imports(t, "website")); rep["state"] != "executed" || r.main(t, "website") != oid {
				t.Errorf("the next one: %v, main is at %s", rep, r.main(t, "website"))
			}
		})
	}
}

// #974: a sweep removes the bundle of each import that is over, whatever its row says, or if rootd stopped before there was a row. It
// leaves those that wait or run, and one that is just coming in.
func TestRepoImportSwept(t *testing.T) {
	r := newCloneRig(t)
	r.s.reqs.Lock() // no runner: an approved row stays approved
	bundle := r.bundle(t, "main")
	var keep, all []string
	for _, state := range []string{"pending", "approved", "executing", "executed", "failed", "refused", "indeterminate", "denied", "expired"} {
		id := pendingID(t, r.send(t, "claude", "website", bundle).last())
		moveTo(t, r.s.db, id, state)
		if all = append(all, id); len(all) <= 3 {
			keep = append(keep, id)
		}
	}
	in := filepath.Join(r.repos, git.IncomingName)
	must(t, os.MkdirAll(filepath.Join(in, ids.New(ids.Pending), "repo.git"), 0o700), os.WriteFile(filepath.Join(in, "x"), nil, 0o600))
	v := keepsConn(t, peer{uid: uint32(os.Getuid())}, func(c net.Conn, p peer) {
		r.s.importRepo(c, p, request{Op: opRepoImport, Agent: "claude", Repo: "website"}, bundle[:100])
	})
	if !eventually(func() bool { return len(r.incoming(t)) == len(all)+3 }) {
		t.Fatalf("the bundles of %q", r.incoming(t))
	}
	r.s.clearBundles()
	left := slices.DeleteFunc(r.incoming(t), func(id string) bool { return slices.Contains(keep, id) })
	if len(left) != 1 || len(r.incoming(t)) != 4 {
		t.Fatalf("a sweep leaves the bundles of %q beside those of %q", left, keep)
	}
	v.c.Write(bundle[100:])
	v.c.CloseWrite()
	if id := pendingID(t, v.last()); id != left[0] {
		t.Errorf("the open one is %s, and the row %s", left[0], id)
	}
	if r.s.clearBundles(); len(r.incoming(t)) != 4 {
		t.Errorf("the next sweep leaves the bundles of %q", r.incoming(t))
	}
	_, err := accounts.Retire(r.s.db, "claude", time.Now(), retireRows("claude"))
	must(t, err)
	if r.s.clearBundles(); !slices.Equal(r.incoming(t), keep[2:]) {
		t.Errorf("once the agent is removed, which ends what waits, there are the bundles of %q, want %q", r.incoming(t), keep[2:])
	}
	r.s.reqs.Unlock()
}

// #974: the commits of a tainted task that a person takes into their own clone and brings back as main count as read by that person. A
// clean task's push of them asks before that, and then goes out under the standing policy with no ask.
func TestRepoImportReviews(t *testing.T) {
	r := newCloneRig(t)
	service := r.gitFn
	r.gitFn = func(m map[string]any) (map[string]any, error) {
		if m["call"] == "remote.lookup" || m["name"] == "repo.push" {
			return r.fakeGit(m)
		}
		return service(m)
	}
	first := gitIn(t, r.clone, "rev-parse", "main^")
	second := gitIn(t, r.clone, "rev-parse", "main")
	third := r.commit(t, "three")
	gitIn(t, r.clone, "push", "-q", r.repo(t, "app"), first+":refs/heads/main", "main:"+claudeRef+"x")
	r.push(t, "app", claudeRef+"x", third, second, third)
	r.setPolicy(t, "origin")
	r.ledger(t, `UPDATE taint SET tainted=0 WHERE subject=?`, undoWS)
	push := func(ref string) map[string]any {
		return map[string]any{"remote": "origin", "ref": claudeRef + ref, "oid": third}
	}
	if d := denialOf(t, "repo.push", push("y"), r.opIn(r.live(t), "repo.push", push("y"))); d.Code != "NEEDS_SIGNATURE" {
		t.Errorf("a clean task's push before the import: %s", d.JSON())
	}
	if rep := r.approve(t, r.imports(t, "app")); rep["state"] != "executed" {
		t.Fatalf("the import: %v", rep)
	}
	if rep := r.opIn(r.live(t), "repo.push", push("z")); rep["ok"] != true {
		t.Errorf("a clean task's push after it: %v", rep)
	}
}
