package git

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"agentbox/internal/ids"
)

const claudeX = "refs/heads/agent/claude/x"

// holdBox is an agent's two repos, app and lib, behind the real handler and the real hook, and what rootd asks on svc-git.sock.
type holdBox struct {
	*httpBox
	repo string // app
	conn func() net.Conn
	w    string // a work tree
	x    string // the commit of app's branch x, which w stands at
}

func newHoldBox(t *testing.T) *holdBox {
	t.Helper()
	b := newHTTPBox(t)
	testRepo(t, b.s.Root, "claude", "lib")
	serve := sync.OnceValue(func() func() net.Conn { return refConns(t, b.s) }) // a test may set holdTime before
	h := &holdBox{httpBox: b, repo: Repo(b.s.Root, "claude", "app"), conn: func() net.Conn { return serve()() }, w: work(t, "a.txt", "a\n")}
	h.x = gitIn(t, h.w, "rev-parse", "HEAD")
	if err := within(t, h.push(t, "app", "x"), "the first push"); err != nil {
		t.Fatal(err)
	}
	return h
}

// push pushes the commit that the work tree stands at to agent's branch of project, over what is there.
func (h *holdBox) push(t *testing.T, project, branch string) <-chan error {
	t.Helper()
	head, done := gitIn(t, h.w, "rev-parse", "HEAD"), make(chan error, 1)
	go func() {
		out, err := gitTry(h.w, nil, "push", "-q", h.url+"/"+project, "+"+head+":refs/heads/agent/claude/"+branch)
		if err != nil {
			err = fmt.Errorf("%w: %s", err, out)
		}
		done <- err
	}()
	return done
}

// merge merges oid into app's main, which isn't there yet.
func (h *holdBox) merge(oid string) <-chan error {
	done := make(chan error, 1)
	go func() {
		if r := execLine(h.s, map[string]any{"call": "exec", "id": ids.New(ids.Pending), "name": "repo.merge", "agent": "claude", "task": h.t.id,
			"bound": Bound{Project: "app", SrcOID: oid}}); r["ok"] != true {
			done <- fmt.Errorf("%v", r)
			return
		}
		done <- nil
	}()
	return done
}

// ask sends a line on c, for one answer.
func (h *holdBox) ask(c net.Conn, m map[string]any) <-chan refReply {
	b, _ := json.Marshal(m)
	c.Write(append(b, '\n'))
	done := make(chan refReply, 1)
	go func() {
		var r refReply
		line, err := bufio.NewReader(c).ReadBytes('\n')
		if err == nil {
			err = json.Unmarshal(line, &r)
		}
		if err != nil {
			r.Error = err.Error()
		}
		done <- r
	}()
	return done
}

// hold asks for app's branch x at oid, on a connection of its own.
func (h *holdBox) hold(t *testing.T, oid string) (net.Conn, <-chan refReply) {
	t.Helper()
	c := h.conn()
	t.Cleanup(func() { c.Close() })
	return c, h.ask(c, map[string]any{"call": "ref.hold", "agent": "claude", "project": "app", "ref": claudeX, "oid": oid})
}

// slowHook has the hook of each push to agent's branch wait until letGo is closed. It has rootd's answer before git moves the branch.
func (h *holdBox) slowHook(branch string) (in, letGo chan struct{}) {
	in, letGo = make(chan struct{}, 8), make(chan struct{})
	h.rd.set(func(m map[string]any) map[string]any {
		if refs, _ := m["refs"].([]any); slices.Contains(refs, any("refs/heads/agent/claude/"+branch)) {
			in <- struct{}{}
			<-letGo
		}
		return map[string]any{"ok": true, "tainted": h.taintedPush}
	}, 0)
	return in, letGo
}

func within[T any](t *testing.T, c <-chan T, what string) (v T) {
	t.Helper()
	select {
	case v = <-c:
	case <-time.After(20 * time.Second):
		t.Fatalf("%s: nothing in 20 s", what)
	}
	return v
}

func notYet[T any](t *testing.T, c <-chan T, what string) {
	t.Helper()
	select {
	case v := <-c:
		t.Fatalf("%s didn't wait: %v", what, v)
	case <-time.After(300 * time.Millisecond):
	}
}

// #770: auditd has told a push that runs already that it taints nothing new, so it may move the branch after a clear, with no new taint.
// The clear waits for it, and finds that the branch isn't at the commit that the person saw.
func TestHoldAfterPush(t *testing.T) {
	h := newHoldBox(t)
	next := commit(t, h.w, "b.txt", "b\n")
	in, letGo := h.slowHook("x")
	pushed := h.push(t, "app", "x")
	within(t, in, "the push in its hook")
	_, held := h.hold(t, h.x)
	notYet(t, held, "the clear of a branch that a push moves")
	close(letGo)
	if err := within(t, pushed, "the push"); err != nil {
		t.Fatal(err)
	}
	if r := within(t, held, "ref.hold"); r.OK || r.Error != "ref_moved" {
		t.Errorf("a clear at the commit from before the push: %+v", r)
	}
	if _, held = h.hold(t, next); !within(t, held, "ref.hold").OK {
		t.Error("the clear at the new commit isn't held")
	}
}

// #959: a merge that is on its way ends before the clear of a branch of its repo gets the branch.
func TestHoldAfterMerge(t *testing.T) {
	h := newHoldBox(t)
	h.taintedPush = true
	next := commit(t, h.w, "b.txt", "b\n")
	if err := within(t, h.push(t, "app", "x"), "a push"); err != nil {
		t.Fatal(err)
	}
	in, letGo := make(chan struct{}, 1), make(chan struct{})
	h.audit.set(func(m map[string]any) map[string]any {
		if s, _ := m["source"].(string); strings.HasPrefix(s, "merge:") {
			in <- struct{}{}
			<-letGo
		}
		return map[string]any{"ok": true}
	}, 0)
	merged := h.merge(next)
	within(t, in, "the merge at auditd")
	_, held := h.hold(t, next)
	notYet(t, held, "the clear of a branch whose repo a merge changes")
	close(letGo)
	if err := within(t, merged, "the merge"); err != nil {
		t.Fatal(err)
	}
	if r := within(t, held, "ref.hold"); !r.OK {
		t.Error(r.Error)
	}
}

// #959: a clear waits until the branch that a push moved is on the disk. A power cut could else bring back the commit from before.
func TestHoldAfterSync(t *testing.T) {
	h := newHoldBox(t)
	next := commit(t, h.w, "b.txt", "b\n")
	in, letGo := make(chan struct{}, 1), make(chan struct{})
	orig := syncDir
	t.Cleanup(func() { syncDir = orig })
	syncDir = func(dir string) error {
		select {
		case in <- struct{}{}:
		default:
		}
		<-letGo
		return orig(dir)
	}
	pushed := h.push(t, "app", "x")
	within(t, in, "the push at its sync")
	_, held := h.hold(t, next)
	notYet(t, held, "the clear of a branch that isn't on the disk")
	close(letGo)
	if err := within(t, pushed, "the push"); err != nil {
		t.Fatal(err)
	}
	if r := within(t, held, "ref.hold"); !r.OK {
		t.Error(r.Error)
	}
}

// #959: a hold ends in time also in the middle of its clear, while another review reads and while its own git runs, so the agent's pushes
// go on. Then nothing counts as reviewed yet, and rootd's next question, without a hold, does it.
func TestHoldEndsClear(t *testing.T) {
	for _, during := range []string{"another review reads", "its git runs"} {
		t.Run(during, func(t *testing.T) {
			h := newHoldBox(t)
			h.s.holdTime = 300 * time.Millisecond
			next := commit(t, h.w, "b.txt", "b\n")
			h.taintedPush = true
			if err := within(t, h.push(t, "app", "x"), "a push"); err != nil {
				t.Fatal(err)
			}
			h.taintedPush = false
			commit(t, h.w, "c.txt", "c\n")
			again := func() map[string]any {
				return h.s.Control(replyLine(map[string]any{"call": "ref.cleared", "agent": "claude", "project": "app", "oid": next}))
			}
			t.Run("the clear", func(t *testing.T) { // the slow git ends with this
				if during == "its git runs" {
					slowGitAt(t, `*cat-file*objecttype*) exec sleep 60 ;;`)
				} else {
					end, err := h.s.refTurn.take(t.Context(), true)
					if err != nil {
						t.Fatal(err)
					}
					defer end()
				}
				c, held := h.hold(t, next)
				if r := within(t, held, "ref.hold"); !r.OK {
					t.Fatal(r.Error)
				}
				answer := h.ask(c, map[string]any{"cleared": true})
				if err := within(t, h.push(t, "app", "later"), "a push after the time of the hold"); err != nil {
					t.Error(err)
				}
				if r := within(t, answer, "the answer to the clear"); r.OK {
					t.Errorf("a clear that didn't end: %+v", r)
				}
			})
			if l, err := taintedRefs(h.s.store, RepoName("claude", "app")); err != nil || !slices.Equal(l, []string{claudeX}) {
				t.Errorf("the tainted branches are %v, %v", l, err)
			}
			if r := again(); r["ok"] != true || r["commits"] != 1 {
				t.Errorf("rootd's next question: %v", r)
			}
		})
	}
}

// #959: without a hold the count of the commits goes on when rootd gives up, or a long history would be read anew at each of its questions.
func TestClearedGoesOn(t *testing.T) {
	h := newHoldBox(t)
	next := commit(t, h.w, "b.txt", "b\n")
	h.taintedPush = true
	if err := within(t, h.push(t, "app", "x"), "a push"); err != nil {
		t.Fatal(err)
	}
	turn := &h.s.refTurn
	end, err := turn.take(t.Context(), true) // another review reads
	if err != nil {
		t.Fatal(err)
	}
	eventually := func(what string, is func() bool) {
		t.Helper()
		for range 200 {
			if is() {
				return
			}
			time.Sleep(50 * time.Millisecond)
		}
		t.Error(what)
	}
	waits := func() bool {
		turn.mu.Lock()
		defer turn.mu.Unlock()
		return turn.waiting == 1
	}
	c := h.conn()
	h.ask(c, map[string]any{"call": "ref.cleared", "agent": "claude", "project": "app", "oid": next})
	eventually("ref.cleared doesn't wait for its turn", waits)
	c.Close()
	time.Sleep(300 * time.Millisecond)
	if !waits() {
		t.Error("ref.cleared ended with its connection")
	}
	end()
	eventually("the commit still counts as tainted", func() bool {
		l, err := taintedOf(h.s.store, RepoName("claude", "app"), []string{next})
		return err == nil && len(l) == 0
	})
}

// #959: while a branch is held, a push and a merge of its repo wait, and one of another repo doesn't. They go on once the connection
// closes, and once its time is over if rootd hangs. No call of rootd lengthens that time.
func TestHoldKeepsOut(t *testing.T) {
	for _, hangs := range []bool{false, true} {
		t.Run(fmt.Sprintf("rootd hangs %v", hangs), func(t *testing.T) {
			h := newHoldBox(t)
			const most = time.Second
			if hangs {
				h.s.holdTime = most
			}
			next := commit(t, h.w, "b.txt", "b\n")
			c, held := h.hold(t, h.x)
			if r := within(t, held, "ref.hold"); !r.OK {
				t.Fatal(r.Error)
			}
			start := time.Now()
			pushed, merged := h.push(t, "app", "x"), h.merge(h.x)
			if !hangs {
				if err := within(t, h.push(t, "lib", "x"), "a push to another repo"); err != nil {
					t.Error(err)
				}
				notYet(t, pushed, "a push to the held branch")
				notYet(t, merged, "a merge in its repo")
				c.Close()
			} else {
				go func() {
					for err := error(nil); err == nil; time.Sleep(most / 5) {
						_, err = c.Write([]byte(`{"call":"list"}` + "\n"))
					}
				}()
			}
			if err := within(t, pushed, "the push"); err != nil {
				t.Error(err)
			}
			took := time.Since(start)
			if err := within(t, merged, "the merge"); err != nil {
				t.Error(err)
			}
			if hangs && min(took, time.Since(start)) < most-100*time.Millisecond {
				t.Errorf("a push and a merge took %v and %v, and the branch was held for %v", took, time.Since(start), most)
			}
			if tips, err := Tips(h.repo); err != nil || tips[claudeX] != next || tips["refs/heads/main"] != h.x {
				t.Errorf("%v, %v", tips, err)
			}
		})
	}
}

// #959: a clear that waits goes before the pushes that come after it, so an agent that pushes without a pause can't keep it out. If
// rootd gives up meanwhile, nothing waits for it any more.
func TestHoldTurn(t *testing.T) {
	for _, gone := range []bool{false, true} {
		t.Run(fmt.Sprintf("rootd gives up %v", gone), func(t *testing.T) {
			h := newHoldBox(t)
			in, letGo := h.slowHook("slow")
			slow := h.push(t, "app", "slow")
			within(t, in, "the push in its hook")
			c, held := h.hold(t, h.x)
			notYet(t, held, "the clear while a push runs")
			after := h.push(t, "app", "after")
			notYet(t, after, "a push that came after the clear")
			if gone {
				c.Close()
				if err := within(t, after, "the push after a clear that nobody waits for"); err != nil {
					t.Error(err)
				}
			}
			close(letGo)
			if err := within(t, slow, "the push that ran"); err != nil {
				t.Error(err)
			}
			if gone {
				return
			}
			if r := within(t, held, "ref.hold"); !r.OK {
				t.Fatal(r.Error)
			}
			notYet(t, after, "a push during the clear")
			c.Close()
			if err := within(t, after, "the push after the clear"); err != nil {
				t.Error(err)
			}
		})
	}
}

// slowReader is a task that reads nothing of a reply until letGo is closed.
type slowReader struct {
	*httptest.ResponseRecorder
	reply, letGo chan struct{}
}

func (w *slowReader) Write(b []byte) (int, error) {
	w.reply <- struct{}{}
	<-w.letGo
	return w.ResponseRecorder.Write(b)
}

// #959: a task that sends its push slowly, or that reads the reply slowly, keeps no clear out.
func TestHoldSlowTask(t *testing.T) {
	h := newHoldBox(t)
	commit(t, h.w, "b.txt", "b\n")
	body := pushBody(t, h.w, "refs/heads/agent/claude/slow", "")
	in, out := io.Pipe()
	req := httptest.NewRequest(http.MethodPost, "/app/git-receive-pack", in)
	req.ContentLength = int64(len(body))
	req.Header.Set("Content-Type", "application/x-git-receive-pack-request")
	w, done := &slowReader{httptest.NewRecorder(), make(chan struct{}, 1), make(chan struct{})}, make(chan struct{})
	go func() {
		h.s.handler(h.t).ServeHTTP(w, req)
		close(done)
	}()
	out.Write(body[:10]) // it returns once the service has read them
	clear := func(while string) {
		t.Helper()
		c, held := h.hold(t, h.x)
		if r := within(t, held, "a clear while a task "+while); !r.OK {
			t.Errorf("a clear while a task %s: %+v", while, r)
		}
		c.Close()
	}
	clear("sends its push")
	out.Write(body[10:])
	out.Close()
	within(t, w.reply, "the reply")
	clear("reads the reply")
	close(w.letGo)
	within(t, done, "the push")
	if tips, err := Tips(h.repo); err != nil || tips["refs/heads/agent/claude/slow"] == "" {
		t.Errorf("the push: %v, %v", tips, err)
	}
}

// endedCtx is a context that has ended.
func endedCtx(t *testing.T) context.Context {
	ctx, end := context.WithCancel(t.Context())
	end()
	return ctx
}

// #959: a push that waits for a clear holds nothing once its task is gone.
func TestHoldPushGone(t *testing.T) {
	l := (&Server{repos: map[string]*repoLocks{}}).locks("app")
	first, err := l.take(t.Context(), true)
	if err != nil {
		t.Fatal(err)
	}
	for _, alone := range []bool{false, true} {
		if _, err := l.take(endedCtx(t), alone); err == nil {
			t.Errorf("alone %v: a caller that is gone has the lock", alone)
		}
	}
	first()
	first() // the second call of a release changes nothing
	second, err := l.take(t.Context(), true)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := l.take(endedCtx(t), false); err == nil {
		t.Error("the lock is shared and held alone at once")
	}
	third := make(chan func(), 1)
	go func() {
		release, _ := l.take(t.Context(), true)
		third <- release
	}()
	notYet(t, third, "a second clear")
	second()
	within(t, third, "the second clear")()
	if l.shared != 0 || l.alone || l.waiting != 0 {
		t.Errorf("at the end %d share it, alone %v, %d wait", l.shared, l.alone, l.waiting)
	}
}

// #959: after the clear of a branch its commit counts as reviewed, and so does each that it reaches. Nothing else does.
func TestCleared(t *testing.T) {
	h := newHoldBox(t)
	name := RepoName("claude", "app")
	push := func(branch string, tainted bool) string {
		t.Helper()
		h.taintedPush = tainted
		if err := within(t, h.push(t, "app", branch), "a push"); err != nil {
			t.Fatal(err)
		}
		return gitIn(t, h.w, "rev-parse", "HEAD")
	}
	check := func(when string, want map[string]bool, refs ...string) {
		t.Helper()
		for oid, tainted := range want {
			if r := h.s.Control(replyLine(map[string]any{"call": "repo.check", "agent": "claude", "project": "app", "oid": oid, "reach": true})); r["reachesTainted"] != tainted {
				t.Errorf("%s: %s: %v, want %v", when, oid, r, tainted)
			}
		}
		if l, err := taintedRefs(h.s.store, name); err != nil || !slices.Equal(l, refs) {
			t.Errorf("%s: the tainted branches are %v, %v, want %v", when, l, err, refs)
		}
	}
	commit(t, h.w, "1.txt", "1\n")
	one := gitIn(t, h.w, "rev-parse", "HEAD")
	commit(t, h.w, "2.txt", "2\n")
	two := push("x", true)
	commit(t, h.w, "3.txt", "3\n")
	three := push("on-x", false)
	gitIn(t, h.w, "checkout", "-q", one)
	commit(t, h.w, "y.txt", "y\n")
	y := push("y", true)
	commit(t, h.w, "gone.txt", "gone\n")
	lacks := gitIn(t, h.w, "rev-parse", "HEAD")
	const yRef = "refs/heads/agent/claude/y"
	check("before", map[string]bool{h.x: false, one: true, two: true, three: true, y: true, lacks: true}, claudeX, yRef)

	c := h.conn()
	defer c.Close()
	ask := func(m map[string]any) refReply { return within(t, h.ask(c, m), "an answer") }
	if r := ask(map[string]any{"cleared": true}); r.OK {
		t.Errorf("a clear of nothing: %+v", r)
	}
	if r := ask(map[string]any{"call": "ref.hold", "agent": "claude", "project": "app", "ref": claudeX, "oid": two}); !r.OK {
		t.Fatal(r.Error)
	}
	for _, m := range []map[string]any{{"call": "list"}, {"call": "list", "cleared": true}, {}} {
		if r := ask(m); r.OK || r.Error != "this connection holds a branch" {
			t.Errorf("%v while it holds a branch: %+v", m, r)
		}
	}
	check("held", map[string]bool{two: true}, claudeX, yRef)
	if r := ask(map[string]any{"cleared": true}); !r.OK || string(r.Commits) != "2" {
		t.Errorf("the clear: %+v", r)
	}
	h.taintedPush = false
	pushed := h.push(t, "app", "z")
	notYet(t, pushed, "a push before the connection closes")
	c.Close()
	within(t, pushed, "a push after it")
	left := map[string]bool{one: false, two: false, three: false, y: true}
	check("after", left, yRef)

	// without the hold: the branch may have moved since, so its own row stays
	again := map[string]any{"call": "ref.cleared", "agent": "claude", "project": "app", "ref": yRef, "oid": y}
	for i, n := range []int{1, 0} {
		if r := h.s.Control(replyLine(again)); r["ok"] != true || r["commits"] != n {
			t.Errorf("call %d of ref.cleared: %v, want %d commits", i, r, n)
		}
		check("ref.cleared", map[string]bool{two: false, y: false}, yRef)
	}
	gitIn(t, h.w, "checkout", "-q", two)
	commit(t, h.w, "4.txt", "4\n")
	four := push("x", true)
	check("a tainted push to a cleared branch", map[string]bool{two: false, four: true}, claudeX, yRef)

	for _, c := range []struct {
		what    string
		m       map[string]any
		ok      bool
		problem string
	}{
		{"a commit that the repo lacks", map[string]any{"oid": strings.Repeat("e", 40)}, true, ""},
		{"a repo that is gone", map[string]any{"project": "old"}, true, ""},
		{"no commit", map[string]any{"oid": "HEAD"}, false, "bad ref.cleared"},
		{"a bad agent", map[string]any{"agent": "../claude"}, false, "bad ref.cleared"},
		{"a bad project", map[string]any{"project": "../app"}, false, "bad ref.cleared"},
	} {
		m := map[string]any{"call": "ref.cleared", "agent": "claude", "project": "app", "oid": four}
		for k, v := range c.m {
			m[k] = v
		}
		if r := h.s.Control(replyLine(m)); r["ok"] != c.ok || c.ok && r["commits"] != 0 || !c.ok && r["error"] != c.problem {
			t.Errorf("%s: %v", c.what, r)
		}
		m["call"], m["ref"] = "ref.hold", claudeX
		if r := h.s.Control(replyLine(m)); r["ok"] != false || c.ok && r["error"] != "ref_moved" || !c.ok && r["error"] != "bad ref.hold" {
			t.Errorf("%s, held: %v", c.what, r)
		}
	}
	if _, err := h.s.store.Exec(`CREATE TRIGGER keep BEFORE DELETE ON tainted_commits BEGIN SELECT RAISE(ABORT, 'full'); END`); err != nil {
		t.Fatal(err)
	}
	again["oid"] = four
	if r := h.s.Control(replyLine(again)); r["ok"] != false {
		t.Errorf("a store that takes no change: %v", r)
	}
	check("at the end", map[string]bool{four: true}, claudeX, yRef)
	h.s.store.Close()
	if r := h.s.Control(replyLine(again)); r["ok"] != false {
		t.Errorf("without a store: %v", r)
	}
}

// #959: a fetch counts what a tainted push brings in while the body of the fetch is still on its way.
func TestFetchSentSlowly(t *testing.T) {
	h := newHoldBox(t)
	next := commit(t, h.w, "b.txt", "b\n")
	body := pkt("command=fetch\n") + "0001" + pkt("want "+next+"\n") + pkt("done\n") + "0000"
	in, out := io.Pipe()
	req := httptest.NewRequest(http.MethodPost, "/app/git-upload-pack", in)
	req.ContentLength = int64(len(body))
	req.Header.Set("Content-Type", "application/x-git-upload-pack-request")
	req.Header.Set("Git-Protocol", "version=2")
	w, done := httptest.NewRecorder(), make(chan struct{})
	go func() {
		h.s.handler(h.t).ServeHTTP(w, req)
		close(done)
	}()
	io.WriteString(out, body[:10]) // it returns once the service has read them
	h.taintedPush = true
	if err := within(t, h.push(t, "app", "x"), "a push"); err != nil {
		t.Fatal(err)
	}
	if l := h.audit.seen("type", "READ_INTENT"); l != nil {
		t.Fatalf("the push is a read too, so this shows nothing: %v", l)
	}
	io.WriteString(out, body[10:])
	out.Close()
	within(t, done, "the fetch")
	if pack, l := strings.Contains(w.Body.String(), "PACK"), h.audit.seen("type", "READ_INTENT"); !pack || len(l) != 1 {
		t.Errorf("%d, objects %v, auditd got the reads %v", w.Code, pack, l)
	}
}

// #959: a commit of a tainted push that nobody has reviewed taints the task that fetches it, also once no tainted branch has it: a force
// push took it off a branch, and a person cleared that branch later. The task is tainted before the first byte. What the person
// reviewed taints nobody any more.
func TestFetchUnreviewed(t *testing.T) {
	h := newHoldBox(t)
	const yRef, mainRef = "refs/heads/agent/claude/y", "refs/heads/main"
	var tainted sync.Map // what auditd has as tainted
	h.audit.set(func(m map[string]any) map[string]any {
		_, is := tainted.Load(m["source"])
		return map[string]any{"ok": true, "tainted": is}
	}, 0)
	pushTainted := func(branch, name string) string {
		t.Helper()
		oid := commit(t, h.w, name, name+"\n")
		h.taintedPush = true
		if err := within(t, h.push(t, "app", branch), "a push"); err != nil {
			t.Fatal(err)
		}
		h.taintedPush = false
		return oid
	}
	fetch := func(want string) (told []string, status int, pack bool) {
		t.Helper()
		h.audit.mu.Lock()
		n := len(h.audit.reqs)
		h.audit.mu.Unlock()
		req, _ := http.NewRequest(http.MethodPost, h.url+"/app/git-upload-pack", strings.NewReader(
			pkt("command=fetch\n")+"0001"+want+pkt("done\n")+"0000"))
		req.Header.Set("Content-Type", "application/x-git-upload-pack-request")
		req.Header.Set("Git-Protocol", "version=2")
		r, err := httpClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer r.Body.Close()
		out, _ := io.ReadAll(r.Body)
		h.audit.mu.Lock()
		defer h.audit.mu.Unlock()
		for _, m := range h.audit.reqs[n:] {
			if m["subject"] == "task:"+h.t.id || m["reader"] == "task:"+h.t.id { // a denial's record has neither
				told = append(told, fmt.Sprint(m["type"], " ", strings.TrimPrefix(m["source"].(string), "ref:claude/app:")))
			}
		}
		return told, r.StatusCode, strings.Contains(string(out), "PACK")
	}
	check := func(what, want string, pack bool, told ...string) {
		t.Helper()
		if got, status, is := fetch(want); !slices.Equal(got, told) || is != pack || status != http.StatusOK {
			t.Errorf("%s: %d, objects %v, auditd got %q; want %v and %q", what, status, is, got, pack, told)
		}
	}
	want := func(oids ...string) (l string) {
		for _, o := range oids {
			l += pkt("want " + o + "\n")
		}
		return l
	}

	left := pushTainted("x", "left.txt")
	gitIn(t, h.w, "checkout", "-q", h.x)
	seen := pushTainted("x", "seen.txt")
	c, held := h.hold(t, seen)
	if r := within(t, held, "ref.hold"); !r.OK {
		t.Fatal(r.Error)
	}
	if r := within(t, h.ask(c, map[string]any{"cleared": true}), "the clear"); !r.OK {
		t.Fatal(r.Error)
	}
	c.Close()
	tree, file := gitIn(t, h.w, "rev-parse", left+"^{tree}"), gitIn(t, h.w, "rev-parse", left+":left.txt")
	tag := func(kind, oid string) string {
		return putObject(t, h.repo, "tag", "object "+oid+"\ntype "+kind+"\ntag v1\ntagger a <a@b> 1700000000 +0000\n\nv1\n")
	}
	taint := "TAINT git:claude/app:" + left
	check("the branch that a person cleared", want(seen), true)
	check("a commit before it", want(h.x), true)
	check("a tag of it", want(tag("commit", seen)), true)
	check("a commit that the repo lacks", want(strings.Repeat("e", 40)), false)
	check("the commit that left the branch", want(left), true, taint)
	check("both", want(seen, left), true, taint)
	check("a tag of the commit that left", want(tag("commit", left)), true, taint)
	check("its directory", want(tree), true, taint)
	check("its file", want(file), true, taint)
	check("a tag of its file", want(tag("blob", file)), true, taint)
	check("a request that can't be read", pkt("want-ref "+claudeX+"\n"), false, taint)
	gitIn(t, h.repo, "update-ref", "refs/heads/agent/claude/z", left)
	check("a clean branch at it", want(left), true, taint)

	// a person cleared y, and agentbox-git heard of it later, so y has its row still. Then y moved to the commit that left x
	y := pushTainted("y", "y.txt")
	tainted.Store(RefSubject("claude", "app", yRef), true)
	check("a tainted branch", want(y), true, "READ_INTENT "+yRef)
	tainted.Clear()
	if r := h.s.Control(replyLine(map[string]any{"call": "ref.cleared", "agent": "claude", "project": "app", "oid": y})); r["ok"] != true {
		t.Fatal(r)
	}
	check("y at the commit that the person saw", want(y), true, "READ_INTENT "+yRef)
	gitIn(t, h.repo, "update-ref", yRef, left)
	check("y at the commit that left x", want(left), true, "READ_INTENT "+yRef, taint)
	tainted.Store(RefSubject("claude", "app", yRef), true)
	check("y at that commit, tainted", want(left), true, "READ_INTENT "+yRef)
	tainted.Clear()

	// main has the commit through a merge, and its own taint says whether a person saw it there
	gitIn(t, h.repo, "update-ref", mainRef, left)
	gitIn(t, h.w, "checkout", "-q", left)
	on := commit(t, h.w, "on.txt", "on\n")
	if err := within(t, h.push(t, "app", "on"), "a push"); err != nil {
		t.Fatal(err)
	}
	if err := markTainted(h.s.store, RepoName("claude", "app"), h.t.id, []string{mainRef}, nil, 1); err != nil {
		t.Fatal(err)
	}
	check("a clean branch on main", want(on), true, "READ_INTENT "+mainRef)
	check("a commit that main has", want(left, h.x), true, "READ_INTENT "+yRef, "READ_INTENT "+mainRef)

	gitIn(t, h.repo, "update-ref", "-d", mainRef)
	const zzRef = "refs/heads/agent/claude/zz"
	pushTainted("zz", "zz.txt")
	gitIn(t, h.repo, "update-ref", zzRef, left)
	tainted.Store(RefSubject("claude", "app", yRef), true)
	check("a tainted branch at it, and then a clean one", want(left), true, "READ_INTENT "+yRef, "READ_INTENT "+zzRef)
	tainted.Clear()
	h.audit.set(func(m map[string]any) map[string]any {
		return map[string]any{"ok": m["type"] != "TAINT", "code": "DISK_FULL"}
	}, 0)
	if told, status, pack := fetch(want(left)); status != http.StatusServiceUnavailable || pack || !slices.Contains(told, taint) {
		t.Errorf("with an auditd that takes no taint: %d, objects %v, auditd got %q", status, pack, told)
	}
}
