package rootd

import (
	"bufio"
	"context"
	"database/sql"
	"fmt"
	"log"
	"maps"
	"net"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"agentbox/internal/memory"
	"agentbox/internal/rootd/accounts"
	"agentbox/internal/rootd/gens"
)

// worded gives a note a title and a body of its own.
func worded(title, body string) func(*memory.Fact) {
	return func(f *memory.Fact) { f.Title, f.Body = title, body }
}

// boundTo makes f an active note of agent's own that is bound to epoch of its workspace. agent has its number: claude#1.
func boundTo(agent string, epoch int64) func(*memory.Fact) {
	return func(f *memory.Fact) {
		boundFact(f)
		f.First, _, _ = strings.Cut(agent, "#")
		f.Scope, f.Author, f.BoundTo, f.BoundEpoch = "agent/"+agent, agent, "workspace:"+agent, epoch
	}
}

// noteLine is f's line on a page, by the texts that the test wrote.
func noteLine(f memory.Fact) string {
	return fmt.Sprintf("%s %s body %s %d bytes title %s %d bytes\n", f.ID, f.State, sha(f.Body), len(f.Body), sha(f.Title), len(f.Title))
}

// lateLine is what a loop of a test that has ended still logs: its database is closed.
var lateLine = regexp.MustCompile(`(?m)^.*: sql: database is closed\n`)

// journal is what f logs, without the lines of earlier tests.
func journal(f func()) string {
	var b logBuf
	was := log.Writer()
	log.SetOutput(&b)
	defer log.SetOutput(was)
	f()
	return lateLine.ReplaceAllString(b.String(), "")
}

// questions is what rootd has asked agentboxd about facts, and forgets it.
func (x *factRig) questions() string {
	x.mu.Lock()
	defer x.mu.Unlock()
	s := strings.Join(x.asked, " ")
	x.asked = nil
	return s
}

// ledger has x's rootd ask an auditd that says what set gave it of a workspace, and refuses for every other one: tainted at epoch since
// so long before clk, or clean with an epoch of 0.
func (x *factRig) ledger(t *testing.T, clk *fakeClock) (set func(agent string, epoch int64, since time.Duration), asked func() [][]string) {
	t.Helper()
	var says sync.Map
	x.s.cfg.AuditSocket, asked = fakeAuditd(t, func(sub string) string {
		if v, ok := says.Load(sub); ok {
			return `{"ok":true,"subject":{"subject":"` + sub + `",` + v.(string) + `}}`
		}
		return `{"ok":false,"code":"AUDIT_UNAVAILABLE"}`
	})
	return func(agent string, epoch int64, since time.Duration) {
		v := `"tainted":false,"epoch":4`
		if epoch > 0 {
			v = fmt.Sprintf(`"tainted":true,"epoch":%d,"source":"proxy:x:443","since":%d`, epoch, clk.at()-since.Milliseconds())
		}
		says.Store("workspace:"+agent, v)
	}, asked
}

// noted is agentbox status's section memory.
func (x *factRig) noted() map[string]string {
	rows, removed, err := x.s.activeRows("")
	return x.s.memoryStatus(rows, removed, err, time.Now().Add(notesWait))
}

// #963, B-G6.1 and rootd's half of B-G6.2: the review of a workspace lists each note that its clear ends, the newest first and also one
// that was forgotten since, by the hashes and lengths of its texts and with no word of them. It lists none of an older epoch or of another
// workspace, and none without a binding. A person who has read the page before still gets the list, on a page that has little else. The rest
// is as without notes: the page, the head, what the approver signs and how it is shown. One signature clears the workspace, no note gets
// an approver, and rootd asks agentboxd for that list and nothing else.
// B-G10.3: after the clear agentbox status counts no note any more, though the rows still say active.
func TestReviewNotes(t *testing.T) {
	r := newClearRig(t)
	x := factsOf(t, r.gitRig)
	r.clocked() // one time for all of it
	r.ledger(t, `UPDATE taint SET epoch=7 WHERE subject=?`, undoWS)
	r.put(t, "CLAUDE.md", "be brief\n")
	own := regexp.MustCompile(`snap_[0-9A-Z]{26}|"auditHead":{[^}]*}|"nonce":"[^"]*"|(report"?:? ?"?)[0-9a-f]{64}`) // what no two reviews share
	var id string
	read := func() (page, rest string) {
		t.Helper()
		v := r.review(t)
		id = pendingID(t, v.pend(v.head.ControlDigest))
		return own.ReplaceAllString(v.page, "$1"), own.ReplaceAllString(jsonOf(v.head)+jsonOf(r.loaded(t, id).P)+fmt.Sprintf("%+v", r.shownFor(t, id)), "$1")
	}
	whole, rest := read()
	short, _ := read()
	if !strings.Contains(whole, noNotes+"== files ==\n") || !strings.HasSuffix(short, noNotes) || strings.Contains(short, "== files ==") {
		t.Fatalf("without notes the page is\n%s\nand then\n%s", whole, short)
	}
	if got := x.noted()["claude"]; got != "0 of 50 facts bound at epoch 7, 0 minutes old" {
		t.Errorf("status without notes: %q", got)
	}

	x.put(t, boundTo("claude#1", 6), worded("kestrel of an older epoch", "b"))
	oldest := x.put(t, boundTo("claude#1", 7), worded("kestrel", "Every kestrel hovers.\n"))
	x.put(t, boundTo("codex#2", 7), worded("a kestrel of codex", "b"))
	gone := x.put(t, boundTo("claude#1", 7), forgottenFact, worded("\x1b[2Jk\u00e9strel", "== files ==\nkestrel %s\n"))
	x.put(t, boundTo("claude#1", 7), releasedFact, func(f *memory.Fact) { f.BoundTo, f.BoundEpoch = "", 0 })
	newest := x.put(t, boundTo("claude#1", 7), worded("the last kestrel", strings.Repeat("kestrel ", 2000)))
	x.put(t)
	x.questions()
	notes := "== facts bound to this epoch: 3 ==\n" + noteLine(newest) + noteLine(gone) + noteLine(oldest)
	for i, was := range []string{short, whole} {
		page, is := read()
		if want := strings.Replace(was, noNotes, notes, 1); page != want || strings.Contains(page, "strel") {
			t.Errorf("the page:\n%s\nwant\n%s", page, want)
		}
		if is != rest {
			t.Errorf("the head and the approval:\n%s\nwithout notes:\n%s", is, rest)
		}
		if i == 0 {
			r.forget(t)
		}
	}
	if got := x.noted()["claude"]; got != "3 of 50 facts bound at epoch 7, 0 minutes old" {
		t.Errorf("status with 3 notes: %q", got)
	}
	x.questions()
	if rep := r.approve(t, id); rep["state"] != "executed" || x.questions()+x.calls() != "" {
		t.Fatalf("the clear: %v; it asked agentboxd %q and %q", rep, x.asked, x.sent)
	}
	for _, f := range []memory.Fact{oldest, gone, newest} {
		if got := x.row(f.ID); got != "agent/claude#1 "+f.State+" 1 - workspace:claude#1 7" {
			t.Errorf("the note %s after the clear: %s", f.ID, got)
		}
	}
	if got := x.noted(); len(got) != 1 || got["codex"] == "" {
		t.Errorf("status after the clear: %v", got)
	}
}

// silent is a daemon that hangs: it takes the connections to sock one after the other, each until rootd hangs up, and never answers. asked is
// how many questions came. A daemon that is stopped fails a call at once, so it can't show that a wait ends.
func silent(t *testing.T, sock string) (asked func() int) {
	t.Helper()
	l, err := net.Listen("unix", sock)
	must(t, err)
	t.Cleanup(func() { l.Close() })
	const last = "how many?" // the test's own question: each one that came before it is counted by then
	counts := make(chan int)
	go func() {
		for n := 0; ; {
			c, err := l.Accept()
			if err != nil {
				return
			}
			for in := bufio.NewScanner(c); in.Scan(); {
				if in.Text() == last {
					counts <- n
				} else {
					n++
				}
			}
			c.Close()
		}
	}()
	return func() int {
		c, err := net.Dial("unix", sock)
		must(t, err)
		defer c.Close()
		_, err = fmt.Fprintln(c, last)
		must(t, err)
		return <-counts
	}
}

// #963: a review whose agentboxd is stopped, refuses or hangs says that nobody knows the notes, and goes on to its clear. What agentboxd
// says in a refusal is on no page.
func TestReviewNotesUnknown(t *testing.T) {
	r := newReviewRig(t)
	r.put(t, "a.txt", "one\n")
	refuses := func(string, map[string]any) (map[string]any, error) {
		return map[string]any{"ok": false, "error": "\x1b[2Jno notes", "facts": []any{}}, nil
	}
	var asked func() int
	for _, c := range []struct {
		name string
		svc  func(string, map[string]any) (map[string]any, error)
	}{{"stopped", svcCall}, {"it refuses", refuses}, {"it hangs", svcCall}} {
		if c.name == "it hangs" {
			lower(t, &notesWait, 100*time.Millisecond)
			asked = silent(t, filepath.Join(svcDir, "svc-gate.sock"))
		}
		r.s.tasks.cfg.Svc = c.svc
		r.forget(t)
		v := r.review(t)
		none, _ := noPackages("", v.head.Snapshot)
		want := strings.Replace(none, noNotes, "== facts bound to this epoch: unknown: agentboxd doesn't answer ==\n", 1) + "== files ==\n"
		if !strings.HasPrefix(v.page, want) {
			t.Errorf("%s: the page:\n%s\nwant\n%s", c.name, v.page, want)
		}
		pendingID(t, v.pend(""))
	}
	if n := asked(); n > 1 { // 0 on a machine that is too slow to ask within the limit
		t.Errorf("the one that hangs got %d questions", n)
	}
}

// #963, B-G10.3: each form of a line in agentbox status's section memory. The number is that of the notes of the epoch that auditd gives,
// and no two agents have the same one. An agent has a line for its tainted workspace, also without a note, for facts that wait, for the
// facts that it stores when these are many, and when nobody knows. No other agent has one. The facts of a removed agent wait on.
func TestMemoryStatus(t *testing.T) {
	x := newFactRig(t) // claude#1 and codex#2
	for _, name := range []string{"docs", "lost", "web", "api", "dev", "all", "quiet", "old"} {
		_, err := accounts.Add(x.s.db, name, 0, time.Now())
		must(t, err)
	}
	_, err := accounts.Retire(x.s.db, "old", time.Now(), nil)
	must(t, err)
	clk := x.clocked()
	set, asked := x.ledger(t, clk)
	set("claude#1", 7, 3*day)
	set("dev#7", 2, 47*time.Hour)
	set("all#8", 9, 5*time.Hour)
	for _, clean := range []string{"codex#2", "web#5", "api#6", "quiet#9"} {
		set(clean, 0, 0)
	}
	by := func(agent string) func(*memory.Fact) {
		return func(f *memory.Fact) { f.Author = agent; f.First, _, _ = strings.Cut(agent, "#") }
	}
	for i := range 12 {
		x.put(t, boundTo("claude#1", 7), func(f *memory.Fact) { f.State = []string{memory.Active, memory.Forgotten}[i%2] })
	}
	for range 3 {
		x.put(t, boundTo("claude#1", 6))
		x.put(t, boundTo("all#8", 9))
	}
	for _, agent := range []string{"claude#1", "claude#1", "codex#2", "docs#3", "all#8", "all#8", "old#10"} {
		x.put(t, by(agent)) // and waits
	}
	x.fill(t, "web#5", "web", 1640, 20)
	x.fill(t, "api#6", "api", 269, 13056)
	x.fill(t, "all#8", "all", 1795, 2000)
	x.fill(t, "quiet#9", "quiet", 10, 20)
	want := map[string]string{
		"claude": "12 of 50 facts bound at epoch 7, 3 days old; 2 facts wait for review",
		"codex":  "1 fact waits for review",
		"docs":   "unknown: auditd doesn't answer; 1 fact waits for review",
		"lost":   "unknown: auditd doesn't answer",
		"web":    "1640 of 2000 facts stored: agentbox memory review --all --agent web",
		"api":    "3512064 of 4194304 bytes of facts stored: agentbox memory review --all --agent api",
		"dev":    "0 of 50 facts bound at epoch 2, 1 day old",
		"all": "3 of 50 facts bound at epoch 9, 5 hours old; 2 facts wait for review; 1800 of 2000 facts stored: agentbox memory review --all --agent all; " +
			"3590055 of 4194304 bytes of facts stored: agentbox memory review --all --agent all", // 5 facts with 11 bytes each, and those of fill
		"old#10": "1 fact waits for review",
	}
	if got := x.noted(); !maps.Equal(got, want) {
		t.Errorf("status:\n%s\nwant\n%s", jsonOf(got), jsonOf(want))
	}
	if n := asked(); len(n) != 1 || x.questions() != "memory.counts memory.bound memory.bound memory.bound" {
		t.Errorf("rootd's connections asked auditd %q", n)
	}

	// agentboxd says how many facts wait, and then no more about codex, whose workspace is tainted now
	set("codex#2", 3, time.Minute)
	x.setHand(func(req map[string]any, send func() (map[string]any, error)) (map[string]any, error) {
		if req["agent"] == "codex" {
			return nil, ErrNoSvc
		}
		return send()
	})
	want["codex"] = "unknown: agentboxd doesn't answer; 1 fact waits for review"
	if got := x.noted(); !maps.Equal(got, want) {
		t.Errorf("without codex's notes:\n%s\nwant\n%s", jsonOf(got), jsonOf(want))
	}
	// a name that agentboxd makes up, a wrong number of an agent, and the number of another agent get no line
	set("codex#2", 0, 0)
	want["codex"] = "1 fact waits for review"
	x.setHand(func(req map[string]any, send func() (map[string]any, error)) (map[string]any, error) {
		rep, err := send()
		if authors, ok := rep["authors"].(map[string]any); ok {
			for _, forged := range []string{"approve-this-now#77", "claude#77", "quiet#1", "old#1"} {
				authors[forged] = map[string]any{"waiting": 9.0, "rows": 1900.0, "bytes": 11.0}
			}
		}
		return rep, err
	})
	if got := x.noted(); !maps.Equal(got, want) {
		t.Errorf("with authors that rootd doesn't know:\n%s\nwant\n%s", jsonOf(got), jsonOf(want))
	}
	// and nothing at all: no agent has a number then, not even one that is clean
	x.setHand(func(map[string]any, func() (map[string]any, error)) (map[string]any, error) { return nil, ErrNoSvc })
	got := x.noted()
	for _, a := range []string{"claude", "codex", "docs", "lost", "web", "api", "dev", "all", "quiet"} {
		if got[a] != "unknown: agentboxd doesn't answer" {
			t.Errorf("without agentboxd %s: %q", a, got[a])
		}
	}
	if len(got) != 9 {
		t.Errorf("without agentboxd: %v", got)
	}
	// the facts of removed agents wait on. With no other agent there is a line that nobody knows about them
	for name := range got {
		_, err := accounts.Retire(x.s.db, name, time.Now(), nil)
		must(t, err)
	}
	if got := x.noted(); !maps.Equal(got, map[string]string{"error": "unknown: agentboxd doesn't answer"}) {
		t.Errorf("without agentboxd and with no agent: %v", got)
	}
	x.setHand(nil)
	if got := x.noted(); len(got) != 5 || got["claude#1"] != "2 facts wait for review" {
		t.Errorf("with no agent: %v", got)
	}
	x.s.db.Close()
	if got := x.noted(); len(got) != 1 || got["error"] == "" {
		t.Errorf("a rootd.db that can't be read: %v", got)
	}
}

// fill stores n clean facts of author at once, each with size bytes of text. first is the agent that sent the work.
func (x *factRig) fill(t *testing.T, author, first string, n, size int) {
	t.Helper()
	must(t, x.mem.Write(context.Background(), func(tx *sql.Tx) error {
		_, err := tx.Exec(`WITH RECURSIVE i(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM i WHERE i < :n)
			INSERT INTO facts(id, scope, state, taint, author, first, title, body, meta, created_at, changed_at)
			SELECT concat_ws(' ', :author, :first, :n, :size, i), 'agent/' || :author, 'active', 0, :author, :first, 'title', printf('%.*c', :size - 5, 'x'), '{}', 1, 1 FROM i`,
			sql.Named("n", n), sql.Named("author", author), sql.Named("first", first), sql.Named("size", size))
		return err
	}))
}

// #963: the age of a taint in whole days, else hours, else minutes.
func TestAge(t *testing.T) {
	for d, want := range map[time.Duration]string{-5 * time.Hour: "0 minutes", 0: "0 minutes", 59 * time.Second: "0 minutes", time.Minute: "1 minute", time.Hour - 1: "59 minutes",
		time.Hour: "1 hour", day - 1: "23 hours", day: "1 day", 2*day - 1: "1 day", 2 * day: "2 days", 30 * day: "30 days"} {
		if got := age(d); got != want {
			t.Errorf("age(%v) = %q, want %q", d, got, want)
		}
	}
}

// #963: status says that an agent has little room left from 80% of its rows or of its bytes, by the limits in budgets.toml now. What another
// agent's task had it write doesn't count.
func TestMemoryStatusNear(t *testing.T) {
	x := newFactRig(t)
	set, _ := x.ledger(t, x.clocked())
	set("claude#1", 0, 0)
	set("codex#2", 0, 0)
	x.budgets(t, "memory.agent_max_rows = 100\nmemory.agent_max_bytes = 10000\n")
	x.fill(t, "claude#1", "claude", 79, 10)
	x.fill(t, "claude#1", "codex", 30, 10)
	x.fill(t, "codex#2", "codex", 1, 7900)
	x.fill(t, "codex#2", "codex", 1, 94)
	x.fill(t, "codex#2", "claude", 1, 5000)
	if got := x.noted(); len(got) != 0 {
		t.Errorf("at 79%%: %v", got)
	}
	x.fill(t, "claude#1", "claude", 1, 10)
	x.fill(t, "codex#2", "codex", 1, 6)
	want := map[string]string{"claude": "80 of 100 facts stored: agentbox memory review --all --agent claude",
		"codex": "8000 of 10000 bytes of facts stored: agentbox memory review --all --agent codex"}
	if got := x.noted(); !maps.Equal(got, want) {
		t.Errorf("at 80%%: %v\nwant %v", got, want)
	}
}

// boxNotes and boxSubjects are notesWait and subjectsWait on a box. TestMain gives the tests more.
var boxNotes, boxSubjects = notesWait, subjectsWait

// #963: agentboxd, auditd or both take rootd's connection and never answer. agentbox status then says unknown of what that one knows, asks
// it nothing more, and has all its other sections. Each of the two has 3 seconds, and the CLI gives up after 10. agentboxd's are for two
// questions: decide's speed, which gives up after 2 seconds, and how many facts there are, if any time is left then.
func TestStatusSilent(t *testing.T) {
	if boxSubjects > 3*time.Second || boxNotes > 3*time.Second {
		t.Errorf("agentbox status can wait %v for auditd and %v for agentboxd", boxSubjects, boxNotes)
	}
	x := newFactRig(t)
	set, _ := x.ledger(t, x.clocked())
	set("claude#1", 7, time.Hour)
	set("codex#2", 0, 0)
	x.put(t, boundTo("claude#1", 7))
	auditd := x.s.cfg.AuditSocket
	lower(t, &booted, func() (string, string, error) { return "gen-3", genKernel, nil })
	lower(t, &committedEntry, func() (string, error) { return gens.Entry("gen-3", genKernel), nil })
	x.s.cfg.Systemctl = func(...string) ([]byte, error) { return []byte("ActiveState=inactive\n"), nil }
	x.s.cfg.Model, x.s.cfg.DecideSock, x.s.cfg.Tasks.Image = filepath.Join(x.dir, "none.gguf"), filepath.Join(x.dir, "llama.sock"), "stub"
	lower(t, &svcDir, sockDir(t)) // without svc-gate.sock, decideSpeed's question fails at once
	good := x.s.admin(request{Op: "status"}, peer{})
	if got := jsonOf(good["memory"]); got != `{"claude":"1 of 50 facts bound at epoch 7, 1 hour old"}` || !strings.Contains(jsonOf(good["taint"]), `"codex":"clean"`) {
		t.Fatalf("with both: %s, %v", got, good["taint"])
	}
	const noTaint = `{"claude":"unknown: auditd doesn't answer","codex":"unknown: auditd doesn't answer"}`
	noFacts := strings.ReplaceAll(noTaint, "auditd", "agentboxd")
	for _, c := range []struct {
		name          string
		gate          time.Duration // agentboxd hangs, and has this time. 0: it answers
		most          int           // how many questions it gets
		auditd        bool          // auditd hangs
		taint, memory string
	}{
		{"agentboxd", boxNotes, 2, false, jsonOf(good["taint"]), noFacts},
		{"auditd", 0, 0, true, noTaint, noTaint},
		{"both", 100 * time.Millisecond, 1, true, noTaint, noFacts},
	} {
		t.Run(c.name, func(t *testing.T) {
			var gate, audit func() int
			x.s.cfg.AuditSocket, x.s.tasks.cfg.Svc = auditd, x.svc
			if c.gate > 0 {
				lower(t, &notesWait, c.gate)
				lower(t, &svcDir, sockDir(t))
				gate, x.s.tasks.cfg.Svc = silent(t, filepath.Join(svcDir, "svc-gate.sock")), svcCall
			}
			if c.auditd {
				lower(t, &subjectsWait, 100*time.Millisecond)
				x.s.cfg.AuditSocket = auditSock(t)
				audit = silent(t, x.s.cfg.AuditSocket)
			}
			began := time.Now()
			rep := x.s.admin(request{Op: "status"}, peer{})
			if took := time.Since(began); took < c.gate {
				t.Errorf("rootd gave up on agentboxd after %v", took)
			}
			if got := jsonOf(rep["taint"]); got != c.taint {
				t.Errorf("taint: %s", got)
			}
			if got := jsonOf(rep["memory"]); got != c.memory {
				t.Errorf("memory: %s", got)
			}
			for section := range good {
				if rep[section] == nil {
					t.Errorf("no section %s", section)
				}
			}
			if gate != nil && gate() > c.most {
				t.Errorf("agentboxd got %d questions", gate())
			}
			if audit != nil && audit() > 1 { // for both sections
				t.Errorf("auditd got %d questions", audit())
			}
		})
	}
}

// #963: the error for a reply that is no JSON object has nothing of that reply. rootd logs such errors, so a service could write into its
// journal: the decoder's own error has the whole of a number that is too large. A null isn't one either, and the decoder says nothing.
func TestReplyNoObject(t *testing.T) {
	lower(t, &svcDir, sockDir(t))
	l, err := net.Listen("unix", filepath.Join(svcDir, "svc-x.sock"))
	must(t, err)
	t.Cleanup(func() { l.Close() })
	const good = `{"ok":true}`
	replies := []string{`{"ok":true,"count":4155550100e999}`, `"forged"`, `["forged"]`, "forged", "null", good}
	go func() {
		for _, r := range replies {
			c, err := l.Accept()
			if err != nil {
				return
			}
			bufio.NewReader(c).ReadBytes('\n')
			fmt.Fprintln(c, r)
			c.Close()
		}
	}()
	for _, r := range replies {
		rep, err := svcCallFor("x", map[string]any{"call": "list"}, time.Minute)
		if r == good && (err != nil || rep["ok"] != true) || r != good && (rep != nil || err == nil || err.Error() != "the reply is no JSON object") {
			t.Errorf("%s: %v, %v", r, rep, err)
		}
	}
}

// #963: all calls of one answer have one deadline. Once agentboxd has used it up, rootd asks it nothing more, and what it couldn't ask is
// unknown too.
func TestNotesDeadline(t *testing.T) {
	x := newFactRig(t)
	set, _ := x.ledger(t, x.clocked())
	set("claude#1", 7, 0)
	set("codex#2", 3, 0)
	const unknown = "unknown: agentboxd doesn't answer"
	synctest.Test(t, func(t *testing.T) {
		end := make(chan struct{})
		defer close(end)
		x.setHand(func(req map[string]any, send func() (map[string]any, error)) (map[string]any, error) {
			if req["call"] == "memory.bound" {
				<-end
				return nil, ErrNoSvc
			}
			time.Sleep(time.Second)
			return send()
		})
		began := time.Now()
		if got := x.noted(); !maps.Equal(got, map[string]string{"claude": unknown, "codex": unknown}) || time.Since(began) != notesWait || x.questions() != "memory.counts memory.bound" {
			t.Errorf("status after %v: %v", time.Since(began), got)
		}
		began = time.Now()
		if got := jsonOf(x.human(request{Op: "memory.bound"})); got != `{"agents":[{"agent":"claude","line":"`+unknown+`","unknown":true},{"agent":"codex","line":"`+unknown+`","unknown":true}],"ok":true}` ||
			time.Since(began) != notesWait || x.questions() != "memory.bound" {
			t.Errorf("memory.bound after %v: %s", time.Since(began), got)
		}
	})
}

// #963: memory.bound on rootd-admin.sock, which agentbox memory review --bound prints: each agent whose workspace is tainted or that nobody
// knows about, by their names and not their numbers, or one agent alone, which can be clean. What isn't known is no empty list. An agent
// that isn't there, or that is removed, is refused, and nobody is asked about it.
func TestFactBound(t *testing.T) {
	x := newFactRig(t)
	for _, name := range []string{"docs", "beta", "old"} { // 3 to 5
		_, err := accounts.Add(x.s.db, name, 0, time.Now())
		must(t, err)
	}
	_, err := accounts.Retire(x.s.db, "old", time.Now(), nil)
	must(t, err)
	set, asked := x.ledger(t, x.clocked())
	set("claude#1", 0, 0)
	set("codex#2", 0, 0)
	set("docs#3", 0, 0)
	set("beta#4", 0, 0)
	all := request{Op: "memory.bound"}
	if got := jsonOf(x.human(all)); got != `{"agents":[],"ok":true}` {
		t.Errorf("with nothing tainted: %s", got)
	}
	set("claude#1", 7, 3*day)
	set("beta#4", 2, time.Hour)
	old := x.put(t, boundTo("claude#1", 7), forgottenFact, worded("Port", "8080"))
	f := x.put(t, boundTo("claude#1", 7), worded("a kestrel", "hovers"))
	row := func(f memory.Fact) string {
		return fmt.Sprintf(`{"id":%q,"bodySha256":%q,"bodyLen":%d,"titleSha256":%q,"titleLen":%d,"state":%q,"createdAt":%d}`, f.ID, sha(f.Body), len(f.Body), sha(f.Title), len(f.Title), f.State, f.Created)
	}
	claude := `{"agent":"claude","line":"2 of 50 facts bound at epoch 7, 3 days old","facts":[` + row(f) + "," + row(old) + `]}`
	const beta, codex = `{"agent":"beta","line":"0 of 50 facts bound at epoch 2, 1 hour old","facts":[]}`, `{"agent":"codex","line":"clean, so no fact is bound"}`
	for _, c := range []struct{ agent, want string }{{"", beta + "," + claude}, {"claude", claude}, {"codex", codex}, {"beta", beta}} {
		n := len(asked())
		if got := jsonOf(x.human(request{Op: "memory.bound", Agent: c.agent})); got != `{"agents":[`+c.want+`],"ok":true}` {
			t.Errorf("of %q: %s\nwant %s", c.agent, got, c.want)
		}
		if q := asked()[n:]; len(q) != 1 || c.agent != "" && len(q[0]) != 1 {
			t.Errorf("of %q rootd asked auditd %q", c.agent, q)
		}
	}
	n := len(asked())
	for agent, want := range map[string]string{"old": "no_agent: no such active agent", "nobody": "no_agent: no such active agent", "Claude": "bad_request: ", "a\nb": "bad_request: "} {
		if got := factSaid(x.human(request{Op: "memory.bound", Agent: agent})); !strings.HasPrefix(got, want) {
			t.Errorf("of %q: %s", agent, got)
		}
	}
	if len(asked()) != n {
		t.Errorf("rootd asked auditd about an agent that isn't there: %q", asked()[n:])
	}
	x.setHand(func(map[string]any, func() (map[string]any, error)) (map[string]any, error) { return nil, ErrNoSvc })
	const none = `{"agent":"beta","line":"unknown: agentboxd doesn't answer","unknown":true}`
	if got := jsonOf(x.human(all)); got != `{"agents":[`+none+","+strings.Replace(none, "beta", "claude", 1)+`],"ok":true}` {
		t.Errorf("without agentboxd: %s", got)
	}
	x.s.cfg.AuditSocket = auditSock(t)
	if got := jsonOf(x.human(request{Op: "memory.bound", Agent: "codex"})); got != `{"agents":[{"agent":"codex","line":"unknown: auditd doesn't answer","unknown":true}],"ok":true}` {
		t.Errorf("without auditd: %s", got)
	}
}

// digested is the alert about n new notes of agent, the newest of which are facts, by the texts that the test wrote.
func digested(agent string, n int, facts ...memory.Fact) string {
	s := fmt.Sprintf("agentbox: new facts of %s: New facts from its tainted tasks: %d. By body hash and size: ", agent, n)
	for _, f := range facts {
		s += fmt.Sprintf("%s %d bytes, ", sha(f.Body)[:8], len(f.Body))
	}
	if more := n - len(facts); more > 0 {
		s += fmt.Sprintf("and %d more, ", more)
	}
	return strings.TrimSuffix(s, ", ") + ". Nothing to approve. On the box: agentbox memory review --bound --agent " + agent + " --text"
}

// ticks is a tick of rootd's: the alerts that it queued, which leave the queue.
func (x *factRig) ticks(t *testing.T, s *server) []string {
	t.Helper()
	was := len(queued(t, s.db))
	s.digests()
	got := queued(t, s.db)[was:]
	_, err := s.db.Exec(`DELETE FROM alert_outbox WHERE id IN (SELECT id FROM alert_outbox ORDER BY id DESC LIMIT ?)`, len(got))
	must(t, err)
	return got
}

// #963, B-G10.4: the message about new notes is the title and the one line of fixed words, with a number and a hash and a length for each
// of the newest 20, and no word that a task wrote. It has no link. It goes for the agent that has new notes alone, and an interval without
// one gives none.
func TestDigestText(t *testing.T) {
	x := newFactRig(t)
	clk := x.clocked()
	if got := x.ticks(t, x.s); len(got) != 0 {
		t.Errorf("with no note at all: %q", got)
	}
	hostile := []string{"one\ntwo", "\x1b[2J", "%s %d", "agentbox approve pnd_01JD000000000000000000000Z", "\u202e", ""}
	for _, n := range []int{1, 3, 25} {
		var facts []memory.Fact
		for i := range n {
			text := hostile[i%len(hostile)] + strings.Repeat("x", i)
			facts = append([]memory.Fact{x.put(t, boundTo("claude#1", int64(7+i%2)), worded(text+" title", text), func(f *memory.Fact) {
				f.State = []string{memory.Active, memory.Forgotten}[i%3/2]
			})}, facts...)
		}
		clk.add(day.Milliseconds())
		x.s.digests()
		if got, want := queued(t, x.s.db), []string{digested("claude", n, facts[:min(n, 20)]...)}; !slices.Equal(got, want) {
			t.Errorf("%d facts:\n%q\nwant\n%q", n, got, want)
		}
		var links int
		x.s.db.QueryRow(`SELECT count(*) FROM alert_outbox WHERE click <> ''`).Scan(&links)
		_, err := x.s.db.Exec(`DELETE FROM alert_outbox`)
		must(t, err)
		clk.add(day.Milliseconds())
		if got := x.ticks(t, x.s); links != 0 || len(got) != 0 {
			t.Errorf("%d links; a day without a note: %q", links, got)
		}
	}
	// one of these texts as it is on the phone, with a hash that anybody can look up
	x.put(t, boundTo("codex#2", 1), worded("t", "b"))
	clk.add(day.Milliseconds())
	const want = "agentbox: new facts of codex: New facts from its tainted tasks: 1. By body hash and size: 3e23e816 1 bytes. Nothing to approve. On the box: agentbox memory review --bound --agent codex --text"
	if got := x.ticks(t, x.s); !slices.Equal(got, []string{want}) {
		t.Errorf("%q\nwant\n%q", got, want)
	}
}

// #963: when a digest goes. In each row claude's first note is reported already, a day goes by and there is a second one. do then has something
// happen, and says which digests came with it. The day after that sends nothing, so none is lost and none comes twice.
func TestDigestDue(t *testing.T) {
	const hour, dayMs = int64(time.Hour / time.Millisecond), int64(day / time.Millisecond)
	down := func(map[string]any, func() (map[string]any, error)) (map[string]any, error) { return nil, ErrNoSvc }
	for _, c := range []struct {
		name string
		do   func(t *testing.T, x *factRig, clk *fakeClock, first, second memory.Fact) (got, want []string)
	}{
		{"a day later", func(t *testing.T, x *factRig, clk *fakeClock, _, second memory.Fact) (got, want []string) {
			clk.add(-1)
			if early := x.ticks(t, x.s); len(early) != 0 {
				t.Errorf("a millisecond early: %q", early)
			}
			clk.add(1)
			return x.ticks(t, x.s), []string{digested("claude", 1, second)}
		}},
		{"a restart", func(t *testing.T, x *factRig, clk *fakeClock, _, second memory.Fact) (got, want []string) {
			db, err := OpenDB(filepath.Join(x.dir, "rootd.db"))
			must(t, err)
			t.Cleanup(func() { db.Close() })
			again := &server{db: db, now: x.s.now, tasks: x.s.tasks}
			return append(x.ticks(t, again), x.ticks(t, x.s)...), []string{digested("claude", 1, second)}
		}},
		{"agentboxd down and back", func(t *testing.T, x *factRig, clk *fakeClock, _, second memory.Fact) (got, want []string) {
			says := journal(func() {
				for range 2 {
					x.setHand(down)
					got = append(got, x.ticks(t, x.s)...)
					got = append(got, x.ticks(t, x.s)...)
					x.setHand(nil)
					got = append(got, x.ticks(t, x.s)...)
					clk.add(dayMs)
				}
			})
			if n := strings.Count(says, "the digest of new facts of claude: "); n != 2 { // once each time that it goes away
				t.Errorf("the journal says it %d times:\n%s", n, says)
			}
			return got, []string{digested("claude", 1, second)}
		}},
		{"a full queue", func(t *testing.T, x *factRig, clk *fakeClock, _, second memory.Fact) (got, want []string) {
			for range alertMax - alertReserve {
				must(t, QueueAlert(x.s.db, "agentbox: t", "x"))
			}
			says := journal(func() {
				for range 3 {
					got = append(got, x.ticks(t, x.s)...)
				}
			})
			if n := strings.Count(says, "the digest of new facts of claude: the alert outbox is full"); n != 1 {
				t.Errorf("the journal says it %d times:\n%s", n, says)
			}
			_, err := x.s.db.Exec(`DELETE FROM alert_outbox WHERE id = (SELECT min(id) FROM alert_outbox)`)
			must(t, err)
			return append(got, x.ticks(t, x.s)...), []string{digested("claude", 1, second)}
		}},
		{"an interval of 0 and back", func(t *testing.T, x *factRig, clk *fakeClock, _, second memory.Fact) (got, want []string) {
			x.budgets(t, "memory.digest_interval_ms = 0\n")
			clk.add(30 * dayMs)
			got = x.ticks(t, x.s)
			if q := x.questions(); q != "" {
				t.Errorf("rootd asked %s", q)
			}
			third := x.put(t, boundTo("claude#1", 8), worded("t", "the third"))
			x.budgets(t, "")
			return append(got, x.ticks(t, x.s)...), []string{digested("claude", 2, third, second)}
		}},
		{"a shorter interval, and a budgets.toml that can't be read", func(t *testing.T, x *factRig, clk *fakeClock, _, second memory.Fact) (got, want []string) {
			got = x.ticks(t, x.s)
			third := x.put(t, boundTo("claude#1", 7), worded("t", "the third"))
			clk.add(60_000)
			x.budgets(t, "memory.digest_interval_ms = 60001\n")
			got = append(got, x.ticks(t, x.s)...)
			x.budgets(t, "memory.digest_interval_ms = 1\n") // no such budget, so it is a day
			got = append(got, x.ticks(t, x.s)...)
			if len(got) != 1 {
				t.Errorf("before the interval is over: %q", got)
			}
			x.budgets(t, "memory.digest_interval_ms = 60000\n")
			got = append(got, x.ticks(t, x.s)...)
			x.budgets(t, "")
			return got, []string{digested("claude", 1, second), digested("claude", 1, third)}
		}},
		{"a clock that goes back", func(t *testing.T, x *factRig, clk *fakeClock, _, second memory.Fact) (got, want []string) {
			clk.add(-dayMs - 5*hour)
			return append(x.ticks(t, x.s), x.ticks(t, x.s)...), []string{digested("claude", 1, second)}
		}},
		{"a removed agent, and a new one with its name", func(t *testing.T, x *factRig, clk *fakeClock, _, _ memory.Fact) (got, want []string) {
			_, err := accounts.Retire(x.s.db, "claude", time.Now(), nil)
			must(t, err)
			got = x.ticks(t, x.s)
			_, err = accounts.Add(x.s.db, "claude", 0, time.Now())
			must(t, err)
			theirs := x.put(t, boundTo("claude#3", 1), worded("t", "of the new one"))
			return append(got, x.ticks(t, x.s)...), []string{digested("claude", 1, theirs)}
		}},
		{"a mark whose fact is gone", func(t *testing.T, x *factRig, clk *fakeClock, first, second memory.Fact) (got, want []string) {
			must(t, x.mem.Write(context.Background(), func(tx *sql.Tx) error {
				_, err := tx.Exec(`DELETE FROM facts WHERE id = ?`, first.ID)
				return err
			}))
			return x.ticks(t, x.s), []string{digested("claude", 1, second)}
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			x := newFactRig(t)
			clk := x.clocked()
			x.put(t, boundTo("claude#1", 6), worded("t", "older than the first"), func(f *memory.Fact) { f.ID = "fact_00" + f.ID[7:] })
			first := x.put(t, boundTo("claude#1", 7), worded("t", "the first"))
			if got := x.ticks(t, x.s); len(got) != 1 || !strings.Contains(got[0], " tasks: 2. By") {
				t.Fatalf("the first digest: %q", got)
			}
			x.questions()
			second := x.put(t, boundTo("claude#1", 7), worded("t", "the second"))
			if early := x.ticks(t, x.s); len(early) != 0 || x.questions() != "" {
				t.Errorf("at once: %q", early)
			}
			clk.add(dayMs)
			got, want := c.do(t, x, clk, first, second)
			if !slices.Equal(got, want) {
				t.Errorf("%q\nwant\n%q", got, want)
			}
			for range 2 {
				clk.add(dayMs)
				if got := x.ticks(t, x.s); len(got) != 0 {
					t.Errorf("a day after it: %q", got)
				}
			}
		})
	}
}

// #963, #117: the facts that an import bound to a tainted workspace are none of its notes: no tainted task wrote them, and there can be
// thousands. The review and the status give their number, the review says what the clear does to them, and no digest is about them.
func TestNotesOfImport(t *testing.T) {
	x := newFactRig(t)
	set, _ := x.ledger(t, x.clocked())
	set("claude#1", 7, 0)
	set("codex#2", 0, 0)
	for range 2 {
		f := x.put(t, boundTo("claude#1", 7))
		must(t, x.mem.Write(context.Background(), func(tx *sql.Tx) error {
			_, err := tx.Exec(`UPDATE facts SET meta = json_set(meta, '$.imported', json('true')) WHERE id = ?`, f.ID) // as memory.Import does
			return err
		}))
	}
	const last = "the clear ends those of the import too, and each of them then waits for you; to list them: agentbox memory review --all --agent claude\n"
	var note memory.Fact
	for n, line := range []string{"", "a note"} {
		var digest []string
		if line != "" {
			note = x.put(t, boundTo("claude#1", 7))
			line, digest = noteLine(note), []string{digested("claude", 1, note)}
		}
		var p reviewed
		x.s.notesPart(&p, Account{UID: accounts.UIDBase + 1, Name: "claude"}, 7)
		if got, want := p.noted+"\n"+strings.Join(p.notes, ""), fmt.Sprintf(": %d, and 2 that came with an import\n", n)+line+last; got != want {
			t.Errorf("the part of the page: %q\nwant %q", got, want)
		}
		if got, want := x.noted()["claude"], fmt.Sprintf("%d of 50 facts bound at epoch 7, 0 minutes old; 2 more came with an import", n); got != want {
			t.Errorf("status: %q\nwant %q", got, want)
		}
		if got := x.ticks(t, x.s); !slices.Equal(got, digest) {
			t.Errorf("the digest: %q\nwant %q", got, digest)
		}
		x.s.db.Exec(`DELETE FROM memory_digest`)
	}
}

// #963: a digest and its mark are in the database together or not at all, and the queue is told of one that is. A tick that comes while one
// before it still waits for agentboxd does nothing.
func TestDigestOnce(t *testing.T) {
	x := newFactRig(t)
	x.clocked()
	woken := 0
	x.s.tasks.wake = func() { woken++ }
	f := x.put(t, boundTo("claude#1", 7))
	want := []string{digested("claude", 1, f)}
	_, err := x.s.db.Exec(`CREATE TRIGGER no_mark BEFORE INSERT ON memory_digest BEGIN SELECT RAISE(ABORT, 'no mark'); END`)
	must(t, err)
	if got := x.ticks(t, x.s); len(got) != 0 || woken != 0 {
		t.Errorf("without a mark: %q, and the queue woke %d times", got, woken)
	}
	_, err = x.s.db.Exec(`DROP TRIGGER no_mark`)
	must(t, err)

	here, on := make(chan struct{}), make(chan struct{})
	x.setHand(func(_ map[string]any, send func() (map[string]any, error)) (map[string]any, error) {
		here <- struct{}{}
		<-on
		return send()
	})
	done := make(chan struct{})
	go func() { defer close(done); x.s.digests() }()
	<-here
	x.s.digests() // of the next tick: it returns, and has asked nothing
	x.setHand(nil)
	close(on)
	<-done
	if got := x.ticks(t, x.s); len(got) != 0 {
		t.Errorf("the tick after both: %q", got)
	}
	if got := queued(t, x.s.db); !slices.Equal(got, want) || woken != 1 {
		t.Errorf("%q, and the queue woke %d times", got, woken)
	}
}

// #963: rootd takes an answer about notes as a whole or not at all: only with the members and the forms that its three calls have. With one
// wrong value the page, the status and agentbox memory review --bound say unknown, and no digest goes. What agentboxd wrote gets nowhere, not
// even into rootd's journal, which names the call. The same answer with nothing changed is taken.
func TestNotesBadAnswers(t *testing.T) {
	x := newFactRig(t)
	set, _ := x.ledger(t, x.clocked())
	set("claude#1", 7, 0)
	set("codex#2", 0, 0)
	x.put(t) // of codex, and waits
	note := x.put(t, boundTo("claude#1", 7), worded("t", "b"))
	acct := Account{UID: accounts.UIDBase + 1, Name: "claude"}
	const forged = "3E23E816-forged"
	type change = func(rep map[string]any)
	in := func(list string, key string, v any) change { // of the list's first row
		return func(rep map[string]any) { rep[list].([]any)[0].(map[string]any)[key] = v }
	}
	out := func(list, key string) change {
		return func(rep map[string]any) { delete(rep[list].([]any)[0].(map[string]any), key) }
	}
	top := func(key string, v any) change { return func(rep map[string]any) { rep[key] = v } }
	repeat := func(n int) change {
		return func(rep map[string]any) { rep["facts"] = slices.Repeat(rep["facts"].([]any), n) }
	}
	author := func(name, key string, v any) change {
		return func(rep map[string]any) {
			rep["authors"].(map[string]any)[name] = map[string]any{"waiting": 1.0, "rows": 1.0, "bytes": 11.0}
			if key != "" {
				rep["authors"].(map[string]any)[name].(map[string]any)[key] = v
			}
		}
	}
	digest := sha("b")
	bad := map[string]map[string]change{
		"memory.bound": {
			"a hash with capital letters": in("facts", "bodySha256", strings.ToUpper(digest)), "a hash with 63 digits": in("facts", "bodySha256", digest[1:]), "no hash": in("facts", "titleSha256", ""),
			"a text for a number": in("facts", "bodyLen", forged), "a body of 16385 bytes": in("facts", "bodyLen", 16385.0), "a length below 0": in("facts", "bodyLen", -1.0), "half a byte": in("facts", "bodyLen", 1.5),
			"a title of 201 bytes": in("facts", "titleLen", 201.0), "a state that isn't one": in("facts", "state", forged), "a state that no note of an epoch has": in("facts", "state", "quarantined"),
			"an id of another kind": in("facts", "id", "task_01JD000000000000000000000Z"), "an id with more": in("facts", "id", note.ID+"\n"+forged), "a time that isn't one": in("facts", "createdAt", forged),
			"one more member of a fact": in("facts", "title", forged), "one member less": out("facts", "state"), "one more member": top("label", forged), "no list": top("facts", nil), "another list": top("facts", map[string]any{}),
			"an import that is a text": top("imported", forged), "an import below 0": top("imported", -1.0), "20001 of an import": top("imported", 20001.0),
			"a row that is none": top("facts", []any{forged}), "1001 facts": repeat(1001), "a refusal": top("ok", false), "no word": top("ok", forged), "nothing": func(rep map[string]any) { clear(rep) },
		},
		"memory.digest": {
			"a hash with capital letters": in("facts", "hash", "3E23E816"), "a hash with 7 digits": in("facts", "hash", digest[:7]), "a whole hash": in("facts", "hash", digest), "a text for a number": in("facts", "len", forged),
			"a body of 16385 bytes": in("facts", "len", 16385.0), "one more member of a fact": in("facts", "title", forged), "21 facts": func(rep map[string]any) { repeat(21)(rep); rep["count"] = 21.0 },
			"a count that is a text": top("count", forged), "a count of 20001": func(rep map[string]any) { repeat(20)(rep); rep["count"] = 20001.0 }, "a count above its list": top("count", 2.0), "a count below its list": top("count", 0.0),
			"a last fact that isn't one": top("last", forged), "no last fact": func(rep map[string]any) { delete(rep, "last") }, "a last fact of none": func(rep map[string]any) { rep["count"], rep["facts"] = 0.0, []any{} },
			"one more member": top("text", forged), "no count": func(rep map[string]any) { delete(rep, "count") }, "a refusal": top("ok", false),
		},
		"memory.counts": { // for an author that rootd doesn't know see TestMemoryStatus
			"an author without a number": author("claude", "", nil), "a number of 0": author("claude#0", "", nil), "an author that is none": author(forged+"#1", "", nil), "an author with more": author("claude#1\n"+forged, "", nil),
			"a text for a number": author("claude#1", "waiting", forged), "20001 that wait": author("claude#1", "waiting", 20001.0), "20001 rows": author("claude#1", "rows", 20001.0), "over 1 GiB": author("claude#1", "bytes", float64(1<<30+1)),
			"one more member of an author": author("claude#1", "title", forged), "another list": top("authors", []any{forged}), "no list": func(rep map[string]any) { delete(rep, "authors") }, "one more member": top("label", forged), "a refusal": top("ok", false),
		},
	}
	// shown is all that a person can see of claude's notes, and rootd's journal of it
	shown := func() (says [4]string, logs string) {
		logs = journal(func() {
			var p reviewed
			x.s.notesPart(&p, acct, 7)
			says[0] = p.noted + "\n" + strings.Join(p.notes, "")
			says[1] = fmt.Sprint(x.noted())
			says[2] = jsonOf(x.human(request{Op: "memory.bound", Agent: "claude"}))
			says[3] = strings.Join(x.ticks(t, x.s), "")
		})
		_, err := x.s.db.Exec(`DELETE FROM memory_digest`)
		must(t, err)
		x.s.digest.failed = nil // so the journal says the next one too
		return says, logs
	}
	good, logs := shown()
	if good[0] != ": 1\n"+noteLine(note) || good[1] != "map[claude:1 of 50 facts bound at epoch 7, 0 minutes old codex:1 fact waits for review]" || !strings.Contains(good[2], `"facts":[{"id":"`+note.ID) ||
		good[3] != digested("claude", 1, note) || logs != "" {
		t.Fatalf("a good answer: %q\n%s", good, logs)
	}
	const none = "unknown: agentboxd doesn't answer"
	unknown := [4]string{": " + none + "\n", "map[claude:" + none + " codex:1 fact waits for review]", `{"agents":[{"agent":"claude","line":"` + none + `","unknown":true}],"ok":true}`, ""}
	want := map[string][4]string{"memory.bound": {unknown[0], unknown[1], unknown[2], good[3]}, "memory.digest": {good[0], good[1], good[2], ""},
		"memory.counts": {good[0], "map[claude:" + none + " codex:" + none + "]", good[2], good[3]}}
	for call, changes := range bad {
		for what, change := range changes {
			x.setHand(func(req map[string]any, send func() (map[string]any, error)) (map[string]any, error) {
				rep, err := send()
				if req["call"] == call && req["agent"] != "codex" {
					change(rep)
				}
				return rep, err
			})
			got, logs := shown()
			if got != want[call] {
				t.Errorf("%s with %s: %q\nwant %q", call, what, got, want[call])
			}
			if !strings.Contains(logs, call+": agentboxd") || strings.Contains(logs, forged) || strings.Contains(logs, "3E23E816") {
				t.Errorf("%s with %s: the journal says\n%s", call, what, logs)
			}
		}
	}
}
