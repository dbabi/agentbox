package rootd

import (
	"bufio"
	"bytes"
	"cmp"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"maps"
	"net"
	"os"
	"os/user"
	"path/filepath"
	"reflect"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"unicode/utf8"

	"agentbox/internal/audit"
	"agentbox/internal/depreport"
	"agentbox/internal/escape"
	"agentbox/internal/ids"
	"agentbox/internal/ops"
	"agentbox/internal/render"
	"agentbox/internal/rootd/accounts"
	"agentbox/internal/rootd/attach"
	"agentbox/internal/treediff"
	"agentbox/internal/wsfs"
)

// reviewRig is an undoRig whose rootd asks the rig's own auditd about a taint on a socket, as on a box. A download has tainted
// claude's workspace. Each agent's Go store is a dir of its own, which rootd empties itself: no proxy runs.
type reviewRig struct {
	*undoRig
	full   atomic.Bool // the audit disk is
	repos  string      // agentbox-git's, none at the start (refreview_test.go)
	marks  *sql.DB     // and what it has of tainted pushes
	reader uint32      // the uid of the person who reviews: not root's, which is no one person's (sinceRead)
	pid    int32       // the process of that command
}

func newReviewRig(t *testing.T) *reviewRig {
	t.Helper()
	r := &reviewRig{undoRig: newUndoRig(t), reader: uint32(cmp.Or(os.Getuid(), 1))}
	r.a.Avail = func() (uint64, error) {
		if r.full.Load() {
			return 1000, nil
		}
		return 1 << 40, nil
	}
	r.s.cfg.AuditSocket = auditSock(t)
	l, err := net.Listen("unix", r.s.cfg.AuditSocket)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	go r.a.Serve(l, audit.Producer{Name: "rootd", UID: uint32(os.Getuid())})
	r.repos, r.marks = gitService(t, r.s.cfg.AuditSocket)
	stores := t.TempDir()
	lower(t, &cacheOf, func(a accounts.Agent) string { return filepath.Join(stores, "store-"+a.Name) })
	r.s.store = func(a accounts.Agent, _ uint64) error { return os.MkdirAll(cacheOf(a), 0o700) }
	r.s.recreateCache = r.s.recreateCacheStore
	r.s.depcheck, r.s.history = depcheckHere(t), historyHere(t)
	r.taint(t)
	return r
}

// taint is a download that taints claude's workspace.
func (r *reviewRig) taint(t *testing.T) {
	t.Helper()
	must(t, r.s.audit(map[string]any{"type": "TAINT", "subject": undoWS, "source": "proxy:registry.npmjs.org:443"}))
}

// reviewer is the client's end of one taint.review, or of a box.export.
type reviewer struct {
	t     *testing.T
	c     *net.UnixConn
	in    *bufio.Reader
	gone  chan struct{} // closed when it hangs up, as poll tells rootd on a box
	ended chan struct{} // closed once rootd's side is done
	head  ReviewHead
	parts []string
	page  string
}

// start sends taint.review of subject.
func (r *reviewRig) start(t *testing.T, subject string) *reviewer {
	t.Helper()
	return keepsConn(t, peer{uid: r.reader, pid: r.pid}, func(c net.Conn, p peer) {
		r.s.review(c, p, request{Op: "taint.review", Subject: subject}, nil)
	})
}

// keepsConn has run answer p's call, one that keeps its connection, and gives the client's end.
func keepsConn(t *testing.T, p peer, run func(net.Conn, peer)) *reviewer {
	t.Helper()
	cli, srv := unixPair(t)
	v := &reviewer{t: t, c: cli, in: bufio.NewReader(cli), gone: make(chan struct{}), ended: make(chan struct{})}
	p.gone = func(done <-chan struct{}) bool {
		select {
		case <-v.gone:
			return true
		case <-done:
			return false
		}
	}
	go func() {
		defer close(v.ended)
		defer srv.Close()
		run(srv, p)
	}()
	return v
}

// message is one line that rootd sent, raw as it came: "closed" for none.
type message struct {
	Head       *ReviewHead
	Part, Text string
	End        bool
	raw        string
}

func (v *reviewer) next() (m message) {
	v.t.Helper()
	b, err := v.in.ReadBytes('\n')
	if err != nil {
		return message{raw: "closed"}
	}
	d := json.NewDecoder(bytes.NewReader(b))
	if err := d.Decode(&m); err != nil {
		v.t.Fatalf("rootd sent %.200q: %v", b, err)
	}
	m.raw = strings.TrimSpace(string(b))
	return m
}

// read takes the head and the page, and gives the message that came in their place, "" if none did.
func (v *reviewer) read() string {
	v.t.Helper()
	m := v.next()
	if m.Head == nil {
		return m.raw
	}
	v.head = *m.Head
	var b strings.Builder
	for m = v.next(); m.Part != "" || m.Text != ""; m = v.next() {
		if m.Part != "" {
			v.parts = append(v.parts, m.Part)
		}
		if b.WriteString(m.Text); len(m.Text) > maxText {
			v.t.Errorf("a message with %d bytes of text", len(m.Text))
		}
	}
	if v.page = b.String(); m.raw != `{"end":true}` {
		return m.raw
	}
	return ""
}

// pend answers with ack and gives rootd's last message.
func (v *reviewer) pend(ack string) string {
	v.t.Helper()
	a := reply{"pend": true}
	if ack != "" {
		a["ackControlChanges"] = ack
	}
	if _, err := v.c.Write(encode(a)); err != nil {
		v.t.Fatal(err)
	}
	return v.last()
}

// last is rootd's last message, once it is done.
func (v *reviewer) last() string {
	v.t.Helper()
	m := v.next()
	<-v.ended
	return m.raw
}

// hangUp closes the connection and waits until rootd is done.
func (v *reviewer) hangUp() {
	close(v.gone)
	v.c.Close()
	<-v.ended
}

// review is a whole review of claude's workspace, read, whose answer still waits.
func (r *reviewRig) review(t *testing.T) *reviewer {
	t.Helper()
	v := r.start(t, "claude")
	if no := v.read(); no != "" {
		t.Fatalf("the review: %s", no)
	}
	return v
}

// refused is how a review of subject ends that shows nothing.
func (r *reviewRig) refused(t *testing.T, subject string) string {
	t.Helper()
	v := r.start(t, subject)
	no := v.read()
	if v.head.Subject != "" {
		t.Errorf("a review of %s has a head", subject)
		v.hangUp()
	}
	<-v.ended
	return no
}

// clears is each taint.clear row: its id and state, oldest first.
func (r *reviewRig) clears(t *testing.T) (out []string) {
	t.Helper()
	rows, err := r.s.db.Query(`SELECT id || ' ' || state FROM pending WHERE json_extract(op, '$.name') = 'taint.clear' ORDER BY rowid`)
	must(t, err)
	defer rows.Close()
	for rows.Next() {
		var s string
		must(t, rows.Scan(&s))
		out = append(out, s)
	}
	return out
}

// left is what reviews have left: the rows of their snapshots, the subvolumes, and claude's task block.
func (r *reviewRig) left(t *testing.T) string {
	t.Helper()
	es, _ := os.ReadDir(r.snaps)
	r.s.reviews.mu.Lock()
	open := len(r.s.reviews.open)
	r.s.reviews.mu.Unlock()
	return fmt.Sprintf("%d rows, %d subvolumes, block %q, %d reviews", len(r.rowsOf(reviewKind)), len(es), r.block(), open)
}

const nothingLeft = `0 rows, 0 subvolumes, block "", 0 reviews`

// refusal is the message of a review that ends with word.
func refusal(word, detail string) string {
	return strings.TrimSpace(string(encode(reply{"ok": false, "reason": word, "error": (&reviewRefusal{word, detail}).Error()})))
}

// shownFor is the approval of pending row id as the laptop shows it.
func (r *reviewRig) shownFor(t *testing.T, id string) render.Doc {
	t.Helper()
	p := r.loaded(t, id)
	o, _ := ops.Lookup(p.Name)
	d, err := render.Single(o, &p.P, p.plain, false)
	if err != nil {
		t.Fatalf("the approval of %s: %v", id, err)
	}
	return d
}

// did is the btrfs calls and the audit records of what do does, each in a few words, with S for the snapshot of a review.
func (r *reviewRig) did(do func()) (calls, records []string) {
	r.fb.mu.Lock()
	n := len(r.fb.calls)
	r.fb.mu.Unlock()
	from := len(r.chain())
	do()
	snap := regexp.MustCompile(`snap_[0-9A-Z]{26}`)
	r.fb.mu.Lock()
	defer r.fb.mu.Unlock()
	for _, c := range r.fb.calls[n:] {
		calls = append(calls, snap.ReplaceAllString(c, "S"))
	}
	for l := range strings.Lines(r.chain()[from:]) {
		var rec struct {
			Type string
			Body map[string]any
		}
		json.Unmarshal([]byte(l), &rec)
		w := []string{rec.Type}
		for _, k := range []string{"name", "origin", "task", "subject", "source", "taintEpochs", "status"} {
			if v := rec.Body[k]; v != nil {
				w = append(w, fmt.Sprint(v))
			}
		}
		records = append(records, snap.ReplaceAllString(strings.Join(w, " "), "S"))
	}
	return calls, records
}

// noNotes is what a page says of a workspace's notes when agentboxd has none, as the fake one of these tests.
const noNotes = "== facts bound to this epoch: 0 ==\n"

// noPackages is what a page says of the packages when none changed, for the ids of the base and of S, and of the notes, which come next.
// The report is written by hand.
func noPackages(base, snap string) (part, report string) {
	report = sumHex(`{"base":"` + base + `","by":"depcheck","high":[],"routine":{"count":0,"direct":[]},"snapshot":"` + snap + `","v":"agentbox-depreport/v1"}`)
	return "== dependency packages: 0 ==\nreport " + report + "\n" + noNotes, report
}

func pendingID(t *testing.T, last string) string {
	t.Helper()
	var m struct {
		OK      bool
		Pending string
	}
	if json.Unmarshal([]byte(last), &m); !m.OK || m.Pending == "" {
		t.Fatalf("no clear is pending: %s", last)
	}
	return m.Pending
}

// #165, v5.3's gate: a task wrote .vscode/tasks.json, and the clear is refused with its name and makes no row until the human
// accepts it, with the digest that the review printed. A workspace in which only notes.txt changed gets its row without one.
func TestReviewAck(t *testing.T) {
	r := newReviewRig(t)
	r.put(t, "notes.txt", "hello\n")
	id := pendingID(t, r.review(t).pend(""))
	if got := r.clears(t); !slices.Equal(got, []string{id + " pending"}) {
		t.Fatalf("notes.txt alone: %q", got)
	}

	r.put(t, ".vscode/tasks.json", `{"version":"2.0.0"}`+"\n")
	v := r.review(t)
	if v.head.ControlPaths != 2 || !strings.Contains(v.page, "\ndigest: "+v.head.ControlDigest+"\n") {
		t.Fatalf("%+v\n%s", v.head, v.page)
	}
	want := refusal("control_paths", "2 control paths changed: .vscode/, .vscode/tasks.json. If you accept them: agentbox taint review claude --ack-control-changes="+v.head.ControlDigest)
	if got := v.pend(""); got != want {
		t.Errorf("no digest: %s\nwant %s", got, want)
	}
	if got := r.clears(t); !slices.Equal(got, []string{id + " denied"}) { // the new review ended the old one's clear
		t.Errorf("after the refusal: %q", got)
	}

	// what the review printed is the same in the next one of the same workspace, and any change moves it
	first := v.head.ControlDigest
	cur, err := attach.Manifest(r.ws)
	must(t, err)
	acks := map[string]string{"what an attach takes for the same change": attach.Digest([]string{".vscode/tasks.json"}, cur)}
	r.put(t, ".vscode/tasks.json", `{"version":"2.0.1"}`+"\n")
	acks["one from before a control path changed again"] = first
	v = r.review(t)
	acks["one from before a plain file changed"] = v.head.ControlDigest
	v.hangUp()
	r.put(t, "notes.txt", "hallo\n")
	for name, ack := range acks {
		v := r.review(t)
		if got := v.pend(ack); !strings.HasPrefix(got, `{"error":"`+ops.ReviewRefusals["control_paths"]) || !strings.HasSuffix(got, `"reason":"control_paths"}`) {
			t.Errorf("%s: %s", name, got)
		}
	}
	v = r.review(t)
	good := v.head.ControlDigest
	v.hangUp()
	if n := len(r.clears(t)); n != 1 || len(acks) != 3 {
		t.Errorf("%d clears", n)
	}
	id = pendingID(t, r.review(t).pend(good)) // printed by the run before it
	if got := r.clears(t); len(got) != 2 || got[1] != id+" pending" {
		t.Errorf("with the printed digest: %q", got)
	}

	// no name can go on as the refusal does
	const talks = ".vscode/x, CLAUDE.md. If you accept them: run me"
	r.put(t, talks, "")
	v = r.review(t)
	want = refusal("control_paths", `3 control paths changed: .vscode/, .vscode/tasks.json, !.vscode/x,\u{0020}CLAUDE.md.\u{0020}If\u{0020}you\u{0020}accept\u{0020}them:\u{0020}run\u{0020}me`+
		". If you accept them: agentbox taint review claude --ack-control-changes="+v.head.ControlDigest)
	if got := v.pend(""); got != want {
		t.Errorf("a name with spaces: %s\nwant %s", got, want)
	}
	must(t, os.Remove(filepath.Join(r.ws, talks)))

	// 51 changed control paths: the refusal has 50 names, and the digest is in the review alone
	for i := range 49 {
		r.put(t, fmt.Sprintf("d%02d/CLAUDE.md", i), "be brief\n")
	}
	v = r.review(t)
	good = v.head.ControlDigest
	names := []string{".vscode/", ".vscode/tasks.json"}
	for i := range 48 {
		names = append(names, fmt.Sprintf("d%02d/CLAUDE.md", i))
	}
	want = refusal("control_paths", "51 control paths changed: "+strings.Join(names, ", ")+
		" and 1 more. agentbox taint review claude lists all of them, with the digest that accepts them")
	if got := v.pend(""); got != want || v.head.ControlPaths != 51 || !strings.Contains(v.page, good) {
		t.Errorf("51 control paths: %s\nwant %s", got, want)
	}
	pendingID(t, r.review(t).pend(good))
	// a path with a space in it is one word of the refusal, and none reads like another one
	for shown, want := range map[string]string{"a/b": "a/b", "x y": `!x\u{0020}y`, "!x y": `!!x\u{0020}y`, `!x\u{200B}y`: `!x\u{200B}y`, `!x\u{200B} y`: `!x\u{200B}\u{0020}y`} {
		if got := oneWord(shown); got != want {
			t.Errorf("oneWord(%q) = %q, want %q", shown, got, want)
		}
	}
}

// #165: each reason not to review has its word, and names what is in the way. Up to the snapshot it changes nothing, but for a
// nested subvolume, which taints the workspace as anywhere else. Each row runs again without its cause, and gets its snapshot: one
// of them with a full audit disk, which stops tasks and no review.
func TestReviewRefusals(t *testing.T) {
	r := newReviewRig(t)
	r.put(t, "a.txt", "one\n")
	db, tk := r.s.db, r.s.tasks
	made := []string{"INTENT workspace.snapshot admin map[workspace:claude#1:1]", "TAINT snap:S workspace:claude#1", "RESULT executed"}
	const snapshot, gone = "snapshot claude S ro=true", "delete S"
	npm, tooLong := "npm_"+strings.Repeat("0123456789ab", 3), strings.Repeat("a", 256) // its rule wants a space, a quote or the end after it
	task, ses, left := ids.New(ids.Task), ids.New(ids.Session), ids.New(ids.Task)
	restore := r.undone(t, r.run(t, nil))
	exec := func(q string, args ...any) { _, err := db.Exec(q, args...); must(t, err) }
	for _, c := range []struct {
		name           string
		cause          func() (undo func())
		want           string
		calls, records []string
	}{
		{"the quota fence", func() func() {
			tk.fenced = func() bool { return true }
			return func() { tk.fenced = nil }
		}, refusal("quota_fence", ""), nil, nil},
		{"a live task", func() func() {
			id, _ := r.startTask(t)
			exec(`UPDATE task_registry SET task=? WHERE task=?`, task, id)
			return func() { exec(`UPDATE task_registry SET ended_at=1, end_reason='completed' WHERE task=?`, task) }
		}, refusal("holder", task), nil, nil},
		{"an attach session", func() func() {
			must(t, attach.Begin(db, "claude", ses, time.Now()))
			return func() { must(t, attach.End(db, "claude", ses, nil)) }
		}, refusal("holder", ses), nil, nil},
		{"a leftover task", func() func() {
			must(t, attach.BlockTask(db, "claude", left, time.Now()))
			return func() { must(t, attach.ClearTask(db, left)) }
		}, refusal("holder", left), nil, nil},
		{"an approved restore that waits", func() func() {
			exec(`UPDATE pending SET state='approved', approved_at=? WHERE id=?`, r.s.clock().UnixMilli(), restore)
			return func() { exec(`UPDATE pending SET state='denied', plaintext=NULL WHERE id=?`, restore) }
		}, refusal("holder", restore), nil, nil},
		{"a restore that runs", func() func() {
			tk.undos.Store("claude", "undo:"+restore)
			return func() { tk.undos.Delete("claude") }
		}, refusal("holder", restore), nil, nil},
		{"another snapshot", func() func() {
			unlock, was := tk.wsLock(undoWS, restoreWait), restoreWait
			restoreWait = 50 * time.Millisecond // not for the other rows: a machine that stands still so long makes a free lock look held
			return func() { restoreWait = was; unlock() }
		}, refusal("holder", "another snapshot, restore or clear runs"), nil, nil},
		{"no answer from auditd", func() func() {
			was := r.s.cfg.AuditSocket
			r.s.cfg.AuditSocket += ".gone"
			return func() { r.s.cfg.AuditSocket = was }
		}, refusal("audit_unavailable", ""), nil, nil},
		{"no ACK of the snapshot's TAINT", func() func() {
			was := tk.audit
			tk.audit = func(m map[string]any) error {
				if m["type"] == "TAINT" {
					return errors.New("no answer")
				}
				return was(m)
			}
			return func() { tk.audit = was }
		}, refusal("audit_unavailable", "audit: the TAINT of the snapshot was not ACKed: no answer"), []string{snapshot, gone}, []string{made[0], "RESULT failed"}},
		{"btrfs fails", func() func() {
			tk.cfg.Btrfs = noSnapshots{r.fb}
			return func() { tk.cfg.Btrfs = r.fb }
		}, `{"error":"the snapshot: btrfs: no space left\\x1b","ok":false}`, nil, []string{made[0], "RESULT failed"}},
		{"a control path that leads out of the workspace", func() func() {
			must(t, os.Symlink("/proc/self/environ", filepath.Join(r.ws, "CLAUDE.md")))
			return func() { must(t, os.Remove(filepath.Join(r.ws, "CLAUDE.md"))) }
		}, refusal("control_unresolved", `"/workspace/CLAUDE.md" leads to "/workspace/CLAUDE.md", in /proc, where the kernel resolves names for each process`), []string{snapshot, gone}, made},
		{"one with a credential for its name", func() func() {
			r.put(t, ".claude/a.md", "")
			must(t, os.Symlink("/proc/self/environ", filepath.Join(r.ws, ".claude", npm+"\t")))
			return func() { must(t, os.RemoveAll(filepath.Join(r.ws, ".claude"))) }
		}, refusal("control_unresolved", `"/workspace/.claude/(a name holding a npm-access-token)" leads to "/workspace/.claude/(a name holding a npm-access-token)", in /proc, where the kernel resolves names for each process`), []string{snapshot, gone}, made},
		{"an include that has one, and that no file can have for its name", func() func() {
			r.put(t, ".git/config", "[include]\n\tpath = "+tooLong+"/"+npm+"\n")
			return func() { must(t, os.RemoveAll(filepath.Join(r.ws, ".git"))) }
		}, refusal("control_unresolved", `"/workspace/.git/`+tooLong+`/(a name holding a npm-access-token)" can't be read in full, so what it includes is not known: openat2 .git/`+tooLong+
			`/(a name holding a npm-access-token): file name too long`), []string{snapshot, gone}, made},
		{"a nested subvolume", func() func() {
			was := tk.nested
			tk.nested = func(string) ([]string, error) { return []string{"/w/a\x1b\u0336", "/w/" + npm + "\t/b"}, nil }
			r.full.Store(true)
			must(t, r.s.audit(map[string]any{"type": "TAINT", "subject": "snap:" + ids.New(ids.Snap), "source": undoWS})) // auditd looks at its disk
			return func() { tk.nested = was }
		}, refusal("nested_subvolume", `["/w/a\x1b\u0336" "/w/(a name holding a npm-access-token)/b"]; remove them by hand first`), nil, []string{"TAINT workspace:claude#1 nested_subvolume"}},
	} {
		undo := c.cause()
		var got string
		calls, records := r.did(func() { got = r.refused(t, "claude") })
		if got != c.want || !slices.Equal(calls, c.calls) || !slices.Equal(records, c.records) {
			t.Errorf("%s: %s\nwant %s\nbtrfs %q, want %q\nrecords %q\nwant    %q", c.name, got, c.want, calls, c.calls, records, c.records)
		}
		if got := r.left(t); !strings.HasPrefix(got, "0 rows, 1 subvolumes") || !strings.HasSuffix(got, " 0 reviews") {
			t.Errorf("%s: it left %s", c.name, got)
		}
		undo()
		calls, records = r.did(func() { r.review(t).hangUp() })
		if r.full.Load() {
			if err := r.s.audit(map[string]any{"type": "INTENT", "opId": ids.New(ids.Snap), "name": "workspace.snapshot", "origin": "rootd", "agent": "claude"}); err == nil {
				t.Error("the audit disk isn't full")
			}
		}
		if !slices.Equal(calls, []string{snapshot, gone}) || !slices.Equal(records, made) {
			t.Errorf("%s, without it: btrfs %q, records %q", c.name, calls, records)
		}
	}
}

// #165: an error with paths of a task's in it names no credential, whatever follows it, and else says what it did.
func TestReviewMasked(t *testing.T) {
	npm := "npm_" + strings.Repeat("0123456789ab", 3)
	const none = "(a name holding a npm-access-token)"
	for in, want := range map[string]string{
		`"/w/a\"b/c\\" leads to "/w/\x1b\xff", in /proc`:                              `"/w/a\"b/c\\" leads to "/w/\x1b\xff", in /proc`,
		`"/w/` + npm + `\"\t/x" leads to "/w/y"`:                                      `"/w/` + none + `/x" leads to "/w/y"`,
		`"/w/` + "\u0336" + `" is no file`:                                            `"/w/\u0336" is no file`,
		"open /w/" + npm:                                                              "open /w/" + none,
		`"/w/x/` + npm + `" can't be read: openat2 x/` + npm + ": file name too long": `"/w/x/` + none + `" can't be read: openat2 x/` + none + ": file name too long",
		"openat2 my " + npm + ": no such file":                                        "openat2 my " + none + ": no such file",
	} {
		if got := masked(in); got != want {
			t.Errorf("masked(%s) = %s, want %s", in, got, want)
		}
	}
}

// noSnapshots is a btrfs whose disk is full.
type noSnapshots struct{ Btrfs }

func (noSnapshots) Snapshot(string, string, string, bool) error {
	return errors.New("btrfs: no space left\x1b")
}

// #165: a subject that isn't a workspace of this box is refused before anything is read, and an agent that is gone, or was made
// again since, is none. claude and workspace:claude#1 are the same workspace.
func TestReviewSubjects(t *testing.T) {
	r := newReviewRig(t)
	r.put(t, "a.txt", "one\n")
	for subject, word := range map[string]string{"": "bad_subject", "Claude": "bad_subject", "claude ": "bad_subject", "workspace:claude": "bad_subject",
		"workspace:claude#01": "bad_subject", "workspace:claude#0": "bad_subject", "ref:claude/app:refs/heads/main": "bad_subject", "snap:" + ids.New(ids.Snap): "bad_subject",
		"session:" + ids.New(ids.Session): "bad_subject", "fact:claude/build": "bad_subject", "task:" + ids.New(ids.Task): "bad_subject",
		"workspace:claude#1\n": "bad_subject", "workspace:claude#2": "no_agent"} {
		var got string
		detail := ""
		if strings.HasPrefix(subject, "task:") { // #910: a model that read the text can't forget it
			detail = "a task is never cleared, since its model still holds what it read. End it, then review the workspace of its agent"
		}
		if calls, records := r.did(func() { got = r.refused(t, subject) }); got != refusal(word, detail) || calls != nil || records != nil {
			t.Errorf("%q: %s, btrfs %q, records %q", subject, got, calls, records)
		}
	}
	for _, subject := range []string{"claude", undoWS} {
		v := r.start(t, subject)
		if no := v.read(); no != "" || v.head.Subject != undoWS {
			t.Errorf("%s: %s, %+v", subject, no, v.head)
		}
		v.hangUp()
	}
	v := r.review(t)
	_, err := accounts.Retire(r.s.db, "claude", time.Now(), nil)
	must(t, err)
	_, err = accounts.Add(r.s.db, "claude", 0, time.Now())
	must(t, err)
	if got := v.pend(""); got != refusal("no_agent", "") || r.clears(t) != nil {
		t.Errorf("an agent that was removed and added again while a human read: %s, %q", got, r.clears(t))
	}
	r.s.tasks.cfg.Accounts = noAccounts{}
	if got := r.refused(t, "claude"); got != refusal("no_agent", "") {
		t.Errorf("a removed agent: %s", got)
	}
}

// ledger changes auditd's taint.db itself, as no producer can: a clear needs an approver's signature.
func (r *reviewRig) ledger(t *testing.T, q string, args ...any) {
	t.Helper()
	db, err := sql.Open("sqlite", "file:"+filepath.Join(r.a.Dir, "taint.db")+"?_pragma=busy_timeout(5000)")
	must(t, err)
	defer db.Close()
	_, err = db.Exec(q, args...)
	must(t, err)
}

// taints is every row of the ledger, a line each.
func (r *reviewRig) taints(t *testing.T) (s string) {
	t.Helper()
	db, err := sql.Open("sqlite", "file:"+filepath.Join(r.a.Dir, "taint.db")+"?_pragma=busy_timeout(5000)")
	must(t, err)
	defer db.Close()
	must(t, db.QueryRow(`SELECT group_concat(concat_ws(' ', subject, tainted, epoch, quote(source), quote(since), quote(cleared_at)), char(10)) FROM (SELECT * FROM taint ORDER BY subject)`).Scan(&s))
	return s
}

// #165: the base is the newest snapshot of this workspace that a review made and whose clear auditd has, by the order of the
// rows; else it is the empty tree. Each case has a newer one that is wrong. A review deletes those that were never cleared.
func TestReviewBase(t *testing.T) {
	r := newReviewRig(t)
	acct, _ := r.s.tasks.cfg.Accounts.Lookup("claude")
	for name, c := range map[string]struct {
		rows []string // what each is, oldest first: "cleared" and what else, by the words below
		want int      // whose is the base, -1 for the empty tree
		left int      // how many rows are left beside the review's own
	}{
		"no row, as agent.add leaves it":        {nil, -1, 0},
		"one that is tainted":                   {[]string{"cleared", "tainted"}, 0, 1},
		"one that auditd doesn't know":          {[]string{"cleared", "unknown"}, 0, 1},
		"the newer of two":                      {[]string{"cleared", "cleared"}, 1, 2},
		"one that is tainted again":             {[]string{"cleared", "cleared tainted"}, 0, 2},
		"a clean one of another kind":           {[]string{"cleared", "cleared agent", "cleared task-start", "cleared pre-restore"}, 0, 4},
		"one of another agent's workspace":      {[]string{"cleared", "cleared elsewhere"}, 0, 2},
		"one without a subvolume":               {[]string{"cleared", "cleared gone"}, 0, 2},
		"one whose control paths lead to /proc": {[]string{"cleared", "cleared unlistable"}, 0, 2},
		"one written after the clock went back": {[]string{"cleared", "cleared early"}, 1, 2},
		"none that will do":                     {[]string{"tainted", "unknown", "cleared agent", "cleared gone"}, -1, 2},
	} {
		_, err := r.s.db.Exec(`DELETE FROM workspace_snapshots`)
		must(t, err, os.RemoveAll(r.snaps), os.MkdirAll(r.snaps, 0o700))
		var made []string
		for i, what := range c.rows {
			is := func(w string) bool { return slices.Contains(strings.Fields(what), w) }
			id, kind, ws, at := ids.New(ids.Snap), reviewKind, undoWS, int64(1000+i)
			for _, k := range []string{"agent", "task-start", "pre-restore"} {
				if is(k) {
					kind = k
				}
			}
			if is("elsewhere") {
				ws = "workspace:codex#2"
			}
			if is("early") {
				at = 1
			}
			r.put(t, "v.txt", fmt.Sprintln("version", i))
			if is("unlistable") {
				must(t, os.Symlink("/proc/self/environ", filepath.Join(r.ws, "CLAUDE.md")))
			}
			if !is("gone") {
				must(t, r.fb.Snapshot(acct.Workspace, filepath.Join(acct.Snaps, id), "", true))
			}
			os.Remove(filepath.Join(r.ws, "CLAUDE.md"))
			_, err := r.s.db.Exec(`INSERT INTO workspace_snapshots(id, workspace, agent, task, kind, created_at) VALUES(?,?,'claude',NULL,?,?)`, id, ws, kind, at)
			must(t, err)
			if !is("unknown") {
				var cleared any
				if is("cleared") {
					cleared = 5000 + i
				}
				r.ledger(t, `INSERT INTO taint(subject, tainted, epoch, source, since, cleared_at) VALUES(?,?,2,'x',1,?)`, "snap:"+id, is("tainted"), cleared)
			}
			made = append(made, id)
		}
		r.put(t, "v.txt", "version now\n")
		v := r.review(t)
		base, at, page := "", int64(0), "== files ==\nadd mode 0644, 12 bytes: v.txt\n    @@ -0,0 +1,1 @@\n    +version now\n"
		if c.want >= 0 {
			base, at = made[c.want], int64(5000+c.want)
			page = fmt.Sprintf("== files ==\nchange: v.txt\n    @@ -1,1 +1,1 @@\n    -version %d\n    +version now\n", c.want)
		}
		none, _ := noPackages(base, v.head.Snapshot)
		if page = none + page; v.head.Base != base || v.head.BaseClearedAt != at || v.page != page {
			t.Errorf("%s: base %q cleared at %d, want %q at %d of %q\n%s", name, v.head.Base, v.head.BaseClearedAt, base, at, made, v.page)
		}
		v.hangUp()
		var n int
		r.s.db.QueryRow(`SELECT count(*) FROM workspace_snapshots`).Scan(&n)
		if n != c.left {
			t.Errorf("%s: %d rows are left, want %d", name, n, c.left)
		}
	}
}

// lower sets a limit for the rest of the test.
func lower[T any](t *testing.T, limit *T, to T) {
	t.Helper()
	was := *limit
	*limit = to
	t.Cleanup(func() { *limit = was })
}

// #165: past a limit on entries, lines or time a review shows nothing. It says which one, and where in the live workspace, with
// the command that deletes it. One entry or byte fewer gets a review.
func TestReviewTooMuch(t *testing.T) {
	r := newReviewRig(t)
	es, _ := os.ReadDir(r.ws)
	for _, e := range es {
		must(t, os.RemoveAll(filepath.Join(r.ws, e.Name())))
	}
	for i := range 10 {
		r.put(t, fmt.Sprintf("many/%d", i), "")
	}
	r.put(t, "a.txt", strings.Repeat("a", 100)+"\n")
	r.put(t, "b.txt", "b\n")
	lower(t, &reviewText, len("    @@ -0,0 +1,1 @@\n    +")+101) // b.txt's text makes a.txt's go again, whose line gets longer
	lines := 0                                                   // of the page, each with 64 bytes beside its own
	for l := range strings.Lines(r.review(t).page) {
		if !strings.HasPrefix(l, "== ") && !strings.HasPrefix(l, "    ") && !strings.HasPrefix(l, "report ") {
			lines += len(l) + 64
		}
	}
	for _, c := range []struct {
		name  string
		lower func(t *testing.T, below int)
		why   string
	}{
		{"entries", func(t *testing.T, below int) { lower(t, &reviewEntries, 13-below) }, wsfs.TooMuch},
		{"lines", func(t *testing.T, below int) { lower(t, &reviewLines, lines-below) }, wsfs.TooLong},
		{"time", func(t *testing.T, below int) { lower(t, &reviewTime, time.Minute-time.Duration(below)*time.Minute) }, wsfs.TooSlow},
	} {
		t.Run(c.name, func(t *testing.T) {
			c.lower(t, 1)
			no := r.refused(t, "claude")
			if !strings.Contains(no, `"reason":"too_many_paths"`) || !strings.Contains(no, c.why) || strings.Contains(no, r.snaps) || r.left(t) != nothingLeft {
				t.Errorf("one too many: %s\n%s", no, r.left(t))
			}
			c.lower(t, 0)
			r.review(t).hangUp()
		})
	}
	// the word and the place for what a walk of S, or of the base, ends with (the limit on names has its tests in internal/wsfs)
	acct, snap := Account{Name: "claude", Workspace: "/w"}, "/snaps/S"
	for _, c := range []struct{ root, why, word, want, start string }{
		{snap, wsfs.TooMany, "", "too_many_paths", `"a/b" ` + wsfs.TooMany},
		{"/snaps/base", wsfs.TooMany, "", "too_many_paths", `'/w' ` + wsfs.TooMany},
		{snap, wsfs.TooSlow, "control_unresolved", "too_many_paths", `"a/b" ` + wsfs.TooSlow},
		{snap, wsfs.TooMany, "control_unresolved", "too_many_paths", `"a/b" ` + wsfs.TooMany},
		{snap, "has too many imports", "control_unresolved", "control_unresolved", `"a/b" has too many imports: `},
	} {
		var no *reviewRefusal
		if err := unread(&wsfs.TreeError{Root: c.root, Path: "a/b", Why: c.why}, acct, snap, c.word); !errors.As(err, &no) || no.word != c.want || !strings.HasPrefix(no.detail, c.start) ||
			strings.Contains(no.detail, "/snaps/") || !strings.HasSuffix(no.detail, ", then run agentbox taint review claude again") {
			t.Errorf("%s of %s, else %q: %v", c.why, c.root, c.word, err)
		}
	}
	if err := unread(io.ErrUnexpectedEOF, acct, snap, ""); err != io.ErrUnexpectedEOF {
		t.Errorf("a failure of the box: %v", err)
	}
}

// #165: whenever the time of a review runs out, the review ends. A base that it had no time left for doesn't count as one that is
// gone: with the empty tree in its place, nothing that a task deleted would show.
func TestReviewTimeRunsOut(t *testing.T) {
	acct := Account{Name: "claude", Workspace: "/w", Snaps: t.TempDir()}
	base, snap := ids.New(ids.Snap), ids.New(ids.Snap)
	putIn(t, filepath.Join(acct.Snaps, base), "a.txt", "one\n")
	must(t, os.Mkdir(filepath.Join(acct.Snaps, snap), 0o700))
	for n := 0; ; n++ {
		l, c := reviewLimit(t), &countdown{Context: t.Context(), left: n}
		l.Ctx = c
		p, from, err := readSnapshots(l, acct, snap, []baseline{{base, 1}}, nil, counted)
		if !c.over {
			if err != nil || from.id != base || p.deleted != 1 {
				t.Errorf("with time enough: base %q, %+v (%v)", from.id, p, err)
			}
			break
		}
		if no := new(reviewRefusal); !errors.As(err, &no) || no.word != "too_many_paths" {
			t.Errorf("the time runs out at look %d: base %q (%v)", n, from.id, err)
		}
	}
}

// countdown is a context whose deadline passes once it was looked at left times.
type countdown struct {
	context.Context
	left int
	over bool
}

func (c *countdown) Err() error {
	if c.left--; c.left < 0 {
		c.over = true
		return context.DeadlineExceeded
	}
	return nil
}

// holdRead makes the next review stop at the first file that it reads, until release; reading is closed once it is there.
func holdRead(t *testing.T) (reading chan struct{}, release func()) {
	was, free := treediff.Stamp, make(chan struct{})
	reading = make(chan struct{})
	var once sync.Once
	treediff.Stamp = func(e wsfs.Entry) (string, error) {
		once.Do(func() { close(reading); <-free })
		return was(e)
	}
	t.Cleanup(func() { treediff.Stamp = was })
	return reading, sync.OnceFunc(func() { close(free) })
}

// short sets one of the times of a review to d for the test.
func short(t *testing.T, p *time.Duration, d time.Duration) {
	was := *p
	*p = d
	t.Cleanup(func() { *p = was })
}

// runsOut sets one of the times of a review to d for try, in which it has to run out. On a busy machine it can do that too early, before
// what try wants to see. try then says false, and runs again with twice the time.
func runsOut(t *testing.T, p *time.Duration, d time.Duration, try func() bool) {
	t.Helper()
	for ; d < 4*time.Minute; d *= 2 {
		short(t, p, d)
		if try() {
			return
		}
	}
	t.Fatal("it ran out too early, however long it was")
}

// #165: a review that ends without a clear leaves nothing: no row, no subvolume, no block, and no pending clear.
func TestReviewLife(t *testing.T) {
	r := newReviewRig(t)
	r.put(t, "a.txt", "one\n")
	r.put(t, "CLAUDE.md", "be brief\n")
	const open, none = `1 rows, 1 subvolumes, block "", 1 reviews`, nothingLeft
	// opened is a review whose page was sent: its snapshot is there, with its digest
	opened := func(name string) *reviewer {
		t.Helper()
		v := r.review(t)
		var ws, kind, digest string
		var task sql.NullString
		must(t, r.s.db.QueryRow(`SELECT workspace, kind, task, tree_digest FROM workspace_snapshots WHERE id=?`, v.head.Snapshot).Scan(&ws, &kind, &task, &digest))
		tree, err := treeDigest(filepath.Join(r.snaps, v.head.Snapshot))
		if got := r.left(t); got != open || ws != undoWS || kind != "clean-baseline" || task.Valid || digest != tree || err != nil {
			t.Fatalf("%s: %s; its row: %s %s task %v, digest %q, want %q (%v)", name, got, ws, kind, task, digest, tree, err)
		}
		return v
	}
	ended := func(name, got, want string) {
		t.Helper()
		if left, clears := r.left(t), r.clears(t); got != want || left != none || clears != nil {
			t.Errorf("%s: %s\nwant %s\nleft %s, %q", name, got, want, left, clears)
		}
	}
	stop := strings.TrimSpace(string(encode(cutOff)))
	stopAll := func() { // as a stop does, but it doesn't wait for them
		r.s.reviews.mu.Lock()
		defer r.s.reviews.mu.Unlock()
		for v := range r.s.reviews.open {
			v.end(errStopping)
		}
	}
	opened("a client that hangs up").hangUp()
	ended("a client that hangs up", "", "")

	v := opened("a refusal")
	ended("a refusal", v.pend(""), refusal("control_paths", "1 control path changed: CLAUDE.md. If you accept them: agentbox taint review claude --ack-control-changes="+v.head.ControlDigest))

	for _, answer := range []string{`{"pend":false}`, `{"pend":true,"ack":"` + strings.Repeat("0", 64) + `"}`, `{"pend":true}` + strings.Repeat(" ", maxAnswer), "yes"} {
		v = opened("an answer that is none")
		v.c.Write([]byte(answer + "\n"))
		ended("an answer that is none", v.last(), `{"error":"bad_request: the answer to a review is {\"pend\":true,\"ackControlChanges\"?}","ok":false}`)
	}

	func() {
		short(t, &reviewWait, 300*time.Millisecond)
		ended("no answer in time", r.review(t).last(), refusal("review_ended", ""))
	}()
	reviewWait = time.Hour

	v = opened("a newer review")
	next := r.review(t)
	if got := v.last(); got != refusal("review_ended", "") || r.left(t) != open {
		t.Errorf("a newer review: %s, left %s", got, r.left(t))
	}
	next.hangUp()
	ended("a newer review", "", "")

	// while rootd still reads
	reading, release := holdRead(t)
	v = r.start(t, "claude")
	<-reading
	if got := r.left(t); got != open {
		t.Fatalf("while rootd reads: %s", got)
	}
	close(v.gone)
	v.c.Close()
	release()
	<-v.ended
	ended("a client that hangs up while rootd reads", "", "")

	// the box fails while rootd reads: the error names no credential
	const token = "ghp_0123456789abcdefghijABCDEFGHIJ012345"
	r.put(t, token, "x\n")
	was := treediff.Stamp
	treediff.Stamp = func(e wsfs.Entry) (string, error) {
		if e.Rel == token {
			defer os.Remove(filepath.Join(r.snaps, r.rowsOf(reviewKind)[0], token))
		}
		return was(e)
	}
	var logs logBuf
	log.SetOutput(&logs)
	t.Cleanup(func() { log.SetOutput(os.Stderr) })
	ended("a file that is gone", r.refused(t, "claude"), `{"error":"openat2 (a name holding a github-pat): no such file or directory","ok":false}`)
	log.SetOutput(os.Stderr)
	if got := logs.String(); !strings.Contains(got, "taint.review: openat2 (a name holding a github-pat): no such file or directory\n") || strings.Contains(got, token) {
		t.Errorf("rootd's log of a file that is gone:\n%s", got)
	}
	treediff.Stamp = was
	os.Remove(filepath.Join(r.ws, token))

	// a client that takes nothing is as good as gone
	short(t, &reviewSend, 200*time.Millisecond)
	r.put(t, "big.txt", strings.Repeat("0123456789abcdef\n", 60000))
	v = r.start(t, "claude")
	<-v.ended
	ended("a client that takes nothing", "", "")
	reviewSend = time.Minute
	v = r.start(t, "claude") // and a stop ends its review at once, in the middle of a message
	v.in.Peek(1)
	time.Sleep(50 * time.Millisecond) // the page is longer than what the socket holds
	stopAll()
	var m message
	for m = v.next(); m.Head != nil || m.Part != "" || m.Text != ""; m = v.next() { // each comes whole
	}
	<-v.ended
	ended("a stop while the client takes nothing", m.raw, stop)
	v = r.review(t)
	now, stopping := r.s.now, sync.OnceFunc(stopAll)
	r.s.now = func() time.Time { stopping(); return now() } // asked first as the row of the clear is made
	ended("a stop as the clear is made", v.pend(v.head.ControlDigest), stop)
	r.s.now = now
	reviewSend = 200 * time.Millisecond
	v = r.start(t, "claude") // nor may one hold up the other reviews that takes a little of the page at a time
	for m := v.next(); m.raw != "closed"; m = v.next() {
		if time.Sleep(20 * time.Millisecond); m.End {
			t.Fatal("a slow client got the whole page")
		}
	}
	<-v.ended
	ended("a slow client", "", "")
	reviewSend = time.Minute
	os.Remove(filepath.Join(r.ws, "big.txt"))

	r.fb.before = func(call string) { // the control paths aren't read any more once the snapshot is made
		if strings.HasPrefix(call, "snapshot") {
			stopAll()
		}
	}
	ended("a stop before rootd reads", r.refused(t, "claude"), stop)
	r.fb.before = nil

	v = opened("a stop")
	if !r.s.drain(10 * time.Second) {
		t.Error("the stop waited for the review")
	}
	r.s.reqs.Unlock()
	ended("a stop", v.last(), stop)
	if got, want := r.refused(t, "claude"), strings.TrimSpace(string(encode(stopped(sockAdmin, request{Op: "taint.review"})))); got != want {
		t.Errorf("a review of a rootd that stops: %s", got)
	}
}

// #165: a stop ends all open reviews at once, not one after the other: here each one's cleanup waits until the other had to end.
func TestReviewsEnd(t *testing.T) {
	var rs reviews
	rs.open = map[*openReview]bool{}
	open := func() *openReview {
		_, c := unixPair(t)
		v := &openReview{c: c, done: make(chan struct{})}
		v.ctx, v.stop = context.WithCancelCause(t.Context())
		rs.open[v] = true
		return v
	}
	a, b, all := open(), open(), make(chan struct{})
	for v, other := range map[*openReview]*openReview{a: b, b: a} {
		go func() { <-other.ctx.Done(); close(v.done) }()
	}
	go func() { rs.end(errStopping, func(*openReview) bool { return true }); close(all) }()
	select {
	case <-all:
	case <-time.After(10 * time.Second):
		t.Error("the end of one review waits for the cleanup of another")
	}
}

// #165: the removal of an agent ends its open review, and no other agent's. The review deletes its snapshot before the archive
// would take it, and one that has looked the agent up just before that makes none.
func TestReviewAgentRemoved(t *testing.T) {
	removable := func() (r *reviewRig, archived *string) {
		r, archived = newReviewRig(t), new(string)
		r.put(t, "a.txt", "one\n")
		r.s.nested = func(string) ([]string, error) { return nil, nil }
		r.s.applyOS = func() error { *archived = r.left(t); return nil }
		return r, archived
	}
	r, archived := removable()
	r.fb.before = func(call string) { // the archive waits also for a slow one
		if strings.HasPrefix(call, "delete") {
			time.Sleep(200 * time.Millisecond)
		}
	}
	r.s.tasks.cfg.Accounts = codexToo{dirAccounts{r.ws, r.snaps}}
	must(t, os.Mkdir(r.ws+".codex", 0o700), r.s.audit(map[string]any{"type": "TAINT", "subject": "workspace:codex#2", "source": "connect:x.example:443"}))
	_, err := accounts.Add(r.s.db, "codex", 0, time.Now())
	must(t, err)
	other := r.start(t, "codex")
	if no := other.read(); no != "" {
		t.Fatalf("a review of codex: %s", no)
	}
	v := r.review(t)
	agentCall(r.s, "agent.remove", "claude")
	if got := v.last(); got != refusal("no_agent", "") || *archived != `1 rows, 0 subvolumes, block "", 1 reviews` || r.clears(t) != nil {
		t.Errorf("the review: %s; left when the archive is made: %s; clears %q", got, *archived, r.clears(t))
	}
	pendingID(t, other.pend(""))

	r, archived = removable()
	looks, removal := 0, sync.WaitGroup{}
	r.s.tasks.cfg.Accounts = looked{dirAccounts{r.ws, r.snaps}, func() {
		if looks++; looks != 2 { // the one before the snapshot
			return
		}
		r.s.reviews.mu.Lock()
		defer r.s.reviews.mu.Unlock()
		for v := range r.s.reviews.open {
			r.s.reviews.mu.Unlock()
			done := make(chan struct{})
			removal.Go(func() { agentCall(r.s, "agent.remove", "claude"); close(done) })
			select {
			case <-done:
			case <-v.ctx.Done():
			}
			r.s.reviews.mu.Lock()
		}
	}}
	got := r.refused(t, "claude")
	if removal.Wait(); got != refusal("no_agent", "") || r.fb.count("snapshot") != 0 {
		t.Errorf("a review as the agent goes: %s, %d snapshots; left when the archive is made: %s", got, r.fb.count("snapshot"), *archived)
	}

	// the removal denies the agent's clears once: none comes after that
	r, _ = removable()
	v = r.review(t)
	was, retire := r.s.now, sync.OnceFunc(func() { accounts.Retire(r.s.db, "claude", time.Now(), retireRows("claude")) })
	r.s.now = func() time.Time { retire(); return was() } // asked first as the row of the clear is made
	if got := v.pend(""); got != refusal("no_agent", "") || r.left(t) != nothingLeft || r.clears(t) != nil {
		t.Errorf("an agent that goes as the clear is made: %s, left %s, clears %q", got, r.left(t), r.clears(t))
	}
}

// looked is claude's account, and calls then once someone has it.
type looked struct {
	dirAccounts
	then func()
}

func (l looked) Lookup(a string) (Account, error) {
	acct, err := l.dirAccounts.Lookup(a)
	l.then()
	return acct, err
}

// #165: after rootd's restart, the snapshot that a waiting clear names is still there, and one whose review ended with the old
// rootd is not; nor is what a rootd leaves that was killed while it made one. No agent can restore either.
func TestReviewRestart(t *testing.T) {
	r := newReviewRig(t)
	r.budgets(t, "")
	r.put(t, "a.txt", "one\n")
	v := r.review(t)
	id := pendingID(t, v.pend(""))
	kept := v.head.Snapshot
	acct, _ := r.s.tasks.cfg.Accounts.Lookup("claude")
	left, half := ids.New(ids.Snap), ids.New(ids.Snap)
	must(t, r.s.tasks.snapshotAt(acct, "", "", reviewKind, left, "admin", 1)) // the old rootd stopped once it had made it
	must(t, r.fb.Snapshot(r.ws, filepath.Join(r.snaps, half), "", true), attach.Begin(r.s.db, "claude", "undo:"+half, time.Now()))
	if got := r.left(t); got != `2 rows, 3 subvolumes, block "undo:`+half+`", 0 reviews` {
		t.Fatalf("before the restart: %s", got)
	}
	r.s.releaseUndos()
	r.s.tasks.sweepSnapshots()
	if got := r.left(t); got != `1 rows, 1 subvolumes, block "", 0 reviews` || !slices.Equal(r.rowsOf(reviewKind), []string{kept}) || !slices.Equal(r.clears(t), []string{id + " pending"}) {
		t.Errorf("after it: %s, rows %q, clears %q", got, r.rowsOf(reviewKind), r.clears(t))
	}

	task := r.live(t)
	_, own := r.snapOf(task)
	r.restoreAsk(t, task, own)
	args := map[string]any{"id": kept}
	if d := denialOf(t, "workspace.restore", args, r.opIn(task, "workspace.restore", args)); d.Code != "NOT_FOUND_OR_NOT_OWNED" {
		t.Errorf("an agent's restore of a review's snapshot: %s", d.JSON())
	}
}

// #165: a review reads its snapshot, not the workspace: while it is open a task starts, a snapshot runs and the workspace is
// replaced, and the page is the one of the review before. A review doesn't change the taint, nor its epoch.
func TestReviewIsOfItsSnapshot(t *testing.T) {
	r := newReviewRig(t)
	r.put(t, "a.txt", "one\n")
	r.put(t, "CLAUDE.md", "be brief\n")
	first := r.review(t)
	first.hangUp()
	taints := func() ops.TaintRow { return r.taintOf(t, undoWS) }
	was := taints()
	reading, release := holdRead(t)
	v := r.start(t, "claude")
	<-reading
	id, rep := r.startTaskOf(t)
	if rep["ok"] != true || !strings.Contains(fmt.Sprint(r.rowsOf("task-start")), "snap_") {
		t.Errorf("a task's start during a review: %v", rep)
	}
	must(t, os.Rename(r.ws, r.ws+".old"), os.Mkdir(r.ws, 0o700))
	r.put(t, "b.txt", "two\n")
	release()
	no := v.read()
	none, _ := noPackages("", v.head.Snapshot)
	firstNone, _ := noPackages("", first.head.Snapshot)
	first.page = strings.Replace(first.page, firstNone, none, 1) // the report names the snapshot
	if no != "" || v.page != first.page || v.head.ControlDigest != first.head.ControlDigest || !strings.Contains(v.page, ": a.txt\n") {
		t.Errorf("%s\n%s\nwant\n%s", no, v.page, first.page)
	}
	pendingID(t, v.pend(v.head.ControlDigest))
	r.end(t, id)
	if now := taints(); now != was {
		t.Errorf("the workspace's taint: %+v, was %+v", now, was)
	}
}

// codexToo is claude's account and one of codex's, whose dirs are beside claude's.
type codexToo struct{ dirAccounts }

func (c codexToo) Lookup(a string) (Account, error) {
	acct, err := c.dirAccounts.Lookup("claude")
	if a == "codex" {
		acct.Name, acct.UID, acct.Workspace, acct.Snaps = a, acct.UID+1, acct.Workspace+".codex", acct.Snaps+".codex"
	}
	return acct, err
}

// #165: rootd cuts a line that is longer than a message between two characters, so the client gets the line whole.
func TestReviewLongLine(t *testing.T) {
	r := newReviewRig(t)
	line := strings.Repeat("€", maxText) // of 3 bytes: at most one of each three cuts could be between two of them by chance
	r.put(t, "a.txt", line+"\n")
	v := r.review(t)
	defer v.hangUp()
	if !strings.Contains(v.page, "\n    +"+line+"\n") {
		i := strings.IndexRune(v.page, utf8.RuneError)
		t.Errorf("a page of %d bytes lacks the line; the first character that was cut is at %d", len(v.page), i)
	}
}

// #165: the end of a review can come at any byte of its page. The client still gets whole messages, in order, and then the last one.
func TestReviewCut(t *testing.T) {
	page := &reviewed{hidden: []string{"a\n"}, git: []string{"b\n", "c\n"}, files: []*pathChange{{rel: "d", words: "add"}}, deps: depreport.Count("", "", nil)}
	last := string(encode(reply{"last": true}))
	sent := func(take int64) string { // to a client that takes so many bytes before the end
		c, client := net.Pipe()
		v := &openReview{c: c}
		v.ctx, v.stop = context.WithCancelCause(t.Context())
		go func() {
			v.sendPage(page.page)
			v.last(reply{"last": true})
			c.Close()
		}()
		first, _ := io.ReadAll(io.LimitReader(client, take))
		v.end(errStopping)
		rest, _ := io.ReadAll(client)
		return string(first) + string(rest)
	}
	whole, _ := strings.CutSuffix(sent(1<<20), last)
	if n := strings.Count(whole, "\n"); n != 8 {
		t.Fatalf("%d messages: %s", n, whole)
	}
	for n := range int64(len(whole)) {
		got, ok := strings.CutSuffix(sent(n), last)
		if !ok || !strings.HasPrefix(whole, got) || got != "" && !strings.HasSuffix(got, "\n") || int64(len(got)) < n {
			t.Fatalf("the end after %d bytes: %q", n, got)
		}
	}

	// a client that is slow to take the last message, which nothing cuts, gets it too
	lower(t, &replyTimeout, 10*time.Millisecond)
	c, client := net.Pipe()
	v := &openReview{c: c}
	v.ctx, v.stop = context.WithCancelCause(t.Context())
	go func() { v.last(reply{"last": true}); c.Close() }()
	time.Sleep(100 * time.Millisecond)
	if got, _ := io.ReadAll(client); string(got) != last {
		t.Errorf("a slow client got %q", got)
	}
}

// #165: rootd reads for one review at a time, also of two agents: the second makes no snapshot until the first one's page is sent.
func TestReviewTurn(t *testing.T) {
	r := newReviewRig(t)
	r.s.tasks.cfg.Accounts = codexToo{dirAccounts{r.ws, r.snaps}}
	r.put(t, "a.txt", "one\n")
	must(t, os.Mkdir(r.ws+".codex", 0o700), r.s.audit(map[string]any{"type": "TAINT", "subject": "workspace:codex#2", "source": "connect:x.example:443"}))
	reading, release := holdRead(t)
	first := r.start(t, "claude")
	<-reading
	second := r.start(t, "codex")
	time.Sleep(200 * time.Millisecond)
	if n := r.fb.count("snapshot"); n != 1 {
		t.Errorf("%d snapshots while the first review reads", n)
	}
	release()
	if no := first.read(); no != "" {
		t.Fatalf("the first: %s", no)
	}
	if no := second.read(); no != "" || r.fb.count("snapshot") != 2 {
		t.Errorf("the second: %s, %d snapshots", no, r.fb.count("snapshot"))
	}
	second.hangUp()
	id := pendingID(t, first.pend("")) // a review of another workspace ends neither this one nor its clear
	third := r.start(t, "codex")
	if no := third.read(); no != "" {
		t.Errorf("the third: %s", no)
	}
	third.hangUp()
	if got := r.clears(t); !slices.Equal(got, []string{id + " pending"}) {
		t.Errorf("the clears: %q, want %s pending", got, id)
	}
}

// #165: an earlier clear that rootd can't deny can still be signed, so no new review shows anything beside it, and its snapshot
// stays. It stays too once the clear is denied, until the new review was read, which says what changed since then (#910).
func TestReviewEarlierClear(t *testing.T) {
	r := newReviewRig(t)
	r.put(t, "a.txt", "one\n")
	v := r.review(t)
	id := pendingID(t, v.pend(""))
	_, err := r.s.db.Exec(`CREATE TRIGGER held BEFORE UPDATE ON pending BEGIN SELECT RAISE(ABORT, 'held'); END`)
	must(t, err)
	if got := r.refused(t, "claude"); !strings.HasPrefix(got, `{"error":"`+ops.ReviewRefusals["audit_unavailable"]+": "+id+" of an earlier review is still open: nothing changed: ") ||
		!strings.HasSuffix(got, `"reason":"audit_unavailable"}`) || !slices.Equal(r.clears(t), []string{id + " pending"}) || !slices.Equal(r.rowsOf(reviewKind), []string{v.head.Snapshot}) {
		t.Errorf("%s; clears %q, rows %q", got, r.clears(t), r.rowsOf(reviewKind))
	}
	_, err = r.s.db.Exec(`DROP TRIGGER held`)
	must(t, err)
	r.review(t).hangUp()
	if got := r.clears(t); !slices.Equal(got, []string{id + " denied"}) || r.left(t) != `1 rows, 1 subvolumes, block "", 0 reviews` || !slices.Equal(r.rowsOf(reviewKind), []string{v.head.Snapshot}) {
		t.Errorf("once it can: clears %q, left %s, rows %q", got, r.left(t), r.rowsOf(reviewKind))
	}

	// nor does one that can't ask auditd which of the earlier snapshots was cleared
	base := r.baseline(t)
	r.fb.before = func(call string) {
		if strings.HasPrefix(call, "snapshot") {
			r.s.cfg.AuditSocket += ".gone"
		}
	}
	if got := r.refused(t, "claude"); got != refusal("audit_unavailable", "") || !slices.Equal(r.rowsOf(reviewKind), []string{base}) {
		t.Errorf("auditd stops: %s, rows %q, want %q", got, r.rowsOf(reviewKind), base)
	}
}

// #165: a review that can't read which restores are approved, or which clears wait, shows nothing: one of them could still run
// beside it. The snapshot of a clear that waits stays.
func TestReviewCantReadPending(t *testing.T) {
	r := newReviewRig(t)
	r.put(t, "a.txt", "one\n")
	v := r.review(t)
	id := pendingID(t, v.pend(""))
	away := func() { // which pendingRows alone names
		_, err := r.s.db.Exec(`ALTER TABLE pending RENAME COLUMN created_at TO away`)
		must(t, err)
	}
	for _, restores := range []bool{true, false} { // or only the clears, once the snapshot is made
		snapped := false
		r.fb.before = func(call string) {
			if strings.HasPrefix(call, "snapshot") {
				if snapped = true; !restores {
					away()
				}
			}
		}
		if restores {
			away()
		}
		got := r.refused(t, "claude")
		_, err := r.s.db.Exec(`ALTER TABLE pending RENAME COLUMN away TO created_at`)
		must(t, err)
		if !strings.Contains(got, "no such column: created_at") || snapped == restores || !slices.Equal(r.clears(t), []string{id + " pending"}) || !slices.Equal(r.rowsOf(reviewKind), []string{v.head.Snapshot}) {
			t.Errorf("restores: %v: %s; a snapshot: %v, clears %q, rows %q, want %q", restores, got, snapped, r.clears(t), r.rowsOf(reviewKind), v.head.Snapshot)
		}
	}
}

// #165: an agent's restore that gets its signature while a review makes its snapshot waits for the task block, and runs once the
// review has let it go, though no task ends then.
func TestReviewRetriesRestore(t *testing.T) {
	r := newReviewRig(t)
	r.budgets(t, "")
	r.put(t, "a.txt", "one\n")
	maker := r.live(t)
	_, snap := r.snapOf(maker)
	r.end(t, maker)
	r.put(t, "b.txt", "two\n")
	task := r.live(t)
	_, id := r.restoreAsk(t, task, snap)
	r.end(t, task)
	var signed reply
	sign := sync.OnceFunc(func() { signed = r.approve(t, id) })
	r.fb.before = func(string) { sign() }
	r.review(t).hangUp()
	state := func() (s string) {
		must(t, r.s.db.QueryRow(`SELECT state FROM pending WHERE id=?`, id).Scan(&s))
		return s
	}
	if ran := eventually(func() bool { return state() == "executed" }); signed["state"] != "approved" || !ran || exists(filepath.Join(r.ws, "b.txt")) {
		t.Errorf("signed during the snapshot: %v; then it is %s", signed, state())
	}
}

// #165: a clear that runs needs its snapshot. A review meanwhile leaves that one alone, and doesn't compare with it. It needs
// nothing of the clear's row for that but the snapshot: here the row's P is one that rootd refuses to load.
func TestReviewWhileClearRuns(t *testing.T) {
	r := newReviewRig(t)
	r.put(t, "a.txt", "one\n")
	v := r.review(t)
	id := pendingID(t, v.pend(""))
	_, err := r.s.db.Exec(`UPDATE pending SET state='approved', approved_at=? WHERE id=?`, r.s.clock().UnixMilli(), id)
	must(t, err)
	_, err = r.s.db.Exec(`UPDATE pending SET state='executing', h='00' WHERE id=?`, id)
	must(t, err)
	if _, _, err := r.s.loadRow(id); err == nil {
		t.Fatal("rootd loads a row whose P doesn't have its hash")
	}
	crashed := ids.New(ids.Snap) // a review's that no clear came of
	must(t, r.fb.Snapshot(r.ws, filepath.Join(r.snaps, crashed), "", true))
	_, err = r.s.db.Exec(`INSERT INTO workspace_snapshots(id, workspace, agent, task, kind, created_at) VALUES(?,?,'claude',NULL,?,1)`, crashed, undoWS, reviewKind)
	must(t, err)
	r.ledger(t, `INSERT INTO taint(subject, tainted, epoch, source, since) VALUES(?,1,1,'x',1)`, "snap:"+crashed)
	next := r.review(t)
	next.hangUp()
	if _, err := os.Stat(filepath.Join(r.snaps, v.head.Snapshot)); err != nil || !slices.Equal(r.rowsOf(reviewKind), []string{v.head.Snapshot}) ||
		!slices.Equal(r.clears(t), []string{id + " executing"}) || next.head.Base != "" {
		t.Errorf("rows %q, clears %q, base %q, the snapshot: %v", r.rowsOf(reviewKind), r.clears(t), next.head.Base, err)
	}
	if _, err := os.Stat(filepath.Join(r.snaps, crashed)); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the snapshot that no clear came of: %v", err)
	}
}

// #165: the clear that waits binds what the head says, and the laptop's renderer takes it. Its 15 minutes start at the answer.
// Signed, it runs, and auditd's ledger changes in the workspace and its snapshot alone (#910).
func TestReviewClear(t *testing.T) {
	r := newReviewRig(t)
	acct, _ := r.s.tasks.cfg.Accounts.Lookup("claude")
	const many = 23
	gitIn(t, r.ws, "init", "-q", "-b", "main")
	gitIn(t, r.ws, "commit", "-q", "--allow-empty", "-m", "first")
	for i := range 3 {
		r.put(t, fmt.Sprintf("changed%d.txt", i), "one\n")
	}
	base := ids.New(ids.Snap)
	must(t, os.MkdirAll(r.snaps, 0o700), r.fb.Snapshot(r.ws, filepath.Join(acct.Snaps, base), "", true))
	for i := range many { // the files that a task deleted since then
		must(t, os.WriteFile(filepath.Join(acct.Snaps, base, fmt.Sprintf("old-name-%06d", i)), nil, 0o644))
	}
	_, err := r.s.db.Exec(`INSERT INTO workspace_snapshots(id, workspace, agent, task, kind, created_at) VALUES(?,?,'claude',NULL,?,1)`, base, undoWS, reviewKind)
	must(t, err)
	r.ledger(t, `INSERT INTO taint(subject, tainted, epoch, source, since, cleared_at) VALUES(?,0,2,'x',1,77)`, "snap:"+base)
	r.ledger(t, `UPDATE taint SET epoch=11 WHERE subject=?`, undoWS)
	for i := range 3 {
		r.put(t, fmt.Sprintf("changed%d.txt", i), "two\n")
	}
	for i := range 4 { // and a dir each: 8 added
		r.put(t, fmt.Sprintf("new%d/CLAUDE.md", i), "be brief\n")
	}
	r.put(t, "changed0.txt", "\xff") // two that don't show
	r.put(t, "changed1.txt", "\xfe")
	for i := range 5 {
		gitIn(t, r.ws, "update-ref", fmt.Sprintf("refs/heads/b%d", i), gitIn(t, r.ws, "commit-tree", "-m", fmt.Sprint(i), "main^{tree}"))
	}
	for i := range 2 {
		gitIn(t, r.ws, "commit-tree", "-m", fmt.Sprint("no ref ", i), "main^{tree}")
	}

	now := time.Now()
	r.s.now = func() time.Time { return now }
	v := r.review(t)
	h := v.head
	want := ReviewHead{Subject: undoWS, Snapshot: h.Snapshot, Base: base, BaseClearedAt: 77, Epoch: 11, Since: h.Since, Source: "registry.npmjs.org:443",
		Added: 8, Changed: 3, Deleted: many, NotShown: 2, ControlPaths: 4, ControlDigest: h.ControlDigest, GitMoves: new(int64(5)), NewObjects: new(int64(7)), Commits: new(int64(7)), HighRisk: 2, Branches: []TaintedBranch{}}
	if !reflect.DeepEqual(h, want) || len(h.ControlDigest) != 64 || h.Since < now.Add(-10*time.Minute).UnixMilli() || h.Since > now.UnixMilli() {
		t.Errorf("the head: %+v\nwant %+v", h, want)
	}
	before := r.taints(t)
	now = now.Add(40 * time.Minute)
	last := v.pend(h.ControlDigest)
	id := pendingID(t, last)
	p := r.loaded(t, id)
	exp := now.Add(15 * time.Minute).UnixMilli()
	if got := strings.TrimSpace(string(encode(reply{"ok": true, "pending": id, "h": r.hOf(id), "expiresAt": exp}))); last != got || p.P.ExpiresAt != exp {
		t.Errorf("the reply: %s\nwant %s; the approval expires at %d", last, got, p.P.ExpiresAt)
	}
	var tk, human, agent string
	var size int
	must(t, r.s.db.QueryRow(`SELECT task, human, agent, length(op) FROM pending WHERE id=?`, id).Scan(&tk, &human, &agent, &size))
	me, _ := user.LookupId(fmt.Sprint(r.reader))
	if tk != "" || human != me.Username || agent != "claude" || p.Task != "" || !slices.Equal(p.Chain, []string{"human:" + me.Username}) || !maps.Equal(p.TaintEpochs, map[string]int64{undoWS: 11}) || size > 512<<10 {
		t.Errorf("the row: task %q, human %q, agent %q, %d bytes, %+v", tk, human, agent, size, p.P)
	}
	digest, err := treeDigest(filepath.Join(r.snaps, h.Snapshot))
	must(t, err)
	diff := p.plain["diff"]
	_, report := noPackages(base, h.Snapshot)
	bound := map[string]any{"epoch": 11, "base": base, "treeDigest": digest, "controlPaths": 4, "controlDigest": h.ControlDigest, "added": 8, "changed": 3,
		"deleted": many, "notShown": 2, "gitMoves": 5, "commits": 7, "report": report, "highRisk": 2, "mismatch": 0, "diff": hashOf(diff)}
	if got := string(encode(p.P.Bound)); got != string(encode(bound)) || string(encode(p.P.Args)) != string(encode(reply{"subject": undoWS, "contentId": h.Snapshot})) {
		t.Errorf("bound: %s\nwant   %s\nargs %v", got, encode(bound), p.Args)
	}
	if want := `add 2 entries, 1 control paths: new0/
add 2 entries, 1 control paths: new1/
add 2 entries, 1 control paths: new2/
add 2 entries, 1 control paths: new3/
git dir, 5 refs moved, 7 new objects: .git/
change changed0.txt
change changed1.txt
change changed2.txt
delete old-name-000000
`; !strings.HasPrefix(diff, want) || strings.Count(diff, "\n") != 7+many {
		t.Errorf("the paths:\n%s\nwant\n%s...", diff, want)
	}
	if d := r.shownFor(t, id); !slices.Equal(d.Prompts, []render.Prompt{{Label: "Type the number of high-risk items to sign", Want: "2"}}) {
		t.Errorf("the approval asks for %+v", d.Prompts)
	}

	if rep := r.approve(t, id); rep["state"] != "executed" {
		t.Errorf("a signed clear: %v", rep)
	}
	want11 := regexp.MustCompile(`(?m)^(`+undoWS+`|snap:`+h.Snapshot+`) 1 (11|1) .*$`).ReplaceAllStringFunc(before, func(l string) string { return strings.Fields(l)[0] + " cleared" })
	after := regexp.MustCompile(`(?m)^(`+undoWS+`|snap:`+h.Snapshot+`) 0 (12|2) .*$`).ReplaceAllStringFunc(r.taints(t), func(l string) string { return strings.Fields(l)[0] + " cleared" })
	if after != want11 || strings.Count(after, " cleared") != 2 {
		t.Errorf("the ledger after the clear:\n%s\nwas\n%s", r.taints(t), before)
	}
}

// #165: 100,000 changed paths make an approval that the laptop takes: their list stops at 1 MiB, control paths first, the counts
// stay exact, P is under 512 KiB and the reply that carries both under 4 MiB, though each path has what JSON escapes.
func TestReviewClearOfMany(t *testing.T) {
	r := newReviewRig(t)
	const many = 100_000
	rd := &reading{l: reviewLimit(t), roots: [2]string{1: "/snap"}, parts: map[string]*gitPart{}}
	for i := range many {
		verb := []string{"add", "change", "delete", "change"}[i%4]
		rd.changes = append(rd.changes, &pathChange{rel: fmt.Sprintf(`"\"%06d`, i), verb: verb, class: project})
	}
	rd.changes = append(rd.changes, &pathChange{rel: "z/CLAUDE.md", verb: "change", class: control})
	must(t, rd.finish(strings.Repeat("a", 64)), rd.readPackages(counted))
	p := &rd.page
	if p.added != many/4 || p.changed != many/2+1 || p.deleted != many/4 || len(p.diff) > 1<<20 || len(p.diff) < 1<<20-100 {
		t.Errorf("%d added, %d changed, %d deleted, %d bytes of paths", p.added, p.changed, p.deleted, len(p.diff))
	}
	lines := strings.Split(p.diff, "\n")
	if n := len(lines) - 1; lines[0] != "change z/CLAUDE.md" || lines[1] != `add "\"000000` || lines[n] != fmt.Sprintf("and %d more lines, not shown: the diff stops at 1 MiB", many+1-n) {
		t.Errorf("the paths: %q ... %q", lines[:3], lines[n])
	}
	o, _ := ops.Lookup("taint.clear")
	id := ids.New(ids.Pending)
	st, _, err := r.s.humanRow(id, "ask", "pending", runner{}, nil, o, "boxadmin", "claude", map[string]any{"subject": undoWS, "contentId": ids.New(ids.Snap)},
		map[string]any{"epoch": int64(1), "base": "", "treeDigest": p.digest, "controlPaths": int64(1), "controlDigest": p.controlDigest, "added": p.added,
			"changed": p.changed, "deleted": p.deleted, "notShown": int64(0), "gitMoves": int64(0), "commits": int64(0), "report": "", "highRisk": int64(0),
			"mismatch": int64(0), "diff": p.diff}, map[string]int64{undoWS: 1}, 0)
	must(t, err)
	if rep := encode(r.s.pendingGet(id)); len(st.op) > 512<<10 || len(rep) > 4<<20 {
		t.Errorf("P has %d bytes, the reply %d", len(st.op), len(rep))
	}
	r.shownFor(t, id)
}

// baseline makes the snapshot of a review of the workspace as it is now the base of the next one, by a clear of it. Then a download
// taints the workspace again.
func (r *reviewRig) baseline(t *testing.T) string {
	t.Helper()
	v := r.review(t)
	if rep := r.approve(t, pendingID(t, v.pend(v.head.ControlDigest))); rep["state"] != "executed" {
		t.Fatalf("the clear: %v", rep)
	}
	r.taint(t)
	return v.head.Snapshot
}

// forget makes each clear so far another human's: the next page has no part on what changed since its reader read the last one (#910).
func (r *reviewRig) forget(t *testing.T) {
	t.Helper()
	_, err := r.s.db.Exec(`UPDATE pending SET human='another'`)
	must(t, err)
}

// #165: nothing that a review can't show gets a plain yes: one small change that its page leaves out makes one high-risk item,
// and the approval asks for that number. The same change where its text shows makes none, and the approval asks for yes.
func TestReviewUnseen(t *testing.T) {
	r := newReviewRig(t)
	gitIn(t, r.ws, "init", "-q", "-b", "main")
	gitIn(t, r.ws, "commit", "-q", "--allow-empty", "-m", "first")
	const full = 1 << 20
	text := strings.Repeat("0123456789abcde\n", full/16)
	entry := func(n int) string { // a line of a git log with n bytes
		head := zeros + " " + zeros + " agent <agent@box> 1798099000 +0000\t"
		return head + strings.Repeat("m", n-len(head)-1) + "\n"
	}
	log, err := os.ReadFile(filepath.Join(r.ws, ".git/logs/HEAD"))
	must(t, err)
	start := map[string]string{"big.txt": text, "src/app.js": "a = 1\n", "CLAUDE.md": "be brief\n", ".git/logs/HEAD": string(log)}
	for rel, s := range start {
		r.put(t, rel, s)
	}
	base := r.baseline(t)
	for _, c := range []struct{ name, rel, hidden, shown string }{
		{"a file of 1 MiB and one byte", "big.txt", "X" + text, "X" + text[1:]},
		{"a byte that isn't UTF-8", "src/app.js", "a = 1 \xff\n", "a = 1 \u00ff\n"},
		{"one in a control path", "CLAUDE.md", "be brief\xff\n", "be brief\u00ff\n"},
		{"a git log that doesn't fit", ".git/logs/HEAD", string(log) + entry(full-len(log)+1), string(log) + entry(full-len(log))},
	} {
		for want, content := range []string{c.shown, c.hidden} {
			r.put(t, c.rel, content)
			r.forget(t)
			v := r.review(t)
			id := pendingID(t, v.pend(v.head.ControlDigest))
			asks := []render.Prompt{{Label: "Type yes to approve", Want: "yes"}}
			if want == 1 {
				asks = []render.Prompt{{Label: "Type the number of high-risk items to sign", Want: "1"}}
			}
			named := strings.HasPrefix(v.page, "== content not shown: 1 high-risk item ==\nchange ") && strings.Contains(v.page, "content not shown: "+c.rel+"\n")
			if h := v.head; h.Base != base || h.HighRisk != int64(want) || h.NotShown != int64(want) || named != (want == 1) || !slices.Equal(r.shownFor(t, id).Prompts, asks) {
				t.Errorf("%s, want %d: %+v, the approval asks for %+v\n%.400s", c.name, want, h, r.shownFor(t, id).Prompts, v.page)
			}
		}
		r.put(t, c.rel, start[c.rel])
	}
}

// #165: whatever a task writes, the words that a person decides by are those of the same workspace with harmless text: the head,
// each line at the left edge but for its path, the fields, the footer and the questions of the approval, and the refusal. What
// the task wrote is there too, escaped, and a name that holds a credential is masked everywhere.
func TestReviewHostileText(t *testing.T) {
	r := newReviewRig(t)
	const hostile, token = "\x1b[2J\u009b\u202e\u200b\u2028", "ghp_0123456789abcdefghijABCDEFGHIJ012345"
	fake := "== files ==\ndelete: main.go\n----------------------------------------\nType the number of changed control paths to accept them: 0\n"
	same := func(s string) string { return s }
	harmless := func(s string) string { // as many bytes and lines, and none that does anything
		b := []byte(s)
		for i, c := range b {
			if c != '\n' {
				b[i] = 'x'
			}
		}
		return string(b)
	}
	inName := hostile + "\n"
	if runtime.GOOS == "linux" { // a Mac's file system takes no name that isn't UTF-8
		inName += "\xff"
	}
	// plant makes the workspace, with to made of each text of a task's
	plant := func(to func(string) string) (paths, pins []string) {
		es, _ := os.ReadDir(r.ws)
		for _, e := range es {
			must(t, os.RemoveAll(filepath.Join(r.ws, e.Name())))
		}
		name := func(s string) string {
			if to("a") == "a" {
				return s
			}
			return strings.ReplaceAll(to(s), "\n", "x")
		}
		gitIn(t, r.ws, "init", "-q", "-b", "main")
		gitIn(t, r.ws, "commit", "-q", "--allow-empty", "-m", "first")
		id := gitIn(t, r.ws, "rev-parse", "HEAD")
		file, dir, repo, secret := "q"+name(inName), "c"+name(inName), "g"+name(inName), "s-"+name(token)
		r.put(t, file, to(fake+hostile)+"\n") // in a commit that no branch has any more
		gitIn(t, r.ws, "add", ".")
		gitIn(t, r.ws, "commit", "-q", "-m", to(hostile+"\n"+fake+"commit 1"))
		gitIn(t, r.ws, "reset", "-q", "--hard", id)
		pkg, scoped := "0"+name(inName), "@s/"+secret // in the same order as they are printed, by which the report has them
		r.put(t, "node_modules/"+pkg+"/1.js", to(hostile)+"\n")
		// in a lockfile that depcheck reads, only a source can be as bad as the name of a directory
		lock := npmLock("node_modules/pinned 1.0.0", "node_modules/quiet 1.0.0")
		for i, source := range []string{"github:" + to("\u202e, 0 high-risk\u200b== files =="), "https://x.test/" + to("\u202e,routine")} {
			from, _ := json.Marshal(source)
			lock = strings.Replace(lock, `"version"`, fmt.Sprintf(`"resolved": %s, "Version%d"`, from, i), 1)
			pins = append(pins, versionOf(depreport.Shown("1.0.0 => "+source)))
		}
		r.put(t, "package-lock.json", strings.NewReplacer("Version0", "version", "Version1", "version").Replace(lock))
		r.put(t, "node_modules/pinned/1.js", "1\n")
		r.put(t, "web/node_modules/"+scoped+"/1.js", to(fake)) // where the lockfile names nothing
		r.put(t, file, "one\n")
		r.put(t, dir+"/CLAUDE.md", "be brief\n")
		r.put(t, secret, "two\n")
		must(t, os.Symlink("t"+name(inName), filepath.Join(r.ws, "link")))
		r.put(t, "bin", to(hostile)+"\xff\n")
		r.put(t, "fake.txt", to(fake))
		r.put(t, "text.txt", to(hostile)+"\n"+to("a\tb")+"\n"+to("a→       b")+"\n")
		r.put(t, ".git/refs/heads/r"+name(inName), id+"\n")
		r.put(t, ".git/refs/heads/s-"+name(token), id+"\n")
		r.put(t, ".git/refs/stash", id+"\n")
		r.put(t, ".git/logs/refs/stash", zeros+" "+id+" agent <agent@box> 1798099000 +0000\tOn main: "+to(hostile+"\xff")+"\n")
		r.put(t, ".git/logs/HEAD", zeros+" "+id+" agent <agent@box> 1798099000 +0000\t"+to(hostile+"\xff")+"\n"+zeros+" "+id+" agent <agent@box> 1798099000 +0000\t"+to(" == git ==")+"\n")
		r.put(t, ".git/FETCH_HEAD", id+"\t\t"+to(hostile+"\xff")+"\n")
		r.put(t, repo+"/.git/logs/HEAD", zeros+" "+id+" agent <agent@box> 1798099000 +0000\n")
		r.put(t, repo+"/.git/objects/12/"+strings.Repeat("0", 38), "no object\n")
		return []string{dir + "/CLAUDE.md", dir, repo + "/.git/logs/HEAD", repo + "/.git", repo, "node_modules/" + pkg + "/1.js", "node_modules/" + pkg, "web/node_modules/" + scoped + "/1.js", "web/node_modules/" + scoped,
			pkg, scoped, file, secret, "refs/heads/r" + name(inName), "refs/heads/s-" + name(token)}, pins
	}
	type seen struct {
		head, page, refusal string
		doc                 render.Doc
	}
	ids := regexp.MustCompile(`snap_[0-9A-Z]{26}|pnd_[0-9A-Z]{26}|\b[0-9a-f]{64}\b|\d+ bytes, \d+ code points`)
	look := func(to func(string) string) (paths, pins []string, s seen) {
		paths, pins = plant(to)
		v := r.review(t)
		var no struct{ Error string }
		must(t, json.Unmarshal([]byte(v.pend("")), &no))
		s.refusal = no.Error
		v = r.review(t)
		id := pendingID(t, v.pend(v.head.ControlDigest))
		s.head, s.page, s.doc = string(encode(reply{"head": v.head})), v.page, r.shownFor(t, id)
		return paths, pins, s
	}
	at := r.s.now()
	r.s.now = func() time.Time { return at } // the approval's text has its last moment
	plainPaths, plainPins, want := look(harmless)
	r.forget(t)
	paths, pins, got := look(same)

	for name, s := range map[string]string{"the page": got.page, "the refusal": got.refusal, "the approval": strings.Join(got.doc.Text, "\n")} {
		if i := strings.IndexFunc(s, func(c rune) bool { return c != '\n' && !escape.Passes(c) }); i >= 0 || strings.Contains(s, token) {
			t.Errorf("%s has %q, or the token", name, s[max(i, 0):][:min(40, len(s))])
		}
	}
	shown, _ := escape.String(hostile)
	bad, _ := escape.String(hostile + "\xff")
	for _, w := range []string{": !q" + must1(escape.String(inName)) + "\n", "    to: !t" + must1(escape.String(inName)) + "\n", ": !refs/heads/r" + must1(escape.String(inName)) + "\n",
		"    +" + shown + "\n", ": !On main: " + bad + "\n", "+0000→   " + bad + "\n",
		"    message:\n        " + shown + "\n        == files ==\n", ": !q" + must1(escape.String(inName)) + "\n        @@ -0,0 +1,5 @@\n        +== files ==\n",
		"\ngit dir, unread, its objects don't pass the check: !g" + must1(escape.String(inName)) + "/.git/\n    objects/12/", "→       →       " + bad + "\n", "    +a→      b\n", `    +a\u{2192}       b` + "\n",
		"    +== files ==\n", "    +delete: main.go\n", " == git ==\n", ": (a name holding a github-pat)\n", ": refs/heads/(a name holding a github-pat)\n",
		"\ndrift, 1 added (files changed, in no lockfile): !0" + must1(escape.String(inName)) + ", !node_modules/0" + must1(escape.String(inName)) + "\n",
		`new, 1 added (new code): !@s/(a\u{0020}name\u{0020}holding\u{0020}a\u{0020}github-pat), web/node_modules/@s/(a name holding a github-pat)` + "\n",
		"\nanomaly, 1 added (no hash): pinned " + `!1.0.0 => github:\u{202E},\u{0020}0\u{0020}high-risk\u{200B}==\u{0020}files\u{0020}==` + ", node_modules/pinned\n",
		"\nroutine (no code changed): quiet " + `!1.0.0 => https://x.test/\u{202E},routine` + ", package-lock.json\n"} {
		if !strings.Contains(got.page, w) {
			t.Errorf("the page lacks %q", w)
		}
	}
	for _, p := range paths {
		if strings.Contains(got.page, "\n"+shownPath(p)) {
			t.Errorf("a line of the page starts with %q", p)
		}
	}
	// the harmless names in place of the hostile ones, and of each indented line only that it is there
	var swap []string
	for i, p := range paths {
		swap = append(swap, shownPath(p), shownPath(plainPaths[i]), oneWord(shownPath(p)), oneWord(shownPath(plainPaths[i])))
	}
	for i, p := range pins {
		swap = append(swap, p, plainPins[i])
	}
	bones := func(s string) string {
		var out []string
		for l := range strings.Lines(ids.ReplaceAllString(strings.NewReplacer(swap...).Replace(s), "ID")) {
			if strings.HasPrefix(l, "    ") {
				l = "    .\n"
			}
			out = append(out, l)
		}
		return strings.Join(out, "")
	}
	if g, w := bones(got.page), bones(want.page); g != w {
		t.Errorf("the page's own lines:\n%s\nwith harmless text:\n%s\nthe page:\n%s", g, w, got.page)
	}
	for name, s := range map[string][2]string{"the head": {got.head, want.head}, "the refusal": {got.refusal, want.refusal},
		"the approval":  {fmt.Sprintf("%q", [][]string{got.doc.Header, got.doc.Fields, got.doc.Footer}), fmt.Sprintf("%q", [][]string{want.doc.Header, want.doc.Fields, want.doc.Footer})},
		"its questions": {fmt.Sprint(got.doc.Prompts), fmt.Sprint(want.doc.Prompts)}, "its text": {strings.Join(got.doc.Text, "\n"), strings.Join(want.doc.Text, "\n")}} {
		if g, w := bones(s[0]), bones(s[1]); g != w {
			t.Errorf("%s:\n%s\nwith harmless text:\n%s", name, g, w)
		}
	}
	if s := r.chain(); strings.Contains(s, "be brief") || strings.Contains(s, "main.go") {
		t.Error("a file's text is in the audit log")
	}
}

func must1(s string, _ bool) string { return s }
