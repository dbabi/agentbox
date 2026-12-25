package rootd

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"agentbox/internal/ids"
	"agentbox/internal/ops"
	"agentbox/internal/procedural"
	"agentbox/internal/sockets"
)

// textRig is a rootd whose stand-in auditd records each INTENT and RESULT, with the stored text as it is then.
type textRig struct {
	*rig
	s       *server
	path    string // the stored text
	mu      sync.Mutex
	events  []string
	op      any            // the last INTENT's op id, which events have as "OP"
	nack    string         // a record type auditd doesn't ACK
	atAudit map[string]any // record type -> func(), run before its ACK
}

func newTextRig(t *testing.T) *textRig {
	b, dir := &textRig{rig: newRig(t)}, t.TempDir()
	b.t.cfg.Accounts, b.t.cfg.Exports, b.path = twoAgents{}, filepath.Join(dir, "exports"), procedural.File(dir)
	starts := b.t.audit
	b.t.audit = func(m map[string]any) error {
		if m["type"] != "INTENT" && m["type"] != "RESULT" {
			return starts(m)
		}
		b.mu.Lock()
		m = maps.Clone(m)
		if m["type"] == "INTENT" && ids.Is(ids.Op, m["opId"].(string)) {
			b.op = m["opId"]
		}
		if m["opId"] == b.op {
			m["opId"] = "OP"
		}
		j, _ := json.Marshal(m)
		b.events = append(b.events, string(j)+" file="+b.stored())
		nack, at := b.nack == m["type"], b.atAudit[m["type"].(string)]
		b.mu.Unlock()
		if f, ok := at.(func()); ok {
			f()
		}
		if nack {
			return errors.New("no ACK")
		}
		return nil
	}
	b.s = &server{tasks: b.t, db: b.db, audit: b.t.audit}
	return b
}

type twoAgents struct{}

func (twoAgents) Lookup(a string) (Account, error) {
	uid, ok := map[string]uint32{"claude": 70001, "codex": 70002}[a]
	if !ok {
		return Account{}, errors.New("no such agent")
	}
	return Account{Name: a, UID: uid, GID: uint32(os.Getgid()), Workspace: "/ws/" + a}, nil
}

func (b *textRig) stored() string {
	c, err := os.ReadFile(b.path)
	if err != nil {
		return "(none)"
	}
	return string(c)
}

// send sends line on the socket sock, and returns the reply line and the audit lines it made.
func (b *textRig) send(sock, line string) (string, []string) {
	b.mu.Lock()
	b.events = nil
	b.mu.Unlock()
	rep := strings.TrimSpace(string(b.s.lineFrom(sock, peer{}, []byte(line))))
	b.mu.Lock()
	defer b.mu.Unlock()
	return rep, slices.Clone(b.events)
}

// setText is the request that sets text, as agentbox procedural set sends it.
func setText(text string) string {
	return strings.TrimSpace(string(encode(reply{"op": "procedural.set", "body": text})))
}

func (b *textRig) start(agent string) reply { return b.t.start(ids.New(ids.Task), agent, "daemon") }

// exported fails unless agent's three generated files are, whole, those of text.
func (b *textRig) exported(t *testing.T, agent, text string) {
	t.Helper()
	for n, want := range ops.Exports(text) {
		if got, err := os.ReadFile(filepath.Join(b.t.cfg.Exports, agent, n)); err != nil || string(got) != string(want) {
			t.Fatalf("%s's %s: %q, %v; want %q", agent, n, got, err, want)
		}
	}
}

// procedural.set takes policy.set's steps (TestPolicySetOrder): the check, the INTENT with the text's hash and length, the
// file, the RESULT with no outputs. Every audit line is compared whole, with the stored text as it was then.
func TestProceduralSetOrder(t *testing.T) {
	defer syscall.Umask(syscall.Umask(0o077)) // rootd's UMask=0077
	b := newTextRig(t)
	const one, two = "Answer in German.\n", "Never edit `legacy/`."
	sum := func(s string) string { return fmt.Sprintf("%x", sha256.Sum256([]byte(s))) }
	ok := func(s string) string { return fmt.Sprintf(`{"bytes":%d,"ok":true,"sha256":"%s"}`, len(s), sum(s)) }
	intent := func(s, file string) string {
		return fmt.Sprintf(`{"args":{"body":{"len":%d,"sha256":"%s"}},"name":"procedural.set","opId":"OP","origin":"admin","type":"INTENT"} file=%s`, len(s), sum(s), file)
	}
	executed := func(file string) string { return `{"opId":"OP","status":"executed","type":"RESULT"} file=` + file }
	const noBody = `{"error":"procedural.set needs body: the whole text, empty for no text","ok":false}`
	for _, c := range []struct {
		name, line, nack, reply string
		audit                   []string
		stored                  string
	}{
		{"no body, no file", `{"op":"procedural.set"}`, "", noBody, nil, "(none)"},
		{"the first text", setText(one), "", ok(one), []string{intent(one, "(none)"), executed(one)}, one},
		{"no body", `{"op":"procedural.set"}`, "", noBody, nil, one},
		{"a null body", `{"op":"procedural.set","body":null}`, "", noBody, nil, one},
		{"a body that is no text", `{"op":"procedural.set","body":["a"]}`, "", `{"ok":false,"reason":"bad_request"}`, nil, one},
		{"no ACK for the INTENT", setText(two), "INTENT", `{"error":"audit: the INTENT was not ACKed, nothing changed: no ACK","ok":false}`, []string{intent(two, one)}, one},
		{"no ACK for the RESULT", setText(two), "RESULT", `{"error":"the text changed, but its audit RESULT was not ACKed: no ACK","ok":false}`, []string{intent(two, one), executed(two)}, two},
		{"no text", setText(""), "", ok(""), []string{intent("", two), executed("")}, ""},
	} {
		b.nack = c.nack
		if rep, audit := b.send(sockAdmin, c.line); rep != c.reply || !slices.Equal(audit, c.audit) || b.stored() != c.stored {
			t.Fatalf("%s: %s\naudit %q\nstored %q\nwant %s\naudit %q\nstored %q", c.name, rep, audit, b.stored(), c.reply, c.audit, c.stored)
		}
	}
	dir := filepath.Dir(b.path)
	for p, mode := range map[string]os.FileMode{b.path: 0o644, dir: 0o755} {
		if fi, err := os.Stat(p); err != nil || fi.Mode().Perm() != mode {
			t.Fatalf("%s: %v, %v", p, fi, err)
		}
	}
	if es, err := os.ReadDir(dir); err != nil || len(es) != 1 {
		t.Fatalf("beside the text: %v, %v", es, err)
	}
	// a file that can't be written, as its directory is a file
	os.RemoveAll(dir)
	os.WriteFile(dir, nil, 0o644)
	b.nack = ""
	why := (&fs.PathError{Op: "mkdir", Path: dir, Err: syscall.ENOTDIR}).Error()
	rep, audit := b.send(sockAdmin, setText(one))
	if want := []string{intent(one, "(none)"), `{"detail":"` + why + `","opId":"OP","status":"failed","type":"RESULT"} file=(none)`}; rep != `{"error":"writing INSTRUCTIONS.md failed: `+why+`","ok":false}` || !slices.Equal(audit, want) {
		t.Fatalf("a file that can't be written: %s\naudit %q\nwant %q", rep, audit, want)
	}
}

// A refused text leaves the stored one and the audit log as they were, and the answer names the line and the reason. A
// check that refuses everything would pass that too, so the texts it must take are stored byte for byte.
func TestProceduralTexts(t *testing.T) {
	b := newTextRig(t)
	const old = "old\n"
	if rep, _ := b.send(sockAdmin, setText(old)); !strings.Contains(rep, `"ok":true`) {
		t.Fatal(rep)
	}
	refused := func(line, want string) {
		t.Helper()
		rep, audit := b.send(sockAdmin, line)
		if j, _ := json.Marshal(want); rep != `{"error":`+string(j)+`,"ok":false}` || len(audit) != 0 || b.stored() != old {
			t.Errorf("%.80q: %s\naudit %q, stored %q; want %q", line, rep, audit, b.stored(), want)
		}
	}
	refused(setText(strings.Repeat("a", 32769)), "line 1: the text is longer than 32768 bytes")
	for _, b := range []string{"\xff", "\ufffd", `\ud800`} { // JSON makes the first and the last U+FFFD too
		refused(`{"op":"procedural.set","body":"a\nb`+b+`c"}`, "line 2: a byte that is not UTF-8, or U+FFFD in its place")
	}
	for _, r := range []rune{0, 0x1b, '\r', 0x7f, 0x85, 0x200b, 0x202e, 0xe0041} {
		refused(setText("a\nb"+string(r)+"c\n"), fmt.Sprintf("line 2: U+%04X is a control or hidden character", r))
	}
	for _, p := range []string{"@/workspace/notes.md", "@../../../workspace/notes.md", "@a/../../../../workspace/notes.md"} {
		for before, after := range map[string]string{"": " now", "Read ": " first.", "**": "**", "`x`": "", "x\u00a0": "\u00a0x"} {
			name, _, _ := strings.Cut(p+after, " ")
			refused(setText("a\nb\n"+before+p+after+"\nc\n"), "line 3: "+strings.TrimSuffix(name, "\u00a0x")+" imports a file that an agent can write: write the path without the @")
		}
	}

	for _, text := range []string{strings.Repeat("a", 32767) + "\n", "\ta\tb\n", "\U0001f469\u200d\U0001f4bb and \u0646\u200c\u0627\n", "@/components/button", "@octocat", "@org/team",
		"me@example.com", "react@~18.2.0", "@{u}..HEAD", "/workspace/notes.md"} {
		if rep, audit := b.send(sockAdmin, setText(text)); !strings.Contains(rep, `"ok":true`) || len(audit) != 2 || b.stored() != text {
			t.Errorf("%.80q: %s, stored %.80q", text, rep, b.stored())
		}
	}
}

// Each start writes its agent's files from the text stored then, a new agent's too, and no other agent's. While the text
// can't be read nothing starts, and the error names the file.
func TestProceduralNextStart(t *testing.T) {
	b := newTextRig(t)
	set := func(text string) {
		t.Helper()
		if rep, _ := b.send(sockAdmin, setText(text)); !strings.Contains(rep, `"ok":true`) {
			t.Fatalf("set %q: %s", text, rep)
		}
	}
	start := func(agent, text string) {
		t.Helper()
		if rep := b.start(agent); rep["ok"] != true {
			t.Fatalf("%s: %v", agent, rep)
		}
		b.exported(t, agent, text)
	}
	const one, two = "Answer in German.\n", "Never edit `legacy/`."
	start("claude", "")
	set(one)
	b.exported(t, "claude", "") // the set itself changes no agent's files
	start("claude", one)
	start("codex", one)
	set(two)
	start("claude", two)
	b.exported(t, "codex", one)
	set("")
	start("claude", "")
	start("codex", "")
	set(two)

	os.Rename(b.path, b.path+".old")
	os.Mkdir(b.path, 0o755)
	n := len(b.launch)
	if rep := b.start("claude"); rep["ok"] != false || rep["reason"] != "launch_failed" || !strings.Contains(fmt.Sprint(rep["error"]), b.path+": is a directory") || len(b.launch) != n {
		t.Fatalf("a directory in place of the text: %v, %d launches", rep, len(b.launch)-n)
	}
	b.exported(t, "claude", "")
	os.Remove(b.path)
	os.Rename(b.path+".old", b.path)
	start("claude", two)
}

// A start holds the lock from its read of the text to the last file it writes, so it never puts an old text back after a
// set. The FIFO in place of AGENTS.md holds the start in between, and the set begins only once the start has it open.
func TestProceduralSetWaitsForStart(t *testing.T) {
	b := newTextRig(t)
	const one, two = "Answer in German.\n", "Never edit `legacy/`."
	b.send(sockAdmin, setText(one))
	dir := filepath.Join(b.t.cfg.Exports, "claude")
	fifo := filepath.Join(dir, "AGENTS.md")
	os.MkdirAll(dir, 0o755)
	if err := syscall.Mkfifo(fifo, 0o644); err != nil {
		t.Fatal(err)
	}
	begun, late := make(chan bool, 1), make(chan string, 1)
	b.atAudit = map[string]any{"INTENT": func() { begun <- true }, "RESULT": func() {
		// the text has changed, so the start must be done, with the text it read
		for n, want := range ops.Exports(one) {
			if fi, err := os.Lstat(filepath.Join(dir, n)); err != nil || !fi.Mode().IsRegular() {
				late <- fmt.Sprintf("%s: %v, %v", n, fi, err)
				return
			} else if got, err := os.ReadFile(filepath.Join(dir, n)); err != nil || string(got) != string(want) {
				late <- fmt.Sprintf("%s: %q, %v", n, got, err)
				return
			}
		}
		late <- ""
	}}
	within := func(what string, ch <-chan bool) {
		t.Helper()
		select {
		case <-ch:
		case <-time.After(30 * time.Second):
			t.Fatal("not within 30 s: " + what)
		}
	}
	started, opened, done := make(chan bool, 1), make(chan bool, 1), make(chan bool, 1)
	go func() { started <- b.start("claude")["ok"] == true }()
	var hold *os.File
	go func() { hold, _ = os.OpenFile(fifo, os.O_WRONLY, 0); opened <- true }() // returns once the start reads it
	within("the start opens AGENTS.md", opened)
	go func() {
		done <- strings.Contains(string(b.s.lineFrom(sockAdmin, peer{}, []byte(setText(two)))), `"ok":true`)
	}()
	within("the set begins", begun)
	select {
	case why := <-late:
		t.Fatalf("the set did not wait for the start: %s", why)
	case <-time.After(200 * time.Millisecond):
	}
	if got := b.stored(); got != one {
		t.Fatalf("the text changed during the start: %q", got)
	}
	hold.Close()
	within("the start ends", started)
	within("the set ends", done)
	if why := <-late; why != "" || b.stored() != two {
		t.Fatalf("the set did not wait for the start: %s; stored %q", why, b.stored())
	}
	if rep := b.start("claude"); rep["ok"] != true {
		t.Fatalf("the next start: %v", rep)
	}
	b.exported(t, "claude", two)
}

// One set runs at a time: of 20 sent at once, each has its INTENT, its text in the file and its RESULT before the next one's
// INTENT.
func TestProceduralSetsTakeTurns(t *testing.T) {
	b := newTextRig(t)
	b.atAudit = map[string]any{"INTENT": func() { time.Sleep(time.Millisecond) }} // time for another set to come in between
	var wg sync.WaitGroup
	for i := range 20 {
		wg.Go(func() { b.s.lineFrom(sockAdmin, peer{}, []byte(setText(fmt.Sprintf("text %d", i)))) })
	}
	wg.Wait()
	if len(b.events) != 40 {
		t.Fatalf("%d audit lines", len(b.events))
	}
	for i := 0; i < len(b.events); i += 2 {
		result, text, _ := strings.Cut(b.events[i+1], " file=")
		if result != `{"opId":"OP","status":"executed","type":"RESULT"}` || !strings.Contains(b.events[i], fmt.Sprintf("%x", sha256.Sum256([]byte(text)))) {
			t.Fatalf("not one set's INTENT and RESULT: %q", b.events[i:i+2])
		}
	}
}

// Only rootd-admin.sock takes the request that sets a text. It works there, so what refuses it on each of rootd's other
// sockets is not its form. (A task's call never gets this far: TestGateRefusesBeforeRootd.)
func TestProceduralOneWriter(t *testing.T) {
	b := newTextRig(t)
	const old = "old\n"
	b.send(sockAdmin, setText(old))
	n := 0
	for _, e := range sockets.Inventory() {
		if e.Service != "agentbox-rootd.service" || e.FDName == sockAdmin {
			continue
		}
		n++
		if rep, audit := b.send(e.FDName, setText("new\n")); !strings.Contains(rep, `"ok":false`) || len(audit) != 0 || b.stored() != old {
			t.Errorf("%s: %s, audit %q, stored %q", e.FDName, rep, audit, b.stored())
		}
	}
	if n < 6 { // rootd.sock, approve.sock, audit-seal.sock and the three resolve sockets
		t.Errorf("%d other sockets", n)
	}
	if rep, _ := b.send(sockAdmin, setText("new\n")); !strings.Contains(rep, `"ok":true`) || b.stored() != "new\n" {
		t.Errorf("%s: %s, stored %q", sockAdmin, rep, b.stored())
	}
}
