package rootd

import (
	"bufio"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"agentbox/internal/audit"
	"agentbox/internal/rootd/accounts"
)

// auditSock is a fresh path for auditd's socket, short enough for one: a socket path holds 104 bytes on macOS.
func auditSock(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("/tmp", "rd")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	return filepath.Join(dir, "rootd.sock")
}

// fakeAuditd stands in for auditd on a socket of its own: it answers a question about a subject with answer's line, and hangs
// up instead of an empty one. asked is the subjects of each connection so far.
func fakeAuditd(t *testing.T, answer func(subject string) string) (sock string, asked func() [][]string) {
	t.Helper()
	sock = auditSock(t)
	l, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	var mu sync.Mutex
	var conns [][]string
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			mu.Lock()
			i := len(conns)
			conns = append(conns, nil)
			mu.Unlock()
			go func() {
				defer c.Close()
				for in := bufio.NewScanner(c); in.Scan(); {
					var q struct{ Type, Subject string }
					if err := json.Unmarshal(in.Bytes(), &q); err != nil || q.Type != "taint.subject" {
						t.Errorf("rootd asked %s", in.Text())
					}
					mu.Lock()
					conns[i] = append(conns[i], q.Subject)
					mu.Unlock()
					a := answer(q.Subject)
					if a == "" {
						return
					}
					c.Write([]byte(a + "\n"))
				}
			}()
		}
	}()
	return sock, func() [][]string { mu.Lock(); defer mu.Unlock(); return slices.Clone(conns) }
}

// withAgents is a rootd with these active agents, N from 1, whose auditd is at sock.
func withAgents(t *testing.T, sock string, names ...string) *server {
	t.Helper()
	db, err := OpenDB(filepath.Join(t.TempDir(), "rootd.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	for _, n := range names {
		if _, err := accounts.Add(db, n, 0, time.Now()); err != nil {
			t.Fatal(err)
		}
	}
	return &server{db: db, cfg: Config{AuditSocket: sock}}
}

// agentList is agent.list's reply as JSON.
func agentList(s *server) string {
	b, _ := json.Marshal(s.admin(request{Op: "agent.list"}, peer{}))
	return string(b)
}

// #951: each row of agent.list says what the real auditd has about the agent's workspace, after active: a person sees the host
// that a task got its taint from, though the task is gone. A clean one has its epoch alone, also at 0. A removed agent's row
// has it too.
func TestAgentListTaint(t *testing.T) {
	g := newGitRig(t)
	g.s.cfg.AuditSocket = auditSock(t)
	l, err := net.Listen("unix", g.s.cfg.AuditSocket)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	go g.a.Serve(l, audit.Producer{Name: "rootd", UID: uint32(os.Getuid())})
	if _, err := accounts.Add(g.s.db, "codex", 0, time.Now()); err != nil {
		t.Fatal(err)
	}
	const clean = `{"agents":[{"n":1,"name":"claude","active":true,"taint":{"state":"clean","epoch":0}},` +
		`{"n":2,"name":"codex","active":true,"taint":{"state":"clean","epoch":0}}],"ok":true}`
	if got := agentList(g.s); got != clean {
		t.Errorf("a fresh box: %s\nwant %s", got, clean)
	}
	before := time.Now().UnixMilli()
	for _, r := range []map[string]any{{"type": "WRITER_ADD", "holder": "task:" + g.task, "workspace": "workspace:claude#1"},
		{"type": "TAINT", "subject": "task:" + g.task, "source": "proxy:registry.npmjs.org:443"}, {"type": "WRITER_DEL", "holder": "task:" + g.task}} {
		if err := g.s.audit(r); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := accounts.Retire(g.s.db, "claude", time.Now(), nil); err != nil {
		t.Fatal(err)
	}
	v := g.s.taintOf([]string{"workspace:claude#1"})["workspace:claude#1"]
	if v == nil || v.Since < before || v.Since > time.Now().UnixMilli() {
		t.Fatalf("taintOf: %+v", v)
	}
	want := fmt.Sprintf(`{"agents":[{"n":1,"name":"claude","active":false,"taint":{"state":"tainted","since":%d,"source":"proxy:registry.npmjs.org:443","epoch":1}},`+
		`{"n":2,"name":"codex","active":true,"taint":{"state":"clean","epoch":0}}],"ok":true}`, v.Since)
	if got := agentList(g.s); got != want {
		t.Errorf("a tainted workspace: %s\nwant %s", got, want)
	}
}

// #951: an agent whose workspace auditd says nothing about is unknown, never clean: it refuses, it answers about another
// subject or about none, it hangs up, or it isn't there. The other answers of that one connection still count.
func TestTaintUnknown(t *testing.T) {
	clean := func(sub string) string {
		return `{"ok":true,"subject":{"subject":"` + sub + `","tainted":false,"epoch":4}}`
	}
	const a, b, c = "workspace:a#1", "workspace:b#2", "workspace:c#3"
	row := func(n int, name string, known bool) string {
		taint := `{"state":"unknown"}`
		if known {
			taint = `{"state":"clean","epoch":4}`
		}
		return fmt.Sprintf(`{"n":%d,"name":%q,"active":true,"taint":%s}`, n, name, taint)
	}
	for _, x := range []struct {
		name, b string // auditd's answer about b
		c       bool   // whether it still answers about c
	}{
		{"good", clean(b), true},
		{"a refusal", `{"ok":false,"code":"AUDIT_UNAVAILABLE"}`, true},
		{"a refusal with an answer", strings.Replace(clean(b), "true", "false", 1), true},
		{"another subject", clean(a), true},
		{"no subject", `{"ok":true}`, true},
		{"not an answer", `ok`, true},
		{"an answer of another type", strings.Replace(clean(b), `false,`, `"yes",`, 1), true},
		{"it hangs up", "", false},
	} {
		sock, asked := fakeAuditd(t, func(sub string) string {
			if sub == b {
				return x.b
			}
			return clean(sub)
		})
		want := `{"agents":[` + row(1, "a", true) + "," + row(2, "b", x.name == "good") + "," + row(3, "c", x.c) + `],"ok":true}`
		if got := agentList(withAgents(t, sock, "a", "b", "c")); got != want {
			t.Errorf("%s: %s\nwant %s", x.name, got, want)
		}
		if n := asked(); len(n) != 1 || x.c && !slices.Equal(n[0], []string{a, b, c}) {
			t.Errorf("%s: rootd's connections asked %q", x.name, n)
		}
	}
	want := `{"agents":[` + row(1, "a", false) + `],"ok":true}`
	if got := agentList(withAgents(t, auditSock(t), "a")); got != want {
		t.Errorf("no auditd: %s\nwant %s", got, want)
	}
	if got := agentList(withAgents(t, auditSock(t))); got != `{"agents":[],"ok":true}` {
		t.Errorf("no agent: %s", got)
	}
}

// #951: an auditd that never answers, or answers each question late, holds agent.list up for one deadline, not for one an agent,
// and no row that it left open reads clean. The call lasts as long as the deadline, so it is the deadline that ended it.
func TestTaintHungAuditd(t *testing.T) {
	lower(t, &subjectsWait, boxSubjects)
	stop := make(chan struct{})
	t.Cleanup(func() { close(stop) })
	var names []string
	for i := range 50 {
		names = append(names, fmt.Sprintf("a%d", i))
	}
	for _, x := range []struct {
		name    string
		answer  func(subject string) string
		unknown int // at least so many rows, by the answers that can come in time
	}{
		{"never", func(string) string { <-stop; return "" }, 50},
		{"late", func(sub string) string {
			time.Sleep(boxSubjects * 2 / 5)
			return `{"ok":true,"subject":{"subject":"` + sub + `","tainted":false,"epoch":4}}`
		}, 48},
	} {
		t.Run(x.name, func(t *testing.T) {
			t.Parallel()
			sock, asked := fakeAuditd(t, x.answer)
			s := withAgents(t, sock, names...)
			t0 := time.Now()
			got := agentList(s)
			if d := time.Since(t0); d < boxSubjects || d > 5*boxSubjects { // a deadline for each question makes it a minute
				t.Errorf("agent.list took %v, and the deadline is %v", d, boxSubjects)
			}
			if n := strings.Count(got, `"active":true,"taint":{"state":"unknown"}}`); n < x.unknown {
				t.Errorf("%d of 50 rows are unknown, want %d: %s", n, x.unknown, got)
			}
			if n := asked(); len(n) != 1 {
				t.Errorf("rootd's connections asked %q", n)
			}
		})
	}
}

// #951: agentbox status has a line for each active agent: since when its workspace is tainted, from what in a person's words,
// and the command of the review. A source can hold any text, so nothing in it reaches the terminal as a control or starts a
// line of its own. A box with no agent has no such section. #959: once that was over 7 days ago, a second line asks for a clear.
func TestTaintStatus(t *testing.T) {
	const task, msg = "task_01JD000000000000000000000Z", "msg_01JD000000000000000000000Z"
	answers := map[string]string{"clean": `"tainted":false,"epoch":2`, "down": ""}
	want := map[string]string{"clean": "clean", "down": "unknown: auditd doesn't answer"}
	names := []string{"clean"}
	for i, x := range [][2]string{ // a source, and its words
		{"proxy:registry.npmjs.org:443", "registry.npmjs.org:443"},
		{"bus:codex:" + task, "a bus task of codex (" + task + ")"},
		{"bus:codex:" + msg, "a message of codex (" + msg + ")"},
		{"origin:daemon", "origin:daemon"},
		{"bus:codex:x", "bus:codex:x"},
		{"bus:codex:" + task + ":x", "bus:codex:" + task + ":x"},
		{"writer:task:" + task, "writer:task:" + task},
		{"proxy:x\x1b]0;hi\a\nclean: clean", `x\u{001B}]0;hi\u{0007}\u{000A}clean: clean`},
		{"bus:\u202e:" + task, `a bus task of \u{202E} (` + task + ")"},
	} {
		n := fmt.Sprintf("a%d", i)
		names = append(names, n)
		src, _ := json.Marshal(x[0])
		answers[n] = `"tainted":true,"epoch":7,"source":` + string(src) + `,"since":1798099200000`
		want[n] = "tainted since 2026-12-24T08:00:00Z, source " + x[1] + "; review: agentbox taint review " + n
	}
	names = append(names, "week")
	answers["week"] = `"tainted":true,"epoch":7,"source":"proxy:x:443","since":1798099080000` // 2 minutes before the others
	want["week"] = "tainted since 2026-12-24T07:58:00Z, source x:443; review: agentbox taint review week\n" +
		"    clear once a week: agentbox taint review week; the next Go task then starts with an empty cache"
	sock, asked := fakeAuditd(t, func(sub string) string {
		name, _, _ := strings.Cut(strings.TrimPrefix(sub, "workspace:"), "#")
		if answers[name] == "" {
			return ""
		}
		return `{"ok":true,"subject":{"subject":"` + sub + `",` + answers[name] + `}}`
	})
	s := withAgents(t, sock, append(names, "gone", "down")...)
	if _, err := accounts.Retire(s.db, "gone", time.Now(), nil); err != nil {
		t.Fatal(err)
	}
	s.now = func() time.Time { return time.Date(2026, 12, 31, 7, 59, 0, 0, time.UTC) }
	taints := func(s *server) map[string]string { rows, _, err := s.activeRows(""); return s.taintStatus(rows, err) }
	got := taints(s)
	for n, w := range want {
		if got[n] != w {
			t.Errorf("%s: %q\nwant %q", n, got[n], w)
		}
	}
	if n := asked(); len(got) != len(want) || len(n) != 1 || strings.Contains(fmt.Sprint(n), "gone") {
		t.Errorf("status has %d lines, want %d; rootd asked %q", len(got), len(want), n)
	}
	none := withAgents(t, sock)
	if st := taints(none); st != nil || len(asked()) != 1 {
		t.Errorf("a box with no agent has the section %v, and rootd asked %q", st, asked())
	}
	s.db.Close()
	if st := taints(s); len(st) != 1 || st["error"] == "" {
		t.Errorf("a rootd.db that can't be read: %v", st)
	}
}
