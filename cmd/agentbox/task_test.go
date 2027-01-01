package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"agentbox/internal/ops"
	"agentbox/internal/ptytest"
	"agentbox/internal/rootd"
	"agentbox/internal/taskrun"
)

// #122: the help of task new names each agent CLI that has a floor, and no other: agentboxd starts no task of one that
// has none.
func TestTaskNewCLIs(t *testing.T) {
	if want := " task new --agent A [--cli " + strings.Join(slices.Sorted(maps.Keys(taskrun.CLIFloors)), "|") + "] "; !strings.Contains(usage, want) {
		t.Errorf("the help has no %q", want)
	}
}

// #1131: on a terminal task new says that it waits for the task and how to end it. It names the command that reads the answer, on
// stderr: stdout stays rootd's reply alone, for a script. A refused start names none.
func TestTaskNewSaysNext(t *testing.T) {
	const id = "task_01JF0000000000000000000005"
	const next = "The task runs. Once it has ended, this prints its answer: agentbox task result --task " + id + "\n"
	reply := `{"ok":true,"request":"req_01JF0000000000000000000006","task":"` + id + `"}` + "\n"
	refused := `{"ok":false,"reason":"task_image_pending","task":"` + id + `"}` + "\n"
	stdin, stderr := os.Stdin, os.Stderr
	defer func() { os.Stdin, os.Stderr = stdin, stderr }()
	for _, c := range []struct {
		answer string
		tty    bool
		want   string // on stderr
	}{{reply, false, next}, {reply, true, "Type what the agent should do. Then press Enter and Ctrl-D.\nFix the tests\n" + next}, {refused, false, ""}} {
		got := fakeAdminBytes(t, []byte(c.answer))
		var shown func() string
		if c.tty {
			m, s := ptytest.Open(t, 24, 100)
			defer time.AfterFunc(30*time.Second, func() { m.Close() }).Stop() // a hangup ends a read that waits for more
			screen := make(chan string)
			go func() { b, _ := io.ReadAll(m); screen <- string(b) }() // until the slave closes
			os.Stdin, os.Stderr = s, s
			shown = func() string { s.Close(); return strings.ReplaceAll(<-screen, "\r\n", "\n") }
			go func() { // once the question stands there, as a person would
				time.Sleep(300 * time.Millisecond)
				m.WriteString("Fix the tests\r\x04")
			}()
		} else {
			r, w, err := os.Pipe()
			if err != nil {
				t.Fatal(err)
			}
			w.WriteString("Fix the tests\n")
			w.Close()
			os.Stdin = r
			p := stderrTo(t)
			shown = func() string { b, _ := os.ReadFile(p); return string(b) }
		}
		out, err := stdout(t, func() error { return run([]string{"task", "new", "--agent", "claude"}) })
		if err := (err != nil) != (c.answer == refused); err || string(out) != c.answer {
			t.Errorf("tty %v: printed %q, want %q", c.tty, out, c.answer)
		}
		if s := shown(); s != c.want {
			t.Errorf("tty %v: stderr %q, want %q", c.tty, s, c.want)
		}
		if l := got(); len(l) != 1 || !strings.Contains(l[0], `"prompt":"Fix the tests\n"`) {
			t.Errorf("tty %v: rootd got %q", c.tty, l)
		}
	}
}

// #1131: secret set names the command that lets the value's service reach its host, if that is still missing.
func TestSecretSetSaysNext(t *testing.T) {
	stdin := os.Stdin
	defer func() { os.Stdin = stdin }()
	for answer, want := range map[string]string{
		`{"ok":true,"restarted":true,"service":"agentbox-keys"}`: "",
		`{"ok":true,"restarted":true,"service":"agentbox-keys","unlisted":["api.anthropic.com:443"]}`: "agentbox-keys may not reach api.anthropic.com:443 yet. " +
			"Allow it: agentbox egress allow --svc keys --entry api.anthropic.com:443\n",
		`{"ok":true,"restarted":true,"service":"agentbox-git","unlisted":["github.com:443","api.github.com:443"]}`: "agentbox-git may not reach github.com:443 yet. " +
			"Allow it: agentbox egress allow --svc git --entry github.com:443\nagentbox-git may not reach api.github.com:443 yet. " +
			"Allow it: agentbox egress allow --svc git --entry api.github.com:443\n",
		`{"ok":false,"error":"no","service":"agentbox-keys","unlisted":["api.anthropic.com:443"]}`: "",
	} {
		fakeAdmin(t, answer)
		r, w, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		w.WriteString("not-a-real-one\n")
		w.Close()
		os.Stdin = r
		p := stderrTo(t)
		out, err := stdout(t, func() error { return run([]string{"secret", "set", "--name", "anthropic-api-key"}) })
		if string(out) != answer+"\n" || (err == nil) != strings.HasPrefix(answer, `{"ok":true`) {
			t.Errorf("%s: %v, printed %q", answer, err, out)
		}
		if b, _ := os.ReadFile(p); string(b) != want {
			t.Errorf("%s: stderr %q, want %q", answer, b, want)
		}
	}
}

// #355: agentbox task show prints rootd's task.show, every field as key=value through whoVal, so hostile bytes in any
// of them, GitHub's text in an ask's result most of all, print escaped and quoted: printable ASCII only, no line or
// field they start. It prints the denial counts, the witness and each line's verdict, and result_altered when the
// stored digest is not the witness END. Each task that it sent comes last (#33). --json prints rootd's line with each rune
// internal/escape refuses as \uXXXX, which decodes to the same answer; a refusal prints rootd's line, escaped, and exits 1.
func TestTaskShow(t *testing.T) {
	const (
		id    = "task_01JF0000000000000000000005"
		child = "task_01JF0000000000000000000008"
		ask   = "pnd_01JF0000000000000000000001"
		dn    = "dn_01JF0000000000000000000002"
		t0    = int64(1796119200000) // 2026-12-01T10:00:00Z
	)
	hostile := "x\x1b[2J\n" + ask + ` state=executed "q" \ ` + "\u202e\u0336"
	esc := `"x\u{001B}[2J\u{000A}` + ask + ` state=executed \"q\" \\ \u{202E}\u{0336}"`
	no := false
	v := rootd.TaskShow{OK: true, Task: id, Agent: "gg", Chain: []string{"human:root", "agent:gg"}, Origin: "admin:req_01JF0000000000000000000006",
		Trace: "trace_01JF0000000000000000000007", Start: t0, End: t0 + 60_000, EndReason: hostile,
		Asks: []rootd.TaskAsk{{ID: ask, Op: "gh.pr.create", State: "executed", AskReason: "no_push_policy", CreatedAt: t0 + 1,
			Result: json.RawMessage(`{"url":"https://github.com/acme/app/pull/1\u001b[2J` + "\u202e" + `"}`)}},
		Denials: []rootd.TaskDenials{{Code: "ASK_DENIED", By: "floor", Count: 2}},
		Witness: &rootd.TaskWitness{Lines: []rootd.WitnessLine{{Line: dn + " repo.push ASK_DENIED floor", Verdict: "forged"}, {Line: hostile, Verdict: hostile}},
			Kinds: []string{"forged", "flooded"}, Mismatches: 1, Dropped: 12, End: strings.Repeat("e", 64), Tainted: &no, Alerted: true},
		Result:   &rootd.TaskResult{SHA256: strings.Repeat("f", 64), Len: 9, Altered: true},
		Reported: []ops.Reported{{ID: dn, Code: "EGRESS_NOT_ALLOWLISTED", Op: "net.allow_domain", Subject: &ops.Subject{Host: "pypi.org", Port: 443}}},
		Children: []rootd.TaskChild{{Task: child, Agent: "codex", State: "running"}, {Task: child, Agent: hostile, State: hostile}},
	}
	v.Counters.AsksBudget, v.Counters.AsksUsed, v.Counters.Trace.AsksCreated = 3, 1, 2
	want := []string{
		"task " + id + " agent=gg origin=admin:req_01JF0000000000000000000006 trace=trace_01JF0000000000000000000007 chain=human:root,agent:gg" +
			" start=2026-12-01T10:00:00.000Z end=2026-12-01T10:01:00.000Z endReason=" + esc,
		"ask " + ask + " op=gh.pr.create state=executed askReason=no_push_policy created=2026-12-01T10:00:00.001Z" +
			` result="{\"url\":\"https://github.com/acme/app/pull/1\\u001b[2J\u{202E}\"}"`, // JSON's own escape, and the rune escape refuses
		"counters asksBudget=3 asksUsed=1 asksGranted=0 asksCreated=0 quoteItems=0 quoteDeny=0 trace.quoteItems=0 trace.quoteDeny=0 trace.asksCreated=2",
		"denials code=ASK_DENIED by=floor count=2",
		"witness kinds=forged,flooded mismatches=1 bad=0 dropped=12 end=" + strings.Repeat("e", 64) + " incomplete=no tainted=no alerted=yes",
		`line forged "` + dn + ` repo.push ASK_DENIED floor"`,
		"line " + esc + " " + esc,
		"result sha256=" + strings.Repeat("f", 64) + " len=9 altered=yes",
		"result_altered",
		"reported " + dn + ` code=EGRESS_NOT_ALLOWLISTED op=net.allow_domain subject="{\"host\":\"pypi.org\",\"port\":443}"`,
		"child " + child + " agent=codex state=running",
		"child " + child + " agent=" + esc + " state=" + esc,
	}
	b, _ := json.Marshal(v)
	got := fakeAdmin(t, string(b))
	out, err := stdout(t, func() error { return run([]string{"task", "show", "--task", id}) })
	if strings.ContainsFunc(string(out), func(r rune) bool { return r != '\n' && (r < ' ' || r > '~') }) {
		t.Errorf("not printable ASCII: %q", out)
	}
	if err != nil || string(out) != strings.Join(want, "\n")+"\n" {
		t.Errorf("%v\n%s\nwant\n%s", err, out, strings.Join(want, "\n")+"\n")
	}
	if l := got(); len(l) != 1 || l[0] != `{"id":"`+id+`","op":"task.show"}` {
		t.Errorf("sent %q", l)
	}
	// an honest result: no result_altered line
	v.Result.Altered = false
	b, _ = json.Marshal(v)
	fakeAdmin(t, string(b))
	if out, err := stdout(t, func() error { return run([]string{"task", "show", "--task", id}) }); err != nil || strings.Contains(string(out), "result_altered") ||
		!strings.Contains(string(out), " altered=no\n") {
		t.Errorf("an honest result: %v\n%s", err, out)
	}
	// --json: the same answer, every rune escape refuses written \uXXXX
	fakeAdmin(t, string(b))
	out, err = stdout(t, func() error { return run([]string{"task", "show", "--task", id, "--json"}) })
	var back rootd.TaskShow
	if err != nil || strings.ContainsFunc(string(out), func(r rune) bool { return r != '\n' && (r < ' ' || r > '~') }) || json.Unmarshal(out, &back) != nil ||
		back.EndReason != hostile || back.Witness.Lines[1].Line != hostile {
		t.Errorf("--json: %v %q", err, out)
	}
	// a refusal: rootd's line, escaped, and exit 1
	fakeAdmin(t, `{"ok":false,"reason":"no_task","error":"x`+"\u001b"+`[2J"}`)
	if out, err := stdout(t, func() error { return run([]string{"task", "show", "--task", id}) }); err == nil || exitStatus(err) != 1 ||
		string(out) != `{"ok":false,"reason":"no_task","error":"x\u001b[2J"}`+"\n" {
		t.Errorf("a refusal: %v, %q", err, out)
	}
}

// #950: agentbox task result prints a line with the task's state, exit code and byte counts, a line that says who wrote the
// rest, and the text, in which only a line feed and a tab reach the terminal as they are. The first count is that of the
// text, and the second is never below it. An output that agentboxd dropped gets a line that says so, with no word that the
// task wrote it (#292). A task with no result gets one line on stderr and exit 1, and a refusal is rootd's line, as in task
// show.
//
// #33: what a task said with bus.task.update prints too, with no posted output as well, so the answer of an agent that did
// as it was told is there. Only a task that said nothing has no result. The tasks that it sent come last, and the first line
// counts them: a text can hold a line that looks like one.
//
// #1132: the first line says what the task cost, and what it cost with all that it started if rootd says that.
//
// #1137: of a failed task, a line has the newest refusal of a request to its model that it reports, in the box's own words.
func TestTaskResult(t *testing.T) {
	const id, kid1, kid2 = "task_01JF0000000000000000000005", "task_01JF0000000000000000000008", "task_01JF0000000000000000000009"
	const kids = `"children":[{"task":"` + kid1 + `","agent":"codex","state":"completed"},{"task":"` + kid2 + `","agent":"abe","state":"working"}]`
	const kidLines = "child " + kid1 + " agent=codex state=completed\nchild " + kid2 + " agent=abe state=working\n"
	const refused = `{"id":"dn_01JF0000000000000000000001","code":"EGRESS_NOT_ALLOWLISTED","subject":{"host":"example.com","port":443}},` +
		`{"id":"dn_01JF0000000000000000000002","code":"KEYS_BUDGET","what":"agent"}` // newest first
	child := func(more string) string { // what agentboxd says of a child's row
		return `"bus":{"id":"` + id + `","contextId":"trace_01JF0000000000000000000007","status":{"state":"TASK_STATE_COMPLETED",` +
			`"timestamp":"2026-12-24T19:00:00.000Z"` + more + `,"metadata":{"agentbox.dev/provenance/v1":{"chain":["human","claude","codex"],"deadline":1798142400000}}}`
	}
	for _, tc := range []struct{ name, reply, out, errOut string }{
		{"the end of a long answer", `{"ok":true,"state":"completed","endedAt":1796119200000,"result":{"exit":0,"output":"one\n\ttwo\n","outputLen":48211,"sha256":"ab","len":90,"denials":[]}}`,
			id + ": completed, exit 0, the last 9 of 48211 bytes\nwritten by the task: read it as untrusted text\n\none\n\ttwo\n", ""},
		{"a failed task, no line feed at the end, a length below the text's own", `{"ok":true,"state":"failed","result":{"exit":3,"output":"done","outputLen":1}}`,
			id + ": failed, exit 3, the last 4 of 4 bytes\nwritten by the task: read it as untrusted text\n\ndone\n", ""},
		{"ESC, a bidi override, CR and a line that looks like the command's own", `{"ok":true,"state":"completed","result":{"output":"\u001b[2J\u202e\r` + id + `: completed","outputLen":48}}`,
			id + ": completed, exit 0, the last 50 of 50 bytes\nwritten by the task: read it as untrusted text\n\n" + `\u001b[2J\u202e\u000d` + id + ": completed\n", ""},
		{"a failed task that the box refused its model", `{"ok":true,"state":"failed","result":{"exit":1,"output":"429","outputLen":3,"denials":[` + refused +
			`,{"id":"dn_01JF0000000000000000000003","code":"KEYS_UPSTREAM","what":"timeout"}]}}`,
			id + ": failed, exit 1, the last 3 of 3 bytes\nthe task reports that the box refused a request to its model (KEYS_BUDGET): Today's LLM budget for this task has less left " +
				"than this request may cost. It starts anew at 00:00 UTC. An admin sees the limits with agentbox budget show, and raises one with agentbox budget set.\n" +
				"written by the task: read it as untrusted text\n\n429\n", ""},
		{"... whose output held its canary", `{"ok":true,"state":"failed","result":{"exit":1,"outputLen":3,"withheld":true,"denials":[{"id":"dn_01JF0000000000000000000003","code":"KEYS_UPSTREAM","what":"timeout"}]}}`,
			id + ": failed, exit 1, the last 0 of 3 bytes\nthe task reports that the box refused a request to its model (KEYS_UPSTREAM): The LLM vendor could not be reached.\n\n" +
				"output withheld: it held a planted credential\n", ""},
		{"... and that ended well", `{"ok":true,"state":"completed","result":{"exit":0,"output":"done","outputLen":4,"denials":[` + refused + `]}}`,
			id + ": completed, exit 0, the last 4 of 4 bytes\nwritten by the task: read it as untrusted text\n\ndone\n", ""},
		{"... and that a person ended", `{"ok":true,"state":"canceled","result":{"exit":143,"output":"half","outputLen":4,"denials":[` + refused + `]}}`,
			id + ": canceled, exit 143, the last 4 of 4 bytes\nwritten by the task: read it as untrusted text\n\nhalf\n", ""},
		{"a failed task whose model the box didn't have, and an answer of the box's own model after that", `{"ok":true,"state":"failed","result":{"exit":1,"output":"503","outputLen":3,"denials":[` +
			`{"id":"dn_01JF0000000000000000000003","code":"KEYS_REQUEST_REJECTED","what":"dropped_field"},{"id":"dn_01JF0000000000000000000004","code":"BROKER_UNAVAILABLE","what":"gate"},` +
			`{"id":"dn_01JF0000000000000000000005","code":"BROKER_UNAVAILABLE","what":"llm"},{"id":"dn_01JF0000000000000000000006","code":"KEYS_UPSTREAM","what":"auth"}]}}`,
			id + ": failed, exit 1, the last 3 of 3 bytes\nthe task reports that the box refused a request to its model (BROKER_UNAVAILABLE): A box service is unavailable; retry after 5000 ms.\n" +
				"written by the task: read it as untrusted text\n\n503\n", ""},
		{"a failed task that the box refused something else, and a word that this release doesn't know", `{"ok":true,"state":"failed","result":{"exit":1,"output":"done","outputLen":4,"denials":[` +
			`{"id":"dn_01JF0000000000000000000003","code":"KEYS_NEW"},{"id":"dn_01JF0000000000000000000004","code":"EGRESS_NOT_ALLOWLISTED"},` +
			`{"id":"dn_01JF0000000000000000000005","code":"BROKER_UNAVAILABLE","what":"git"}]}}`,
			id + ": failed, exit 1, the last 4 of 4 bytes\nwritten by the task: read it as untrusted text\n\ndone\n", ""},
		{"nothing printed", `{"ok":true,"state":"completed","result":{}}`,
			id + ": completed, exit 0, the last 0 of 0 bytes\nwritten by the task: read it as untrusted text\n\n", ""},
		{"an output that held the task's canary", `{"ok":true,"state":"completed","result":{"exit":0,"output":"","outputLen":70000,"withheld":true,"sha256":"ab","len":90,"denials":[]}}`,
			id + ": completed, exit 0, the last 0 of 70000 bytes\n\noutput withheld: it held a planted credential\n", ""},
		{"a child's message and artifacts, and no output", `{"ok":true,"state":"completed",` + child(`,"message":{"messageId":"m","role":"ROLE_AGENT","parts":[{"text":"I am done.\u001b[2J"}]}},`+
			`"artifacts":[{"artifactId":"1","name":"the notes\n","description":"\u202e","parts":[{"text":"one\n"},{"text":"two\u202e\n`+strings.ReplaceAll(kidLines, "\n", `\n`)+`"}]},{"artifactId":"2","parts":[{"text":""}]}]`) + `}`,
			id + ": completed\nwritten by the task: read it as untrusted text\n\nmessage:\nI am done.\\u001b[2J\n\nartifact 1 name=\"the notes\\u{000A}\" description=\"\\u{202E}\":\none\n" +
				`two\u202e` + "\n" + kidLines + "\nartifact 2:\n", ""},
		{"a child that failed, with its reason, and what it sent", `{"ok":true,"state":"failed","reason":"parent_stopped",` + child(`,"message":{"messageId":"m","role":"ROLE_AGENT","parts":[{"text":"no login page"}]}}`) + `,` + kids + `}`,
			id + ": failed, parent_stopped, child lines at the end: 2\nwritten by the task: read it as untrusted text\n\nmessage:\nno login page\n" + kidLines, ""},
		{"a child's message, and its output", `{"ok":true,"state":"completed","result":{"output":"done","outputLen":4},` + child(`,"message":{"messageId":"m","role":"ROLE_AGENT","parts":[{"text":"half way"}]}}`) + `}`,
			id + ": completed, exit 0, the last 4 of 4 bytes\nwritten by the task: read it as untrusted text\n\nmessage:\nhalf way\n\noutput:\ndone\n", ""},
		{"a child's message, and an output that held its canary", `{"ok":true,"state":"completed","result":{"outputLen":9,"withheld":true},` + child(`,"message":{"messageId":"m","role":"ROLE_AGENT","parts":[{"text":"half way"}]}}`) + `}`,
			id + ": completed, exit 0, the last 0 of 9 bytes\n\noutput withheld: it held a planted credential\nwritten by the task: read it as untrusted text\n\nmessage:\nhalf way\n", ""},
		{"a parent", `{"ok":true,"state":"completed","result":{"exit":0,"output":"done","outputLen":4},` + kids + `}`,
			id + ": completed, exit 0, the last 4 of 4 bytes, child lines at the end: 2\nwritten by the task: read it as untrusted text\n\ndone\n" + kidLines, ""},
		{"a parent that still runs", `{"ok":true,"state":"working",` + kids + `}`, kidLines, id + ": no result (working)\n"},
		{"a child that said nothing", `{"ok":true,"state":"working",` + child(`}`) + `}`, "", id + ": no result (working)\n"},
		{"what it cost", `{"ok":true,"state":"completed","result":{"exit":0,"output":"done","outputLen":4},"cost":{"spent":120000000,"held":0}}`,
			id + ": completed, exit 0, the last 4 of 4 bytes, cost $0.12\nwritten by the task: read it as untrusted text\n\ndone\n", ""},
		{"what it cost with its children, and what is held for a request that runs", `{"ok":true,"state":"completed","result":{"exit":0,"output":"done","outputLen":4},"cost":{"spent":120000000,"held":30000000},"costOfAll":{"spent":1200000000,"held":40000000},` + kids + `}`,
			id + ": completed, exit 0, the last 4 of 4 bytes, cost $0.12 ($1.20 with all that it started), and $0.04 held for requests that still run, child lines at the end: 2\nwritten by the task: read it as untrusted text\n\ndone\n" + kidLines, ""},
		{"its first request still runs", `{"ok":true,"state":"working","cost":{"spent":0,"held":2560000000}}`, "", id + ": no result (working), cost $0.00, and $2.56 held for requests that still run\n"},
		{"agentbox-keys is down", `{"ok":true,"state":"completed","result":{"exit":0,"output":"done","outputLen":4},"noCost":true}`,
			id + ": completed, exit 0, the last 4 of 4 bytes, cost unknown: agentbox-keys doesn't answer\nwritten by the task: read it as untrusted text\n\ndone\n", ""},
		{"what it cost so far", `{"ok":true,"state":"working","cost":{"spent":1,"held":0}}`, "", id + ": no result (working), cost under $0.01\n"},
		{"it still runs", `{"ok":true,"state":"working"}`, "", id + ": no result (working)\n"},
		{"no result", `{"ok":true,"state":"failed","reason":"agentboxd_restart","endedAt":1796119200000}`, "", id + ": no result (failed, agentboxd_restart)\n"},
		{"no such task", `{"ok":false,"reason":"no_task"}`, `{"ok":false,"reason":"no_task"}` + "\n", ""},
	} {
		sent := fakeAdmin(t, tc.reply)
		var out []byte
		var err error
		errOut := stderr(t, func() {
			out, err = stdout(t, func() error { return run([]string{"task", "result", "--task", id}) })
		})
		if string(out) != tc.out || errOut != tc.errOut {
			t.Errorf("%s: %q, on stderr %q\nwant %q, on stderr %q", tc.name, out, errOut, tc.out, tc.errOut)
		}
		var code exitCode
		switch {
		case tc.errOut != "" && (!errors.As(err, &code) || code != 1), strings.Contains(tc.reply, `"ok":false`) && (err == nil || err.Error() != "task result: refused"):
			t.Errorf("%s: %v, want exit 1", tc.name, err)
		case tc.errOut == "" && strings.Contains(tc.reply, `"ok":true`) && err != nil:
			t.Errorf("%s: %v", tc.name, err)
		}
		if l := sent(); len(l) != 1 || l[0] != `{"id":"`+id+`","op":"task.result"}` {
			t.Errorf("%s: sent %q", tc.name, l)
		}
	}
}

// agentbox task stop says it when rootd couldn't stop a task below the one that it names (#1031).
func TestTaskStopBelow(t *testing.T) {
	for _, c := range []struct{ rep, want string }{
		{`{"ok":true,"stopped":true,"task":"T1"}`, "<nil>"},
		{`{"below":["T2: registry"],"ok":false,"reason":"child_runs","stopped":true,"task":"T1"}`, "task stop: a task below it may still run. Run the command again"},
		{`{"ok":false,"reason":"no_task"}`, "task stop: refused"},
	} {
		got := fakeAdmin(t, c.rep)
		out, err := stdout(t, func() error { return cmdTask([]string{"stop", "--task", "T1"}) })
		if fmt.Sprint(err) != c.want || string(out) != c.rep+"\n" {
			t.Errorf("rootd says %s: %v, want %s, and it prints %s", c.rep, err, c.want, out)
		}
		if l := got(); len(l) != 1 || l[0] != `{"op":"task.stop","task":"T1"}` {
			t.Errorf("it asks %q", l)
		}
	}
}
