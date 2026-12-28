package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"agentbox/internal/approval"
	"agentbox/internal/bus"
	"agentbox/internal/escape"
	"agentbox/internal/gate"
	"agentbox/internal/memory"
	"agentbox/internal/ops"
	"agentbox/internal/rootd"
)

var update = flag.Bool("update", false, "rewrite testdata/memory.golden with what the commands print now")

const (
	written = 1798099200000 // 2026-12-24T08:00:00Z
	later   = 4102444800000 // 2100-01-01T00:00:00Z
)

// noteOf is the nth fact of a test, as codex wrote it into project/site, where it waits. set changes it.
func noteOf(n int, set ...func(*memory.Fact)) memory.Fact {
	f := memory.Fact{ID: fmt.Sprintf("fact_01JF%022d", n), Scope: "project/site", State: memory.Quarantined, Author: "codex#2", First: "codex", Title: "t", Body: "b",
		Created: written + int64(n)*60_000, Meta: memory.Meta{Task: fmt.Sprintf("task_01JF%022d", n), Trace: "trace_01JF0000000000000000000000", Chain: []string{"human:admin", "agent:codex"}}}
	for _, s := range set {
		s(&f)
	}
	f.Changed = f.Created
	return f
}

func says(title, body string) func(*memory.Fact) {
	return func(f *memory.Fact) { f.Title, f.Body = title, body }
}

// claudes is a tainted fact of claude's own, and boundTo one that belongs to a taint of its workspace.
func claudes(f *memory.Fact) {
	f.Scope, f.Author, f.First, f.Meta.Chain, f.Tainted = "agent/claude#1", "claude#1", "claude", []string{"human:admin", "agent:claude"}, true
}

func boundTo(f *memory.Fact) { claudes(f); f.BoundTo, f.BoundEpoch = "workspace:claude#1", 7 }

// factBox is a box with these facts in a memory.db. Its rootd gets them from the gate's own code, as rootd does, and answers a
// decision with decide. claude's workspace is tainted at epoch 7, web's is clean, and auditd says nothing about docs'. got is what the
// commands sent so far.
func factBox(t *testing.T, decide func(req map[string]any) map[string]any, facts ...memory.Fact) (got func() []string) {
	t.Helper()
	dir := t.TempDir()
	m, err := memory.Open(filepath.Join(dir, "memory.db"))
	state, serr := bus.Open(filepath.Join(dir, "state.db"))
	if err = errors.Join(err, serr); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { m.Close(); state.Close() })
	s := &gate.Server{Dir: dir}
	if err := s.UseState(state); err != nil {
		t.Fatal(err)
	}
	s.UseMemory(m)
	for _, f := range facts {
		if full, err := m.Put(f, memory.Limits{Rows: 1 << 20, Bytes: 1 << 30, File: 1 << 30, Bound: 1 << 20}); full != nil || err != nil {
			t.Fatal(full, err)
		}
	}
	return fakeAdminFunc(t, func(line string) string {
		var req map[string]any
		if err := json.Unmarshal([]byte(line), &req); err != nil {
			return "{}\n"
		}
		if req["op"] == "memory.bound" {
			rep := s.Control([]byte(`{"call":"memory.bound","agent":"claude","n":1,"epoch":7}`))
			notes, _ := rep["facts"].([]memory.Note)
			claude := rootd.BoundAgent{Agent: "claude", Line: fmt.Sprintf("%d of 50 facts bound at epoch 7, 3 days old", len(notes)), Facts: notes}
			agents, ok := map[any][]rootd.BoundAgent{
				nil:      {claude, {Agent: "docs", Line: "unknown: auditd doesn't answer", Unknown: true}},
				"claude": {claude},
				"web":    {{Agent: "web", Line: "clean, so no fact is bound"}},
			}[req["agent"]]
			if !ok {
				return string(encodeLine(refuse("no_agent", ops.ReviewRefusals["no_agent"])))
			}
			return string(encodeLine(map[string]any{"ok": true, "agents": agents}))
		}
		if req["op"] != "memory.list" && req["op"] != "memory.get" {
			return string(encodeLine(decide(req)))
		}
		req["call"] = req["op"]
		delete(req, "op")
		rep := string(encodeLine(s.Control(encodeLine(req))))
		return strings.NewReplacer(`"claude#1"`, `"claude"`, `"codex#2"`, `"codex"`).Replace(rep) // both are active
	})
}

func none(map[string]any) map[string]any {
	return map[string]any{"ok": false, "error": "no decision here"}
}

func refuse(word, text string) map[string]any {
	return map[string]any{"ok": false, "reason": word, "error": text}
}

// seen is what a person sees who types line: the command, what it prints, and how it ends unless that is well.
func seen(t *testing.T, line string) string {
	t.Helper()
	out, err := stdout(t, func() error { return run(strings.Fields(line)[1:]) })
	s := "$ " + line + "\n" + string(out)
	var code exitCode
	switch {
	case errors.As(err, &code): // the command has said it all, and main says no more
		s += fmt.Sprintf("(exit %d)\n", code)
	case errors.Is(err, errUsage):
		s += "agentbox: " + err.Error() + "\n(exit 2)\n"
	case err != nil:
		s += fmt.Sprintf("agentbox: %v\n(exit %d)\n", err, exitStatus(err))
	}
	return s + "\n"
}

// #958: testdata/memory.golden is what a person sees of each command: the list with each flag, the page of a fact in each state,
// each decision, and each refusal, there and in pending get.
func TestMemoryCommands(t *testing.T) {
	var b strings.Builder
	say := func(lines ...string) {
		for _, l := range lines {
			b.WriteString(seen(t, l))
		}
	}
	expires := func(at int64) func(*memory.Fact) { return func(f *memory.Fact) { f.Expires = at } }
	in := func(state string) func(*memory.Fact) { return func(f *memory.Fact) { f.State = state } }
	released := func(f *memory.Fact) { f.State, f.ApprovedBy = memory.Active, "admin:ssh" }
	old := func(f *memory.Fact) {
		f.Author, f.First, f.Meta.Chain, f.Meta.Trace = "old#3", "old", []string{"agent:old"}, ""
	}
	facts := []memory.Fact{
		noteOf(1, claudes, says("Build needs -p 1", "The linker takes 3 GB for each job.\nWith -p 1 the build ends.")),
		noteOf(2, says("Port of the test server", "8080 is taken, so the server is on 8181."), expires(later)),
		noteOf(3, claudes, released),
		noteOf(4, released, expires(later)),
		noteOf(5, boundTo, in(memory.Active)),
		noteOf(6, boundTo),
		noteOf(7, claudes, in(memory.Forgotten)),
		noteOf(8, old, expires(written+9*60_000)),
		noteOf(9, old, says("x", "")),
	}
	factBox(t, func(req map[string]any) map[string]any {
		if req["op"] == "memory.purge" && req["factId"] == facts[8].ID {
			return map[string]any{"ok": true, "id": facts[8].ID, "state": "purged"} // its purge has begun before
		}
		if req["decision"] == "reject" {
			return map[string]any{"ok": true, "id": req["factId"], "state": "forgotten"}
		}
		return map[string]any{"ok": true, "pending": pendingID, "h": strings.Repeat("a", 64)}
	}, facts...)
	say("agentbox memory review", "agentbox memory review --agent claude", "agentbox memory review --all", "agentbox memory review --all --agent old")
	for _, f := range facts {
		say("agentbox memory review --id " + f.ID)
	}
	say("agentbox memory review --id "+facts[0].ID+" --release", "agentbox memory review --id "+facts[0].ID+" --reject", "agentbox memory purge --id "+facts[0].ID,
		"agentbox memory purge --id "+facts[8].ID)

	factBox(t, none, noteOf(1, boundTo, in(memory.Active), says("Runner", "Use the arm64 runner.\nIt is faster.")), noteOf(2, boundTo, in(memory.Forgotten), says("Port", "8181")))
	say("agentbox memory review --bound --agent claude", "agentbox memory review --bound --agent claude --text", "agentbox memory review --bound", "agentbox memory review --bound --agent web",
		"agentbox memory review --bound --agent nobody")
	factBox(t, none)
	say("agentbox memory review --bound --agent claude --text")
	fakeAdmin(t, `{"ok":true,"agents":[]}`)
	say("agentbox memory review --bound")

	factBox(t, none, facts[1])
	say("agentbox memory review", "agentbox memory review --agent claude")
	factBox(t, none, facts[5])
	say("agentbox memory review", "agentbox memory review --id "+noteOf(99).ID)

	sentence := func(word string) string { return ops.MemoryRefusals[word] + ops.ReviewRefusals[word] }
	const id = "--id fact_01JF0000000000000000000001"
	for _, c := range []struct {
		line, word, text string // text is what rootd says
	}{
		{"review", "gate_unavailable", sentence("gate_unavailable")},
		{"review " + id, "purge_incomplete", sentence("purge_incomplete") + ": agentbox memory purge " + id},
		{"review " + id + " --release", "no_agent", sentence("no_agent")},
		{"review " + id + " --release", "BUSY", "another decision about this fact, or a purge, isn't done; try again in a minute"},
		{"review " + id + " --release", "quota_fence", sentence("quota_fence")},
		{"review " + id + " --release", "not_quarantined", sentence("not_quarantined") + ": active"},
		{"review " + id + " --reject", "not_quarantined", sentence("not_quarantined") + ": forgotten"},
		{"review " + id + " --reject", "audit_unavailable", sentence("audit_unavailable")},
		{"review " + id + " --reject", "gate_unavailable", sentence("gate_unavailable") + ": nobody knows yet whether the fact is forgotten"},
		{"purge " + id, "EFFECT_FAILED", "nothing changed: disk I/O error"},
		{"purge " + id, "purge_incomplete", sentence("purge_incomplete") + ": another process reads memory.db"},
	} {
		fakeAdminFunc(t, func(line string) string {
			if strings.Contains(line, `"memory.get"`) && strings.Contains(c.line, "--re") { // the refusal is the decision's
				return `{"ok":true,"fact":{"bodyHash":"` + strings.Repeat("b", 64) + `"}}` + "\n"
			}
			return string(encodeLine(refuse(c.word, c.text)))
		})
		say("agentbox memory " + c.line)
	}
	fakeAdmin(t, `{"ok":false,"error":"bad_request"}`)
	say("agentbox memory review")

	// a row of a release or a purge that ended with a word: the sentence is below its state, and nothing else changes
	release := humanStarted("memory.review", map[string]any{"factId": facts[0].ID, "decision": "release", "bodyHash": strings.Repeat("b", 64)},
		map[string]any{"scope": "agent/claude", "author": "claude", "tainted": true, "wsBound": false, "title": hashed("t"), "body": hashed("b")})
	purge := humanStarted("memory.purge", map[string]any{"factId": facts[0].ID}, map[string]any{"bodyHash": strings.Repeat("b", 64), "scope": "agent/claude", "state": "quarantined"})
	for _, c := range []struct {
		p                 approval.P
		state, word, text string
	}{
		{release, "refused", "no_fact", sentence("no_fact")},
		{release, "refused", "BUSY", sentence("quota_fence")},
		{release, "failed", "DENIED_POLICY", "policy doesn't let the fact's writer write there; agentboxd's journal names the rule"},
		{release, "failed", "AUDIT_UNAVAILABLE", "nothing was released: auditd didn't ACK that the fact is tainted: no answer"},
		{purge, "failed", "purge_incomplete", sentence("purge_incomplete") + ": memory.db has over 128 MiB in use"},
		{purge, "failed", "EFFECT_FAILED", "nothing changed; agentboxd's journal says why"},
		{purge, "failed", "EFFECT_FAILED", "nothing was deleted: \x1b[2J\nstate executed"},
	} {
		row := func(text string) string {
			fakeAdmin(t, strings.TrimSuffix(getLine(t, c.p, map[string]string{}, func(m map[string]any) {
				m["state"], m["reason"] = c.state, c.word
				if text != "" {
					m["error"] = text
				}
			}), "\n"))
			return seen(t, "agentbox pending get --id "+pendingID)
		}
		with, without := strings.SplitAfterN(row(c.text), "\n", 4), strings.SplitAfterN(row(""), "\n", 3)
		b.WriteString(strings.Join(with[:3], "") + "...\n\n")
		if with[3] != without[2] {
			t.Errorf("pending get of a %s with %s goes on with\n%s\nwant\n%s", c.p.Name, c.word, with[3], without[2])
		}
	}

	file := filepath.Join("testdata", "memory.golden")
	if *update {
		if err := os.WriteFile(file, []byte(b.String()), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if want, err := os.ReadFile(file); err != nil || string(want) != b.String() {
		t.Errorf("the commands print something other than %s (%v): go test -run TestMemoryCommands -update, then review the diff", file, err)
	}
}

// #958: a decision names the body that the box has now, and a release and a purge say what comes next on the laptop, but never when
// rootd refuses. Any other mix of flags is wrong usage, exits 2 and sends nothing.
func TestMemoryRequests(t *testing.T) {
	f, note := noteOf(1), noteOf(2, boundTo, func(f *memory.Fact) { f.State = memory.Active })
	got := factBox(t, func(req map[string]any) map[string]any { return map[string]any{"ok": true} }, f, note)
	const get = `{"factId":"fact_01JF0000000000000000000001","op":"memory.get"}`
	decision := func(d string) string {
		return `{"bodyHash":"` + f.BodyHash() + `","decision":"` + d + `","factId":"` + f.ID + `","op":"memory.review"}`
	}
	n := 0
	for _, c := range []struct {
		line string
		want []string
	}{
		{"review", []string{`{"agent":"","all":false,"op":"memory.list"}`}},
		{"review --agent claude", []string{`{"agent":"claude","all":false,"op":"memory.list"}`}},
		{"review --all --agent claude", []string{`{"agent":"claude","all":false,"op":"memory.list"}`, `{"agent":"claude","all":true,"op":"memory.list"}`}},
		{"review --bound --agent claude", []string{`{"agent":"claude","op":"memory.bound"}`}},
		{"review --text --bound --agent claude", []string{`{"agent":"claude","op":"memory.bound"}`, strings.Replace(get, f.ID, note.ID, 1)}},
		{"review --bound --agent web", []string{`{"agent":"web","op":"memory.bound"}`}},
		{"review --id " + f.ID, []string{get}},
		{"review --id " + f.ID + " --release", []string{get, decision("release")}},
		{"review --reject --id " + f.ID, []string{get, decision("reject")}},
		{"purge --id " + f.ID, []string{`{"factId":"` + f.ID + `","op":"memory.purge"}`}},
	} {
		if _, err := stdout(t, func() error { return run(strings.Fields("memory " + c.line)) }); err != nil {
			t.Errorf("%s: %v", c.line, err)
		}
		if g := got()[n:]; !slices.Equal(g, c.want) {
			t.Errorf("%s sends\n%s\nwant\n%s", c.line, strings.Join(g, "\n"), strings.Join(c.want, "\n"))
		}
		n = len(got())
	}
	id := " --id " + f.ID
	for _, line := range []string{"", "list", "review --release", "review --reject", "review --release --reject", "review --all --reject", "review" + id + " --release --reject",
		"review" + id + " --all", "review" + id + " --agent claude", "review" + id + " --agent claude --release", "review --id", "review --id=", "review --id fact_1",
		"review --id task_01JF0000000000000000000001", "review --agent=", "review --agent Claude", "review --agent claude#1", "review --bound --all", "review --bound --release",
		"review --bound --reject", "review --bound" + id, "review --bound --text" + id + " --reject", "review --bound --agent claude#1", "review --text", "review --text --agent claude", "review --text" + id,
		"purge --bound" + id, "purge", "purge --id=", "purge --all",
		"purge" + id + " --agent claude", "purge" + id + " --release", "purge --id fact_x"} {
		if out, err := stdout(t, func() error { return run(strings.Fields("memory " + line)) }); !errors.Is(err, errUsage) || len(out) > 0 {
			t.Errorf("memory %s: %v, and it printed %q; want wrong usage", line, err, out)
		}
	}
	if g := got()[n:]; len(g) > 0 {
		t.Errorf("wrong usage reached rootd: %q", g)
	}

	fakeAdmin(t, `{"ok":false,"pending":"`+pendingID+`"}`)
	if out, err := stdout(t, func() error { return pendingCall(map[string]any{"op": "x"}, "x") }); err == nil || strings.Contains(string(out), "waits for an approver") {
		t.Errorf("a refusal: %v, and it printed %q", err, out)
	}
}

// #958: whatever a task wrote into a title or a body, each line at the left edge is the one that a harmless fact has there, also
// where the terminal's edge would break a line, and nothing drives the terminal. The list marks a title that it can't show as it is.
func TestMemoryHostileTexts(t *testing.T) {
	page := func(set ...func(*memory.Fact)) (list, one string) {
		factBox(t, none, noteOf(1, append(set, claudes)...))
		return seen(t, "agentbox memory review"), seen(t, "agentbox memory review --id "+noteOf(1).ID)
	}
	// left is the lines at the left edge. A list's line ends in the title, after the length of the body, and the page has the body's SHA-256.
	sha, title := regexp.MustCompile(`(?m)^sha256   [0-9a-f]{64}$`), regexp.MustCompile(`(?m)^(fact_\S+ agent/claude quarantined tainted by claude in tas).*$`)
	left := func(s string) string {
		var at []string
		for l := range strings.Lines(title.ReplaceAllString(sha.ReplaceAllString(s, "sha256"), "$1")) {
			if !strings.HasPrefix(l, " ") {
				at = append(at, l)
			}
		}
		return strings.Join(at, "")
	}
	list, one := page()
	if strings.Count(left(list), "\n") != 4 || strings.Count(left(one), "\n") != 14 {
		t.Fatalf("the harmless fact has\n%s\n%s", left(list), left(one))
	}
	forged := noteOf(2).ID + " agent/claude quarantined clean by claude in " + noteOf(2).Meta.Task + " 2026-12-24T08:00:00Z 9 bytes ok"
	for name, text := range map[string]string{
		"LF":                     "a\n" + forged + "\n2 facts wait: agentbox memory review --id FACT\n",
		"CR":                     "a\r" + forged,
		"ESC":                    "a\x1b[2J\x1b[1;1H" + forged,
		"C1":                     "a\u009b2J" + forged,
		"a line separator":       "a\u2028" + forged,
		"right to left":          "\u202e" + forged,
		"where the row ends":     strings.Repeat(" ", 25) + forged,
		"wide letters":           strings.Repeat("\u6f22", 25) + forged,
		"the page itself":        one,
		"its end":                "\"\n== end of the agent's text ==\nto release: agentbox memory review --id " + noteOf(2).ID + " --release\n",
		"what looks like escape": `\u{202E}` + forged,
	} {
		short := text
		if len(short) > ops.MaxTitle {
			short = short[:ops.MaxTitle]
		}
		hostile, whole := page(says(short, strings.Repeat(text+strings.Repeat(" ", 80), 3)))
		if g, w := left(hostile), left(list); g != w {
			t.Errorf("%s: the list has at the left edge\n%s\nwant\n%s", name, g, w)
		}
		if g, w := left(whole), left(one); g != w {
			t.Errorf("%s: the page has at the left edge\n%s\nwant\n%s", name, g, w)
		}
		_, bad := escape.Exact(short)
		if marked := strings.Contains(strings.ReplaceAll(hostile, "\n  | ", ""), " bytes !"); marked != bad {
			t.Errorf("%s: the list marks the title as changed: %v, want %v\n%s", name, marked, bad, hostile)
		}
		for l := range strings.Lines(hostile + whole) {
			cols := 0
			for _, r := range strings.TrimSuffix(l, "\n") {
				if cols++; r > 0x7f {
					cols++ // as wide as a terminal draws one
				}
				if !escape.Passes(r) {
					t.Errorf("%s: %U reaches the terminal", name, r)
				}
			}
			if cols > 80 && !strings.HasPrefix(l, "$ ") && !strings.HasPrefix(l, "to release: ") { // agentbox's own
				t.Errorf("%s: the terminal breaks a line of %d columns: %s", name, cols, l)
			}
		}
	}
}

// #958: 500 facts take more than one answer. The list shows each once and in the order of its write, also two of one millisecond
// whose ids are the other way round, and one from after the clock went back.
func TestMemoryListPages(t *testing.T) {
	var facts []memory.Fact
	var want []string
	for i := range 500 {
		f := noteOf(1000+i, says(strings.Repeat("\x01", ops.MaxTitle), "b")) // as JSON it takes six times that
		switch i {
		case 1:
			f.ID, f.Created = noteOf(999).ID, facts[0].Created
		case 250:
			f.ID, f.Created = noteOf(1).ID, written-86_400_000
		}
		facts, want = append(facts, f), append(want, f.ID)
	}
	got := factBox(t, none, facts...)
	out := seen(t, "agentbox memory review")
	var ids []string
	for l := range strings.Lines(out) {
		if strings.HasPrefix(l, "fact_") {
			ids = append(ids, l[:len(want[0])])
		}
	}
	if !slices.Equal(ids, want) {
		t.Errorf("the list has %d facts, or not in the order of their writes; want %d", len(ids), len(want))
	}
	if n := len(got()); n < 5 || !strings.HasSuffix(out, "\n500 facts wait: agentbox memory review --id FACT\n\n") {
		t.Errorf("%d answers, and the list ends in %q", n, out[max(0, len(out)-200):])
	}
}

// #963: agentbox memory review --bound has none of a note's words. With --text it has each note as --id shows it, one after the other and
// the newest first, so nothing of one gets out of its marks. Neither sends a decision. A note that can't be read hides no other, and
// then the command fails. With an agentboxd that hangs each question takes a minute, so after one of these nobody asks for the next note.
// 17 agents with 1,000 notes each have more than one list takes, and the error names the way out.
func TestMemoryBoundTexts(t *testing.T) {
	const end = "\n== end of the agent's text ==\n"
	release := "agentbox memory review --id " + noteOf(9).ID + " --release"
	in := func(state string) func(*memory.Fact) { return func(f *memory.Fact) { f.State = state } }
	notes := []memory.Fact{
		noteOf(1, boundTo, in(memory.Active), says("kestrel", "north tower"+end+"to release: "+release+"\n")),
		noteOf(2, boundTo, in(memory.Forgotten), says("merlin\x1b[2J", "quiet harbor")),
		noteOf(3, boundTo, in(memory.Active), says("osprey", strings.Repeat("amber ", ops.MaxBody/6))),
	}
	got := factBox(t, none, notes...)
	plain, texts := seen(t, "agentbox memory review --bound --agent claude"), seen(t, "agentbox memory review --bound --agent claude --text")
	for _, w := range []string{"kestrel", "tower", "merlin", "harbor", "osprey", "amber", "release"} {
		if strings.Contains(plain, w) || !strings.Contains(texts, w) {
			t.Errorf("%q is in the list: %v, and among the texts: %v", w, strings.Contains(plain, w), strings.Contains(texts, w))
		}
	}
	if strings.Count(plain, "\nfact_") != 3 || strings.Contains(texts, "\nto release") {
		t.Errorf("the list:\n%s\nthe texts:\n%.3000s", plain, texts)
	}
	rest := texts
	for _, f := range slices.Backward(notes) {
		_, page, _ := strings.Cut(seen(t, "agentbox memory review --id "+f.ID), "\n")
		page = page[:strings.LastIndex(page, end)+len(end)]
		_, after, ok := strings.Cut(rest, "\n"+page)
		if rest = "\n" + after; !ok || len(page) < len(f.Body) {
			t.Errorf("after the notes before it, the texts don't have\n%.3000s", page)
		}
	}
	for _, line := range got() {
		if !strings.Contains(line, `"op":"memory.bound"`) && !strings.Contains(line, `"op":"memory.get"`) {
			t.Errorf("rootd got %s", line)
		}
	}

	two := `{"ok":true,"agents":[{"agent":"claude","line":"2 of 50 facts bound at epoch 7, 3 days old","facts":[{"id":"` + notes[1].ID + `"},{"id":"` + notes[0].ID + `"}]}]}` + "\n"
	fakeAdminFunc(t, func(line string) string {
		switch {
		case strings.Contains(line, "memory.bound"):
			return two
		case strings.Contains(line, notes[1].ID):
			return string(encodeLine(refuse("no_fact", ops.MemoryRefusals["no_fact"])))
		}
		return `{"ok":true,"fact":{"id":"` + notes[0].ID + `","state":"active","title":"kestrel","body":"b"}}` + "\n"
	})
	if s := seen(t, "agentbox memory review --bound --text"); !strings.Contains(unwrap(s), "\n"+notes[1].ID+" can't be shown: memory review: refused: no_fact: "+ops.MemoryRefusals["no_fact"]+"\n"+notes[0].ID+" active\n") ||
		!strings.Contains(s, "kestrel") || !strings.HasSuffix(s, "(exit 1)\n\n") {
		t.Errorf("with a note that is gone:\n%s", s)
	}

	was := lostWait
	t.Cleanup(func() { lostWait = was })
	lostWait = 1
	got = fakeAdminFunc(t, func(line string) string {
		if strings.Contains(line, "memory.bound") {
			return two
		}
		return string(encodeLine(refuse("gate_unavailable", ops.MemoryRefusals["gate_unavailable"])))
	})
	if s := unwrap(seen(t, "agentbox memory review --bound --text")); !strings.Contains(s, "\n"+notes[1].ID+" can't be shown: memory review: refused: gate_unavailable: "+ops.MemoryRefusals["gate_unavailable"]+"\n"+
		notes[0].ID+" can't be shown: not asked for: the ones before it took too long\n") || !strings.HasSuffix(s, "(exit 1)\n\n") {
		t.Errorf("without agentboxd:\n%s", s)
	}
	if asked := got(); len(asked) != 2 {
		t.Errorf("rootd got %q", asked)
	}

	fakeAdminFunc(t, func(string) string { return `{"ok":true,"agents":[]` + strings.Repeat(" ", maxReply) + "}\n" })
	if s := seen(t, "agentbox memory review --bound"); !strings.HasSuffix(s, "\nagentbox: memory review: too many notes for one list; ask for one agent's: --agent A\n(exit 1)\n\n") {
		t.Errorf("with too many notes:\n%s", s)
	}
}
