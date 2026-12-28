package gate

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"agentbox/internal/audit"
	"agentbox/internal/ids"
	"agentbox/internal/memory"
	"agentbox/internal/ops"
	"agentbox/internal/policy"
)

// quarantinedReply is said's word for a write that waits for a person.
const quarantinedReply = "MEMORY_QUARANTINED gate"

// noBare is an owner's policy by which a tainted task leaves no note that a person would have to review.
const noBare = `@id("no-bare-notes") forbid(principal, action == Agentbox::Action::"memory.write", resource) when { context.tainted && !context.workspaceBound };`

// owner has agentboxd go by the default policies and by text, which is the owner's.
func (r *memRig) owner(t *testing.T, text string) {
	t.Helper()
	set, err := policy.Load([]byte(text))
	if err != nil {
		t.Fatal(err)
	}
	r.s.Policy.Store(set)
}

// subject is what auditd knows now of a subject.
func (l *ledger) subject(t testing.TB, subject string) audit.SubjectView {
	t.Helper()
	rep := l.Handle("rootd", 0, 1, []byte(`{"type":"taint.subject","subject":"`+subject+`"}`))
	if !rep.OK || rep.Subject == nil {
		t.Fatalf("taint.subject %s: %+v", subject, rep)
	}
	return *rep.Subject
}

// signed has auditd take the two records of what an approver signs for claude's workspace, as rootd sends them: a taint.clear, or
// a workspace.restore from a snapshot that is clean. A workspace that is tainted stays so after the second. Both end its epoch.
func (l *ledger) signed(t testing.TB, name string) {
	t.Helper()
	before, snap, op := l.subject(t, ws), ids.New(ids.Snap), ids.New(ids.Pending)
	hash := strings.Repeat("1", 64)
	rec := map[string]any{"type": "INTENT", "opId": op, "name": name, "origin": "admin", "signer": "boxadmin:ssh", "h": hash, "sig": map[string]any{"kind": "ssh", "armored": "x"}}
	diff := map[string]any{"sha256": hash, "len": 5}
	switch name {
	case "taint.clear":
		rec["args"], rec["taintEpochs"] = map[string]any{"subject": ws, "contentId": snap}, map[string]any{ws: before.Epoch}
		rec["bound"] = map[string]any{"epoch": before.Epoch, "base": "", "treeDigest": hash, "controlPaths": 0, "controlDigest": "", "added": 1, "changed": 0, "deleted": 0,
			"notShown": 0, "gitMoves": 0, "commits": 0, "report": "", "highRisk": 0, "mismatch": 0, "diff": diff}
	case "workspace.restore":
		rec["agent"], rec["workspace"], rec["args"], rec["taintEpochs"] = "claude", ws, map[string]any{"id": snap}, map[string]any{}
		rec["bound"] = map[string]any{"agent": "claude", "createdBy": ids.New(ids.Task), "kind": "task-start", "snapshotTaint": 0, "afterTaint": 1, "preRestore": ids.New(ids.Snap),
			"treeDigest": hash, "currentDigest": hash, "controlPaths": 0, "deletes": 0, "adds": 1, "changes": 0, "diff": diff}
	}
	b, err := json.Marshal(rec)
	if err != nil {
		t.Fatal(err)
	}
	l.rootd(t, string(b), `{"type":"RESULT","opId":"`+op+`","status":"executed"}`)
	if after := l.subject(t, ws); after.Tainted != (name == "workspace.restore") || after.Epoch != before.Epoch+1 {
		t.Fatalf("after a signed %s the workspace is %+v, and before it was %+v", name, after, before)
	}
}

// notes has tk write a note for each title into its agent's own scope, and checks that each is bound.
func (r *memRig) notes(t *testing.T, tk *task, titles ...string) (out []memory.Fact) {
	t.Helper()
	for _, title := range titles {
		if rep := r.write(t, tk, ownScope(tk), title, "kestrel"); said(rep) != "ok" || !r.newest(t).Bound() {
			t.Fatalf("a note of a tainted task: %s, and the fact is %+v", said(rep), r.newest(t))
		}
		out = append(out, r.newest(t))
	}
	return out
}

// own is what tk reads in its own scope with each form of a read, if they agree.
func (r *memRig) own(t *testing.T, tk *task, raise bool) []string {
	t.Helper()
	var got []string
	for i, a := range reads(ownScope(tk)) {
		if a["raise"] == true && !raise {
			continue
		}
		if list := titles(t, r.do(t, tk, "memory.read", a)); i == 0 {
			got = list
		} else if !slices.Equal(list, got) {
			t.Errorf("%v gives %q, and a read of everything %q", a, list, got)
		}
	}
	return got
}

// #961 (B-G4.1, B-G4.2, C-G8.2): a task in a tainted workspace leaves notes for its own agent. Each is active at once, and bound
// to the workspace and the epoch that auditd has. Its answer says so, and is no denial. Nothing waits for a person, nobody is
// asked, and another agent finds none of the notes by their words. auditd has the INTENT of each, which names the workspace
// alone, and the size and the SHA-256 of the title and the body. Neither text is in its log.
func TestBoundWrite(t *testing.T) {
	r := newMemRig(t)
	r.s.Deny = func(d ops.DenyRecord) string { t.Errorf("a denial: %+v", d); return d.ID }
	tk, codex := r.task(t, "claude"), r.task(t, "codex")
	r.taint(t, "task:"+tk.id)
	w := r.l.subject(t, ws)
	if !w.Tainted || w.Epoch < 1 || w.Since == 0 {
		t.Fatalf("auditd has %+v", w)
	}
	var texts []string
	for i := range 3 {
		title, body := fmt.Sprintf("osprey %d", i), fmt.Sprintf("the kestrel nests at %d", i)
		texts = append(texts, title, body)
		rep := r.write(t, tk, "agent/claude", title, body)
		f, answer := r.newest(t), params(rep.Result)
		if len(r.facts(t)) != i+1 {
			t.Fatalf("%d facts after write %d: %s", len(r.facts(t)), i+1, said(rep))
		}
		if want := fmt.Sprintf(`{"opId":%q,"result":{"bound":true,"id":%q,"state":"active"}}`, f.Meta.OpID, f.ID); rep.Error != nil || answer != want {
			t.Errorf("a note's answer is %s %s, want %s", said(rep), answer, want)
		}
		if f.State != memory.Active || !f.Tainted || f.BoundTo != w.Subject || f.BoundEpoch != w.Epoch || f.ApprovedBy != "" || f.Scope != "agent/claude#1" ||
			f.Author != "claude#1" || f.Meta.Task != tk.id || f.Title != title || f.Body != body {
			t.Errorf("the row of a note is %+v, and auditd has %+v", f, w)
		}
		if got := r.l.record(t, f.Meta.OpID); got != "1 [executed]" || len(opRows(t, r.s)) != 0 {
			t.Errorf("the chain has %s of the note, and %v wait", got, opRows(t, r.s))
		}
	}
	intents, results := r.l.chain(t, "INTENT"), r.l.chain(t, "RESULT")
	for i, in := range intents {
		title, body := texts[2*i], texts[2*i+1]
		want := map[string]any{"name": "memory.write", "agent": "claude", "task": tk.id, "chain": []any{"agent:claude"}, "taintEpochs": map[string]any{ws: float64(w.Epoch)},
			"args": map[string]any{"scope": "agent/claude", "title": map[string]any{"sha256": sum(title), "len": float64(len(title))},
				"body": map[string]any{"sha256": sum(body), "len": float64(len(body))}}}
		for _, k := range []string{"opId", "ts", "seq", "producer", "type"} { // what every INTENT has, and those of this one are elsewhere
			delete(in, k)
		}
		if !reflect.DeepEqual(in, want) {
			t.Errorf("INTENT %d is %v, want %v", i, in, want)
		}
		if f := r.facts(t)[i]; !reflect.DeepEqual(results[i]["outputs"], map[string]any{"id": f.ID, "state": "active", "bound": true}) {
			t.Errorf("RESULT %d has the outputs %v", i, results[i]["outputs"])
		}
	}
	segs, err := filepath.Glob(filepath.Join(r.l.dir, "*"))
	if err != nil || len(intents) != 3 {
		t.Fatalf("%d INTENTs, %v", len(intents), err)
	}
	for _, p := range segs {
		b, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		for _, text := range texts {
			if strings.Contains(string(b), text) {
				t.Errorf("%s has %q", filepath.Base(p), text)
			}
		}
	}
	if rep := r.human(t, "memory.list", nil); rep["ok"] != true || len(rep["facts"].([]any)) != 0 || left(t, r.s) != 0 {
		t.Errorf("a person has %v to review, and %d tasks were made", rep, left(t, r.s))
	}
	for _, scope := range []string{"agent/codex", "project/site"} {
		for _, q := range []string{"", "kestrel", "osprey", "nests", "the kestrel nests at 1"} {
			if got := titles(t, r.do(t, codex, "memory.read", map[string]any{"scope": scope, "query": q, "raise": true})); len(got) != 0 {
				t.Errorf("another agent's search for %q in %s finds %q", q, scope, got)
			}
		}
	}
	if got := titles(t, r.do(t, tk, "memory.read", map[string]any{"scope": "agent/claude", "query": "kestrel"})); len(got) != 3 {
		t.Errorf("its own agent's search finds %q", got)
	}
}

// #961 (B-G5.1, B-G5.4): a later task of the agent reads the notes while the workspace has the epoch that they are bound to, and
// needs no READ_INTENT for them, though it isn't tainted itself: a released tainted fact taints it with one. The workspace is
// the agent's own by its name and number. An answer of auditd that has the task as a writer of another one, of two or of none
// gives no bound fact, not even one of that other workspace.
func TestBoundRead(t *testing.T) {
	r := newMemRig(t)
	first, codex := r.task(t, "claude"), r.task(t, "codex")
	r.taint(t, ws)
	r.taint(t, "task:"+codex.id)
	r.shared(t, codex, "project/site", "poison", "kestrel")
	notes := r.notes(t, first, "one", "two", "three")
	theirs := r.put(t, claudes, tainted, says("theirs", "kestrel"), func(f *memory.Fact) {
		f.State, f.BoundTo, f.BoundEpoch = memory.Active, "workspace:codex#2", r.l.subject(t, "workspace:codex#2").Epoch
	})
	second := r.task(t, "claude")
	mine := `{"holder":"task:` + second.id + `","kind":"task","workspace":"` + ws + `"}`
	other := strings.Replace(mine, ws, theirs.BoundTo, 1)
	view, _ := r.s.TaintGet("task:" + second.id)
	if !strings.Contains(string(view), `"writers":[`+mine+`]`) {
		t.Fatalf("auditd's answer is %s", view)
	}
	get := r.s.TaintGet
	for _, c := range []struct {
		name    string
		writers string
		want    []string
	}{
		{"auditd's own answer", mine, []string{"three", "two", "one"}},
		{"a writer of another tainted workspace", other, []string{}},
		{"a writer of two workspaces", mine + "," + other, []string{}},
		{"a writer of the workspace, twice", mine + "," + mine, []string{}},
		{"no writer", "", []string{}},
		{"another task is the writer", strings.Replace(mine, second.id, first.id, 1), []string{}},
	} {
		r.s.TaintGet = func(holder string) ([]byte, error) {
			b, err := get(holder)
			s := strings.Replace(string(b), `"writers":[`+mine+`]`, `"writers":[`+c.writers+`]`, 1)
			return []byte(strings.Replace(s, `"subjects":[`, `"subjects":[{"subject":"`+theirs.BoundTo+`","tainted":true,"epoch":`+fmt.Sprint(theirs.BoundEpoch)+`,"since":1},`, 1)), err
		}
		if got := r.own(t, second, true); !slices.Equal(got, c.want) {
			t.Errorf("%s: a read gives %q, want %q", c.name, got, c.want)
		}
		if c.writers != mine {
			for _, f := range []memory.Fact{notes[0], theirs} {
				if rep := r.do(t, second, "memory.forget", map[string]any{"factId": f.ID}); said(rep) != "NOT_FOUND_OR_NOT_OWNED gate" {
					t.Errorf("%s: a forget of %q: %s", c.name, f.Title, said(rep))
				}
			}
		}
	}
	r.s.TaintGet = get
	for _, a := range reads("agent/claude") {
		for _, f := range r.do(t, second, "memory.read", a).Result["result"].(map[string]any)["facts"].([]any) {
			if f := f.(map[string]any); f["bound"] != true || f["tainted"] != true || f["approved"] != false || f["author"] != "claude" {
				t.Errorf("a note is given as %v", f)
			}
		}
	}
	if got := r.l.chain(t, "READ_INTENT"); len(got) != 0 || slices.Contains(r.l.tainted(t, "task:"+second.id), "task:"+second.id) {
		t.Errorf("the reads of bound facts send %v, and auditd has %q as tainted", got, r.l.tainted(t, "task:"+second.id))
	}
	if got := titles(t, r.do(t, second, "memory.read", map[string]any{"scope": "project/site"})); !slices.Equal(got, []string{"poison"}) || len(r.l.chain(t, "READ_INTENT")) != 1 {
		t.Errorf("a read of a released tainted fact gives %q, and there are %d READ_INTENTs", got, len(r.l.chain(t, "READ_INTENT")))
	}
}

// #961 (B-G5.5, B-G6.3 to B-G6.6): a signed clear and a signed restore of the workspace each hide the notes at once, with raise
// and without. The first read after it puts them into quarantine, also if agentboxd wasn't there when the epoch ended. After a
// clear the reader and the workspace stay clean. When the workspace is tainted once more, a task sees the notes of that epoch
// alone. A note that a person releases by itself later is a fact like any other: a clean reader gets it only with raise.
func TestBoundEnd(t *testing.T) {
	for _, name := range []string{"taint.clear", "workspace.restore"} {
		for _, raise := range []bool{false, true} {
			for _, restart := range []bool{false, true} {
				t.Run(fmt.Sprintf("%s, raise %v, a restart %v", name, raise, restart), func(t *testing.T) {
					r := newMemRig(t)
					first := r.task(t, "claude")
					r.taint(t, "task:"+first.id)
					notes := r.notes(t, first, "one", "two", "three")
					all := []string{"three", "two", "one"}
					if got := r.own(t, r.task(t, "claude"), raise); !slices.Equal(got, all) {
						t.Fatalf("before it a task reads %q", got)
					}
					r.l.signed(t, name)
					if restart {
						r.start(t)
					}
					check := func(state string) {
						t.Helper()
						for _, n := range notes {
							if f := r.fact(t, n.ID); f.State != state || f.BoundTo != n.BoundTo || f.BoundEpoch != n.BoundEpoch || !f.Tainted {
								t.Errorf("%s is %+v, want it %s, and as it was: %+v", n.Title, f, state, n)
							}
						}
					}
					check(memory.Active) // so what follows is the read's work
					later := r.task(t, "claude")
					if got := r.own(t, later, raise); len(got) != 0 {
						t.Errorf("after it a task reads %q", got)
					}
					check(memory.Quarantined)
					clean := name == "taint.clear"
					if got := r.l.tainted(t, "task:"+later.id); (len(got) == 0) != clean {
						t.Errorf("after that read auditd has %q as tainted", got)
					}
					r.taint(t, "task:"+later.id)
					if e := r.l.subject(t, ws).Epoch; clean && e != notes[0].BoundEpoch+2 || !clean && e != notes[0].BoundEpoch+1 {
						t.Fatalf("the epoch is %d, and it was %d", e, notes[0].BoundEpoch)
					}
					r.notes(t, later, "new")
					if got := r.own(t, r.task(t, "claude"), raise); !slices.Equal(got, []string{"new"}) {
						t.Errorf("in the next epoch a task reads %q", got)
					}

					r.l.signed(t, "taint.clear")
					reader := r.task(t, "claude")
					ask := map[string]any{"scope": "agent/claude"}
					before := r.line(reader, "memory.read", ask)
					r.release(t, r.fact(t, notes[0].ID))
					if got := r.line(reader, "memory.read", ask); got != before || strings.Contains(got, "one") {
						t.Errorf("once a person has released a note, a clean task gets\n%s\nand before that\n%s", got, before)
					}
					if got := r.l.tainted(t, "task:"+reader.id); len(got) != 0 {
						t.Errorf("the read without raise taints %q", got)
					}
					ask["raise"] = true
					if got := titles(t, r.do(t, reader, "memory.read", ask)); !slices.Equal(got, []string{"one"}) || len(r.l.tainted(t, "task:"+reader.id)) == 0 {
						t.Errorf("with raise it gets %q, and auditd has %q as tainted", got, r.l.tainted(t, "task:"+reader.id))
					}
				})
			}
		}
	}
}

// #961: an epoch that has ended takes its active facts into quarantine at the next operation of a task on memory, at a person's
// list, and at the sweep, and one of them at a person's look at it, each by itself. They keep their binding, and the time of the
// change is new. A forgotten fact stays forgotten. A quote, a count, a list of an epoch's notes (#963), a call about another fact and
// an operation that isn't on memory change nothing.
func TestBoundStep(t *testing.T) {
	read, write := map[string]any{"scope": "project/site"}, map[string]any{"scope": "project/site", "title": "t", "body": "b"}
	task := func(op string, args map[string]any) func(*testing.T, *memRig, memory.Fact) {
		return func(t *testing.T, r *memRig, _ memory.Fact) { r.do(t, r.task(t, "claude"), op, args) }
	}
	person := func(call string, args func(*memRig, memory.Fact) map[string]any) func(*testing.T, *memRig, memory.Fact) {
		return func(t *testing.T, r *memRig, note memory.Fact) {
			if rep := r.human(t, call, args(r, note)); rep["ok"] != true {
				t.Errorf("%s: %v", call, rep)
			}
		}
	}
	none := func(*memRig, memory.Fact) map[string]any { return nil }
	at := func(*memRig, memory.Fact) map[string]any {
		return map[string]any{"agent": "claude", "n": 1, "epoch": 1}
	}
	this := func(_ *memRig, note memory.Fact) map[string]any { return decision(note) }
	another := func(r *memRig, _ memory.Fact) map[string]any { return decision(r.put(t)) }
	item := map[string]any{"ops": []any{map[string]any{"name": "memory.write", "args": write}}}
	for name, c := range map[string]struct {
		do   func(*testing.T, *memRig, memory.Fact)
		ends bool
	}{
		"a read": {task("memory.read", read), true}, "a write": {task("memory.write", write), true}, "a forget": {task("memory.forget", map[string]any{"factId": fact}), true},
		"a person's list": {person("memory.list", none), true}, "a person's look at it": {person("memory.get", this), true},
		"the sweep":                 {func(_ *testing.T, r *memRig, _ memory.Fact) { r.s.sweep(time.Now()) }, true},
		"a quote":                   {task("ask.quote", item), false},
		"the counts":                {person("memory.counts", none), false},
		"a list of its notes":       {person("memory.bound", at), false},
		"a digest":                  {person("memory.digest", at), false},
		"a look at another fact":    {person("memory.get", another), false},
		"a release of another fact": {person("memory.release", another), false},
		"an operation on the bus":   {task("bus.task.get", map[string]any{"taskId": busItem}), false},
	} {
		t.Run(name, func(t *testing.T) {
			r := newMemRig(t)
			tk := r.task(t, "claude")
			r.taint(t, "task:"+tk.id)
			notes := r.notes(t, tk, "stays", "forgotten")
			if rep := r.do(t, tk, "memory.forget", map[string]any{"factId": notes[1].ID}); said(rep) != "ok" {
				t.Fatal(said(rep))
			}
			r.sql(t, `UPDATE facts SET changed_at = changed_at - 1000`)
			before := r.facts(t)
			r.l.setGone(true)
			if c.do(t, r, notes[0]); !reflect.DeepEqual(r.facts(t)[:2], before) {
				t.Errorf("while auditd is down the facts %+v become %+v", before, r.facts(t)[:2])
			}
			r.l.setGone(false)
			r.l.signed(t, "taint.clear")
			c.do(t, r, notes[0])
			want := slices.Clone(before)
			got := r.facts(t)[:2]
			if c.ends {
				want[0].State = memory.Quarantined
				if want[0].Changed = got[0].Changed; got[0].Changed <= before[0].Changed {
					t.Errorf("the time of the last change stays %d", got[0].Changed)
				}
			}
			if !reflect.DeepEqual(got, want) {
				t.Errorf("the facts are %+v\nwant %+v", got, want)
			}
		})
	}
}

// #961: a request goes by the view that it took at its start. If the epoch ends after that, the request gets what it would have got
// just before, no fact of the next epoch, and it ends no fact of that. The next request has the new view. No task of a box gets that
// far: a clear waits until none of the agent runs, and a task that ends loses its socket.
func TestBoundOldView(t *testing.T) {
	r := newMemRig(t)
	tk, slow := r.task(t, "claude"), r.task(t, "claude")
	r.taint(t, "task:"+tk.id)
	old := r.notes(t, tk, "old")[0]
	var next memory.Fact
	get := r.s.TaintGet
	r.s.TaintGet = func(holder string) ([]byte, error) {
		b, err := get(holder)
		if r.s.TaintGet = get; err == nil {
			r.l.signed(t, "taint.clear")
			r.taint(t, ws)
			next = r.put(t, claudes, tainted, says("new", "kestrel"), func(f *memory.Fact) { // no write by a task, whose own step would end the old one
				f.State, f.BoundTo, f.BoundEpoch = memory.Active, ws, r.l.subject(t, ws).Epoch
			})
		}
		return b, err
	}
	for i, want := range []string{"old", "new"} {
		if got := titles(t, r.do(t, slow, "memory.read", map[string]any{"scope": "agent/claude"})); !slices.Equal(got, []string{want}) {
			t.Errorf("read %d gives %q, want %q", i, got, want)
		}
		state := []string{memory.Active, memory.Quarantined}[i]
		if o, n := r.fact(t, old.ID), r.fact(t, next.ID); o.State != state || n.State != memory.Active || n.BoundEpoch == o.BoundEpoch {
			t.Errorf("after read %d the old note is %+v, want it %s, and the new one %+v", i, o, state, n)
		}
	}
}

// #961: before a person's list and at the sweep, agentboxd asks auditd for the epoch of each workspace that has active bound facts,
// the sweep also for those of others, and before a person's call about one fact for the workspace of that one. The first question
// that fails ends the run. What the answers before it say counts.
func TestBoundAsks(t *testing.T) {
	r := newMemRig(t)
	subjects := []string{"workspace:codex#2", "workspace:gemini#3", ws}
	slices.Sort(subjects)
	facts := map[string]memory.Fact{}
	for _, agent := range []string{"claude", "codex", "gemini"} {
		tk := r.task(t, agent)
		r.taint(t, "task:"+tk.id)
		facts["workspace:"+executor(agent, tk.uid)] = r.notes(t, tk, agent)[0]
	}
	asked := func(want ...string) {
		t.Helper()
		r.l.mu.Lock()
		defer r.l.mu.Unlock()
		if !slices.Equal(r.l.asked, want) {
			t.Errorf("agentboxd asked about %q, want %q", r.l.asked, want)
		}
		r.l.asked = nil
	}
	asked(r.l.asked...)
	r.human(t, "memory.list", nil)
	asked(subjects...)
	r.human(t, "memory.counts", nil)
	for _, call := range []string{"memory.bound", "memory.digest"} { // rootd has asked by itself (#963)
		if rep := r.human(t, call, map[string]any{"agent": "claude", "n": 1, "epoch": facts[ws].BoundEpoch}); rep["ok"] != true || len(rep["facts"].([]any)) != 1 {
			t.Errorf("%s: %v", call, rep)
		}
	}
	asked()
	r.human(t, "memory.get", map[string]any{"factId": "no id"})
	r.human(t, "memory.list", map[string]any{"after": "no id"})
	asked()                                   // of a call that is refused by its form
	r.sql(t, `UPDATE facts SET ws_epoch = 0`) // so each has ended
	answer := r.s.TaintSubject
	for name, fail := range map[string]func([]byte) ([]byte, error){
		"no answer": func([]byte) ([]byte, error) { return nil, errors.New("i/o timeout") },
		"a refusal": func([]byte) ([]byte, error) { return []byte(`{"ok":false,"code":"BAD_RECORD"}`), nil },
		"a refusal with an epoch": func(b []byte) ([]byte, error) {
			return []byte(strings.Replace(string(b), `"ok":true`, `"ok":false`, 1)), nil
		},
		"no JSON":    func([]byte) ([]byte, error) { return []byte(`{"ok":true,"subject":{`), nil },
		"no subject": func([]byte) ([]byte, error) { return []byte(`{"ok":true}`), nil },
		"another's answer": func(b []byte) ([]byte, error) {
			return []byte(strings.Replace(string(b), subjects[1], subjects[0], 1)), nil
		},
	} {
		r.sql(t, `UPDATE facts SET state = 'active'`)
		r.s.TaintSubject = func(subject string) ([]byte, error) {
			b, err := answer(subject)
			if subject == subjects[1] {
				return fail(b)
			}
			return b, err
		}
		if rep := r.human(t, "memory.list", nil); rep["ok"] != true || rep["left"] != true {
			t.Errorf("%s, a list: %v", name, rep)
		}
		asked(subjects[:2]...)
		r.sql(t, `UPDATE facts SET state = 'active'`)
		for i, want := range []string{memory.Quarantined, memory.Active} {
			rep := r.human(t, "memory.get", decision(facts[subjects[i]]))
			if page, _ := rep["fact"].(map[string]any); page["state"] != want {
				t.Errorf("%s for %s, a look at the fact of %s: %v, want it %s", name, subjects[1], subjects[i], rep, want)
			}
			asked(subjects[i])
		}
		r.sql(t, `UPDATE facts SET state = 'active'`)
		r.s.sweep(time.Now())
		asked(subjects[:2]...)
		for i, s := range subjects {
			if got, want := r.fact(t, facts[s].ID).State, map[bool]string{true: memory.Quarantined, false: memory.Active}[i == 0]; got != want {
				t.Errorf("%s for %s: the fact of %s is %s, want %s", name, subjects[1], s, got, want)
			}
		}
	}
	r.s.TaintSubject = answer
	if rep := r.human(t, "memory.list", nil); rep["ok"] != true || rep["left"] != nil {
		t.Errorf("a list with auditd back: %v", rep)
	}
	asked(subjects[1:]...) // the first has no active fact any more
	r.human(t, "memory.list", nil)
	asked()
	r.s.sweep(time.Now())
	asked(subjects...)
	r.s.TaintSubject = nil
	r.sql(t, `UPDATE facts SET state = 'active'`)
	if rep := r.human(t, "memory.list", nil); rep["ok"] != true || rep["left"] != true || r.fact(t, facts[ws].ID).State != memory.Active {
		t.Errorf("without a way to ask, a person's list gives %v, and the fact is %s", rep, r.fact(t, facts[ws].ID).State)
	}
	r.s.TaintSubject = answer
	for i, call := range []string{"memory.release", "memory.reject", "memory.purge"} { // each finds by itself that the epoch has ended
		if rep := r.human(t, call, decision(facts[subjects[i]])); rep["ok"] != true {
			t.Errorf("%s of an active fact whose epoch has ended: %v", call, rep)
		}
		asked(subjects[i])
	}
	r.human(t, "memory.get", decision(r.put(t)))
	r.human(t, "memory.get", decision(r.put(t, bound)))
	asked() // no epoch counts for a fact without a binding, nor for one that waits already
}

// #961: a person doesn't wait long for an auditd that needs nearly 2 s for each answer, however many workspaces have notes. A list
// asks for 10 s and then shows the facts as they are, since rootd waits only a minute. A call about one fact asks about the
// workspace of that fact alone. So the notes of others neither hold it up nor hide that the epoch of this one has ended. Nobody
// waits for the sweep, and it asks about each workspace.
func TestBoundSlow(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r := newMemRig(t)
		const agents = 40
		var last memory.Fact
		for i := range agents {
			last = r.put(t, bound, func(f *memory.Fact) { f.State, f.BoundTo = memory.Active, fmt.Sprintf("workspace:a%02d#%d", i, i+1) })
		}
		asked := 0
		r.s.TaintSubject = func(subject string) ([]byte, error) {
			asked++
			time.Sleep(1900 * time.Millisecond)
			epoch := last.BoundEpoch
			if subject == last.BoundTo {
				epoch++
			}
			return fmt.Appendf(nil, `{"ok":true,"subject":{"subject":%q,"tainted":true,"epoch":%d}}`, subject, epoch), nil
		}
		for _, c := range []struct {
			call string
			args map[string]any
			most int // questions
		}{{"memory.list", nil, 6}, {"memory.get", decision(last), 1}, {"memory.release", decision(last), 1}} {
			r.sql(t, `UPDATE facts SET state = 'active'`)
			unlock, err := r.s.lockFacts(t.Context()) // for 11 s: a call has 10 s for its turn, and auditd's time doesn't count
			if err != nil {
				t.Fatal(err)
			}
			time.AfterFunc(11*time.Second, unlock)
			asked = 0
			start := time.Now()
			rep := r.human(t, c.call, c.args)
			if took := time.Since(start); rep["ok"] != true || asked != c.most || took > 12*time.Second {
				t.Errorf("%s asks auditd %d times, takes %v and gives %v", c.call, asked, took, rep)
			}
			if page, one := rep["fact"].(map[string]any); one && page["state"] != memory.Quarantined {
				t.Errorf("the note whose epoch has ended is %v", page)
			}
		}
		asked = 0
		if r.s.sweep(time.Now()); asked != agents-1 {
			t.Errorf("the sweep asks about %d workspaces, want %d", asked, agents-1)
		}
	})
}

// #958, #961: a purge has the store for itself, here for 15 s. A list or a call about another fact gives up after 10 s, as it does
// where there are no bound facts, and doesn't go on with a note that it couldn't put into quarantine. A second purge waits for its
// turn. The purge begins before the calls, or while they wait for auditd.
func TestBoundBusy(t *testing.T) {
	for _, first := range []string{"the purge", "the calls"} {
		t.Run(first+" first", func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				r := newMemRig(t)
				other, notes := r.put(t), map[string]memory.Fact{}
				for _, call := range []string{"memory.list", "memory.get", "memory.release", "memory.reject", "memory.purge"} {
					notes[call] = r.put(t, bound, func(f *memory.Fact) { f.State = memory.Active })
				}
				in, purged := make(chan struct{}), make(chan string, 1)
				r.s.TaintSubject = func(subject string) ([]byte, error) {
					<-in
					return fmt.Appendf(nil, `{"ok":true,"subject":{"subject":%q,"tainted":false,"epoch":%d}}`, subject, notes["memory.get"].BoundEpoch+1), nil
				}
				r.s.memory.Hold = sync.OnceFunc(func() { close(in); time.Sleep(15 * time.Second) })
				purge := func() { purged <- refused(r.human(t, "memory.purge", decision(other))) }
				if first == "the purge" {
					go purge()
					<-in
				}
				var calls sync.WaitGroup
				for call, note := range notes {
					args, want, start := decision(note), "gate_unavailable: agentboxd doesn't answer; try again after 10s", time.Now()
					switch call {
					case "memory.list":
						args = nil
					case "memory.purge":
						want = "ok after 15s"
					}
					calls.Go(func() {
						if got := fmt.Sprint(refused(r.human(t, call, args)), " after ", time.Since(start)); got != want {
							t.Errorf("%s: %s, want %s", call, got, want)
						}
					})
				}
				if first == "the calls" {
					synctest.Wait()
					go purge()
				}
				calls.Wait()
				if got := <-purged; got != "ok" {
					t.Errorf("the first purge: %s", got)
				}
				if page, _ := r.human(t, "memory.get", decision(notes["memory.get"]))["fact"].(map[string]any); page["state"] != memory.Quarantined {
					t.Errorf("a look at the note once the store is free: %v", page)
				}
			})
		})
	}
}

// #958, #961: rootd gets no answer to a decision when agentboxd takes over a minute, or when rootd itself starts anew. It has hung up
// then, asks memory.get and records what that says. So a decision that still waits for auditd's epoch or for its turn doesn't take
// place any more.
func TestBoundLate(t *testing.T) {
	for _, call := range []string{"memory.release", "memory.reject", "memory.purge"} {
		for _, waits := range []string{"for auditd", "for its turn"} {
			t.Run(call+" waits "+waits, func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					r := newMemRig(t)
					note, let := r.put(t, bound, func(f *memory.Fact) { f.State = memory.Active }), make(chan struct{})
					var asked atomic.Int32
					r.s.TaintSubject = func(subject string) ([]byte, error) {
						if asked.Add(1) == 1 && waits == "for auditd" {
							<-let
						}
						return fmt.Appendf(nil, `{"ok":true,"subject":{"subject":%q,"tainted":false,"epoch":%d}}`, subject, note.BoundEpoch+1), nil
					}
					if waits == "for its turn" {
						unlock, err := r.s.lockFacts(t.Context())
						if err != nil {
							t.Fatal(err)
						}
						go func() { <-let; unlock() }()
					}
					var gone atomic.Bool
					ended, says := make(chan string, 1), make(chan map[string]any, 1)
					go func() { ended <- refused(r.rootd(t, call, decision(note), gone.Load)) }()
					synctest.Wait()
					gone.Store(true)
					go func() { says <- r.human(t, "memory.get", decision(note)) }()
					synctest.Wait()
					close(let)
					got, rep := <-ended, <-says
					if page, _ := rep["fact"].(map[string]any); got != "EFFECT_FAILED: nothing changed; agentboxd's journal says why" || page["state"] != memory.Quarantined {
						t.Errorf("the decision: %s, and memory.get: %v", got, rep)
					}
					if left := r.facts(t); len(left) != 1 || left[0].State != memory.Quarantined || left[0].ApprovedBy != "" {
						t.Errorf("the facts after both: %+v", left)
					}
				})
			})
		}
	}
}

// #961 (§8): how long bound facts stay. While the epoch lasts, the sweep deletes none: not one that was forgotten more than 30
// days ago, and not one that expired. Afterwards a fact goes 30 days after its last change, which for an active one is the end
// of its epoch. The sweep finds that end by itself, so also for an agent that does nothing any more.
func TestBoundKeeps(t *testing.T) {
	const day = 24 * time.Hour
	synctest.Test(t, func(t *testing.T) {
		time.Sleep(time.Until(time.Date(2026, 12, 25, 0, 0, 0, 0, time.UTC)))
		r := newMemRig(t)
		tk := r.task(t, "claude")
		r.taint(t, "task:"+tk.id)
		r.notes(t, tk, "forgotten", "active")
		if rep := r.do(t, tk, "memory.write", map[string]any{"scope": "agent/claude", "title": "short", "body": "b", "ttlDays": 1}); said(rep) != "ok" {
			t.Fatal(said(rep))
		}
		if rep := r.do(t, tk, "memory.forget", map[string]any{"factId": r.facts(t)[0].ID}); said(rep) != "ok" {
			t.Fatal(said(rep))
		}
		r.s.sweep(time.Now())
		for d := 1; d <= 80; d++ {
			time.Sleep(day)
			if d == 35 {
				r.l.signed(t, "taint.clear")
			}
			if d == 50 {
				r.l.setGone(true) // a day without auditd changes nothing
			}
			r.s.sweep(time.Now())
			r.l.setGone(false)
			states := map[string]string{}
			for _, f := range r.facts(t) {
				states[f.Title] = f.State
			}
			want := map[string]string{"forgotten": "forgotten", "active": "active", "short": "active"}
			if d >= 35 { // the end, which the sweep of that day finds. The forgotten one changed 35 days before
				want = map[string]string{"active": "quarantined", "short": "quarantined"}
			}
			if d > 65 {
				want = map[string]string{}
			}
			if !maps.Equal(states, want) {
				t.Fatalf("day %d leaves %v, want %v", d, states, want)
			}
		}
	})
}

// ROW13-6, B-G7.1 and C-G8.3: a session's write into the scope of its agent waits for a person, and has no binding, though
// auditd has the session as the one writer of the tainted workspace. It reads and forgets no bound fact. No session has a gate
// socket (internal/rootd/attach, TestAttachSockets), so here its id is registered by hand. A task of the same workspace binds.
func TestBoundSession(t *testing.T) {
	r := newMemRig(t)
	tk := r.task(t, "claude")
	r.taint(t, ws)
	note := r.notes(t, tk, "note")[0]
	session := r.task(t, "claude")
	delete(r.s.tasks, session.id)
	session.id = ids.New(ids.Session)
	r.s.tasks[session.id] = session
	r.l.rootd(t, `{"type":"WRITER_ADD","holder":"session:`+session.id+`","workspace":"`+ws+`"}`)
	if got := r.l.tainted(t, "session:"+session.id); !slices.Equal(got, []string{ws}) {
		t.Fatalf("auditd has %q as the session's tainted subjects", got)
	}
	before := len(r.facts(t))
	if rep := r.write(t, session, "agent/claude", "planted", "kestrel"); said(rep) != quarantinedReply || len(r.facts(t)) != before+1 {
		t.Errorf("a session's write: %s, and %d facts more", said(rep), len(r.facts(t))-before)
	}
	if f := r.newest(t); f.Title != "planted" || f.State != memory.Quarantined || f.Bound() || !f.Tainted {
		t.Errorf("a session's fact is %+v", f)
	}
	if got := r.own(t, session, true); len(got) != 0 {
		t.Errorf("a session reads %q", got)
	}
	if rep := r.do(t, session, "memory.forget", map[string]any{"factId": note.ID}); said(rep) != "NOT_FOUND_OR_NOT_OWNED gate" || r.fact(t, note.ID).State != memory.Active {
		t.Errorf("a session's forget of a bound fact: %s, and it is %s", said(rep), r.fact(t, note.ID).State)
	}
	r.notes(t, tk, "another")
	if got := r.own(t, tk, true); !slices.Equal(got, []string{"another", "note"}) {
		t.Errorf("a task of the same workspace reads %q", got)
	}
}

// B-G10: at most memory.bound_max_per_epoch facts have a binding in one epoch, and a write binds until memory.bound_stale_ms
// after the workspace became tainted, by auditd's time and not by the first note's. Both numbers here are the defaults. A
// forgotten fact keeps its place, and no write gets past the number by racing another one. Each write reads the file.
func TestBoundCap(t *testing.T) {
	t.Run("50 facts of three tasks", func(t *testing.T) {
		r := newMemRig(t)
		r.taint(t, ws)
		var tk *task
		for i := range 50 {
			if i%20 == 0 {
				tk = r.task(t, "claude")
			}
			r.notes(t, tk, fmt.Sprint("note ", i))
		}
		if rep := r.do(t, tk, "memory.forget", map[string]any{"factId": r.newest(t).ID}); said(rep) != "ok" {
			t.Fatal(said(rep))
		}
		if rep := r.write(t, tk, "agent/claude", "the 51st", "b"); said(rep) != quarantinedReply || r.newest(t).State != memory.Quarantined || r.newest(t).Bound() || !r.newest(t).Tainted {
			t.Errorf("the 51st write: %s, and the fact is %+v", said(rep), r.newest(t))
		}
		r.l.signed(t, "workspace.restore")
		r.notes(t, tk, "the first of the next epoch")
	})
	t.Run("the last place", func(t *testing.T) {
		r := newMemRig(t)
		r.taint(t, ws)
		a, b := r.task(t, "claude"), r.task(t, "claude")
		budget := func(text string) {
			t.Helper()
			if err := os.WriteFile(r.s.Budgets, []byte(text), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		budget("memory.bound_max_per_epoch = 3\n")
		r.notes(t, a, "one", "two")
		all := r.twice(t, req("memory.write", params(map[string]any{"scope": "agent/claude", "title": "race", "body": "b"})), a, b)
		slices.Sort(all)
		if fs := r.facts(t); !slices.Equal(all, []string{quarantinedReply, "ok"}) || len(fs) != 4 || fs[2].Bound() == fs[3].Bound() || (fs[2].State == memory.Active) != fs[2].Bound() ||
			(fs[3].State == memory.Active) != fs[3].Bound() {
			t.Errorf("two writes at once for the last place: %q, and the facts %+v", all, fs)
		}
		ends, want := map[string]any{}, map[string]any{}
		for _, res := range r.l.chain(t, "RESULT") {
			ends[res["opId"].(string)] = []any{res["status"], res["outputs"]}
		}
		for _, f := range r.facts(t) {
			want[f.Meta.OpID] = []any{"executed", map[string]any{"id": f.ID, "state": f.State, "bound": f.Bound()}}
		}
		if len(want) != 4 || !reflect.DeepEqual(ends, want) {
			t.Errorf("auditd has the RESULTs %v, want %v", ends, want)
		}
		budget("memory.bound_max_per_epoch = 4\n")
		r.notes(t, a, "four")
		budget("memory.bound_max_per_epoch = 0\n")
		if rep := r.write(t, r.task(t, "claude"), "agent/claude", "none", "b"); said(rep) != quarantinedReply || r.newest(t).Bound() {
			t.Errorf("a write where the number is 0: %s, %+v", said(rep), r.newest(t))
		}
	})
	t.Run("the age", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			time.Sleep(time.Until(time.Date(2026, 12, 25, 0, 0, 0, 0, time.UTC)))
			r := newMemRig(t)
			tk := r.task(t, "claude")
			r.taint(t, ws)
			since := time.Now()
			time.Sleep(6 * 24 * time.Hour)
			r.notes(t, tk, "after six days")
			time.Sleep(time.Until(since.Add(7 * 24 * time.Hour)))
			r.notes(t, tk, "after seven")
			r.l.signed(t, "workspace.restore") // which starts a new epoch, and no new seven days
			r.notes(t, tk, "after a restore")
			time.Sleep(time.Millisecond)
			old := func(when string) {
				t.Helper()
				if rep := r.write(t, tk, "agent/claude", "late", "b"); said(rep) != quarantinedReply || r.newest(t).Bound() {
					t.Errorf("%s: %s, and the fact is %+v", when, said(rep), r.newest(t))
				}
			}
			old("1 ms later")
			if got := r.own(t, tk, true); !slices.Equal(got, []string{"after a restore"}) {
				t.Errorf("a task then reads %q", got)
			}
			if err := os.WriteFile(r.s.Budgets, []byte("memory.bound_stale_ms = 604800001\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			r.notes(t, tk, "with 1 ms more in the file")
			get := r.s.TaintGet
			r.s.TaintGet = func(holder string) ([]byte, error) {
				b, err := get(holder)
				return []byte(strings.ReplaceAll(string(b), fmt.Sprintf(`,"since":%d`, since.UnixMilli()), "")), err
			}
			old("auditd doesn't say since when")
		})
	})
}

// #961: what a tainted task writes and what isn't bound waits for a person, without a binding, and the task learns that it
// waits. Each case differs in one thing from a write that binds: that one runs before it and after it. If auditd has an INTENT of
// such a write, that one names the task too, not the workspace alone, unless the write was to be bound and auditd's answer was lost.
// It has one RESULT, which says what became of the write. The gate holds a tainted write that isn't bound also where Cedar would let
// it run, and a bound one that Cedar asks about also where it would let the write run without the binding.
//
// Under an owner's policy that forbids such notes each case is refused and stores nothing, also where Cedar first let the write run
// as a bound one. Only of the latter auditd can have an INTENT, whose RESULT says that it failed.
func TestBoundNot(t *testing.T) {
	write, _ := ops.Lookup("memory.write")
	c := ownCall{t: &task{agent: "claude", chain: []string{"agent:claude"}}, o: write, args: map[string]any{"scope": "agent/claude"}, view: taintView{tainted: true}, cedar: policy.Decision{Outcome: policy.Run}}
	if f := c.fate(nil); f.cost != "quarantine" || f.reason != "tainted" {
		t.Errorf("a tainted write that isn't bound and that Cedar lets run: %+v", f)
	}
	var asked []string
	s := &Server{Decide: func(_ *policy.Set, in policy.Input) policy.Decision {
		asked = append(asked, fmt.Sprint(in.Ctx.Tainted, in.Ctx.WorkspaceBound))
		if in.Ctx.WorkspaceBound {
			return policy.Decision{Outcome: policy.Ask}
		}
		return policy.Decision{Outcome: policy.Run}
	}}
	if d := s.authorize(c.t, write, snapshot{view: c.view}, make([]policy.Resource, 1), nil, true, false); d.Outcome != policy.Ask || !slices.Equal(asked, []string{"true true", "true false"}) {
		t.Errorf("a bound write that Cedar asks about, and would let run without the binding: %+v, after the inputs %q", d, asked)
	}
	intent := func(err error, sent bool) func(*testing.T, *memRig, *task) func() {
		return func(t *testing.T, r *memRig, _ *task) func() {
			r.l.set(func(rec map[string]any, send func() error) error {
				if rec["type"] != "INTENT" {
					return send()
				}
				if sent {
					return errors.Join(send(), err)
				}
				return err
			})
			return func() { r.l.set(nil) }
		}
	}
	budget := func(text string) func(*testing.T, *memRig, *task) func() {
		return func(t *testing.T, r *memRig, _ *task) func() {
			if err := os.WriteFile(r.s.Budgets, []byte(text), 0o600); err != nil {
				t.Fatal(err)
			}
			return func() { os.Remove(r.s.Budgets) }
		}
	}
	for _, c := range []struct {
		name   string
		intent string // the kinds of subject that the INTENT in auditd's chain names (one task is a parent), or "none" if there is no INTENT
		scope  string
		set    func(*testing.T, *memRig, *task) (undo func())
	}{
		{"a project", "task task workspace", "project/site", nil},
		{"another agent's scope", "task task workspace", "agent/codex", nil},
		{"a session", "session workspace", "", func(_ *testing.T, r *memRig, tk *task) func() {
			id, session := tk.id, ids.New(ids.Session)
			r.l.rootd(t, `{"type":"WRITER_ADD","holder":"session:`+session+`","workspace":"`+ws+`"}`)
			tk.id, r.s.tasks[session] = session, tk
			return func() { tk.id = id }
		}},
		{"only a parent is tainted", "task task workspace", "", func(t *testing.T, r *memRig, tk *task) func() {
			r.l.signed(t, "taint.clear")
			r.taint(t, "task:"+other)
			return func() { r.taint(t, ws) }
		}},
		{"no room", "task task workspace", "", budget("memory.bound_max_per_epoch = 1\n")},
		{"too old", "task task workspace", "", func(t *testing.T, r *memRig, _ *task) func() {
			get, since := r.s.TaintGet, r.l.subject(t, ws).Since
			r.s.TaintGet = func(holder string) ([]byte, error) {
				b, err := get(holder)
				old := bytes.ReplaceAll(b, fmt.Appendf(nil, `"since":%d`, since), fmt.Appendf(nil, `"since":%d`, since-8*24*time.Hour.Milliseconds()))
				if !json.Valid(old) || bytes.Equal(old, b) { // a view that fails would make the write wait too
					t.Errorf("auditd's answer with an older time: %s", old)
				}
				return old, err
			}
			return func() { r.s.TaintGet = get }
		}},
		{"auditd refuses the INTENT", "none", "", intent(&audit.NACK{Code: audit.CodeBadRecord}, false)},
		{"auditd's disk is full", "none", "", intent(&audit.NACK{Code: audit.CodeDiskFull}, false)},
		{"auditd doesn't get it", "none", "", intent(audit.ErrNotSent, false)},
		{"auditd's answer is lost", "workspace", "", intent(errors.New("i/o timeout"), true)},
		{"the epoch ends after the view", "none", "", func(t *testing.T, r *memRig, _ *task) func() {
			r.l.set(func(rec map[string]any, send func() error) error {
				if rec["type"] == "INTENT" {
					r.l.set(nil)
					r.l.signed(t, "workspace.restore")
				}
				return send()
			})
			return func() {}
		}},
		{"the task ends for auditd after the view", "none", "", func(t *testing.T, r *memRig, tk *task) func() {
			r.l.set(func(rec map[string]any, send func() error) error {
				if rec["type"] == "INTENT" {
					r.l.set(nil)
					r.l.rootd(t, `{"type":"WRITER_DEL","holder":"task:`+tk.id+`"}`)
				}
				return send()
			})
			return func() { r.l.rootd(t, `{"type":"WRITER_ADD","holder":"task:`+tk.id+`","workspace":"`+ws+`"}`) }
		}},
		{"auditd gives no view, and takes the INTENT", "", "", func(_ *testing.T, r *memRig, _ *task) func() {
			get := r.s.TaintGet
			r.s.TaintGet = func(string) ([]byte, error) { return nil, errors.New("i/o timeout") }
			return func() { r.s.TaintGet = get }
		}},
		{"no spend is left", "task task workspace", "", func(_ *testing.T, r *memRig, _ *task) func() {
			budget := r.s.BudgetLeft
			r.s.BudgetLeft = func(string) ([]byte, error) { return []byte(`{"ok":true,"cents":0}`), nil }
			return func() { r.s.BudgetLeft = budget }
		}},
		{"the owner's policy asks about bound notes", "task task workspace", "", nil},
	} {
		test := func(t *testing.T, owner, want string) {
			r := newMemRig(t)
			r.owner(t, owner)
			tk := r.task(t, "claude")
			r.l.rootd(t, `{"type":"SUBJECT_ADD","task":"task:`+tk.id+`","subject":"task:`+other+`"}`)
			r.taint(t, ws)
			r.notes(t, tk, "before")
			scope, undo := c.scope, func() {}
			if scope == "" {
				scope = "agent/claude"
			}
			if c.set != nil {
				undo = c.set(t, r, tk)
			} else if c.scope == "" {
				r.owner(t, owner+`@id("no-bound-notes") forbid(principal, action == Agentbox::Action::"memory.write", resource) when { context.workspaceBound && !context.approved };`)
				undo = func() { r.owner(t, owner) }
			}
			var denies []ops.DenyRecord
			r.s.Deny = func(d ops.DenyRecord) string { denies = append(denies, d); return d.ID }
			epochs, kinds := map[string]any{}, strings.Fields(c.intent) // the INTENT's, as auditd has them before the write
			for _, s := range r.l.view(t, holder(tk.id)).View.Subjects {
				if kind, _, _ := strings.Cut(s.Subject, ":"); slices.Contains(kinds, kind) {
					epochs[s.Subject] = s.Epoch
				}
			}
			if len(epochs) != len(kinds) && c.intent != "none" {
				t.Fatalf("the writer's view has %v, want %s", epochs, c.intent)
			}
			before, intents := len(r.facts(t)), len(r.l.chain(t, "INTENT"))
			rep := r.write(t, tk, scope, "waits", "kestrel")
			undo()
			added := 1
			if want != quarantinedReply {
				added = 0
			}
			f := r.newest(t)
			if said(rep) != want || len(r.facts(t)) != before+added {
				t.Fatalf("the write: %s, want %s, and %d facts more", said(rep), want, len(r.facts(t))-before)
			}
			if added == 1 && (f.Title != "waits" || f.State != memory.Quarantined || f.Bound() || !f.Tainted) {
				t.Errorf("the fact is %+v", f)
			}
			r.s.sendResults()
			var has, should []string
			for _, in := range r.l.chain(t, "INTENT")[intents:] {
				if in["name"] != "memory.write" {
					continue
				}
				says := []string{params(in["taintEpochs"].(map[string]any))}
				for _, res := range r.l.chain(t, "RESULT") {
					if res["opId"] == in["opId"] {
						says = append(says, fmt.Sprint(res["status"], " ", res["errorCode"], " ", res["outputs"]))
					}
				}
				has = append(has, strings.Join(says, " "))
			}
			switch {
			case c.intent == "workspace": // the RESULT goes out later, and says only whether the write took place
				should = []string{params(epochs) + map[int]string{0: " failed", 1: " executed"}[added] + " <nil> <nil>"}
			case c.intent != "none" && added == 1:
				should = []string{fmt.Sprint(params(epochs), " executed <nil> ", map[string]any{"id": f.ID, "state": memory.Quarantined, "bound": false})}
			}
			if !slices.Equal(has, should) {
				t.Errorf("auditd has of the write %q, want %q", has, should)
			}
			if added == 0 && (len(denies) != 1 || denies[0].By != "cedar" || denies[0].Op != "memory.write" || !strings.Contains(denies[0].Detail, "no-bare-notes")) {
				t.Errorf("the records of the denial are %+v", denies)
			}
			r.notes(t, tk, "after")
		}
		t.Run(c.name, func(t *testing.T) { test(t, "", quarantinedReply) })
		t.Run(c.name+", and none may wait", func(t *testing.T) { test(t, noBare, "DENIED_POLICY cedar") })
	}
}

// #961: under an owner's policy that forbids a tainted task's notes without a binding, the last place of the epoch and an ACK that
// doesn't come change nothing about that. Of two writes for one place, the one that finds none stores nothing, and its RESULT says
// why. A clean task's write without an ACK counts as a tainted one's, as always.
func TestBoundPolicy(t *testing.T) {
	r := newMemRig(t)
	r.owner(t, noBare)
	r.taint(t, ws)
	a, b := r.task(t, "claude"), r.task(t, "claude")
	if err := os.WriteFile(r.s.Budgets, []byte("memory.bound_max_per_epoch = 2\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	r.notes(t, a, "one")
	all := r.twice(t, req("memory.write", params(map[string]any{"scope": "agent/claude", "title": "race", "body": "b"})), a, b)
	slices.Sort(all)
	fs := r.facts(t)
	if !slices.Equal(all, []string{"DENIED_POLICY cedar", "ok"}) || len(fs) != 2 || fs[1].Title != "race" || !fs[1].Bound() || fs[1].State != memory.Active {
		t.Errorf("two writes at once for the last place: %q, and the facts %+v", all, fs)
	}
	ends, want := map[any]string{}, map[any]string{}
	for _, res := range r.l.chain(t, "RESULT") {
		ends[res["opId"]] = fmt.Sprint(res["status"], " ", res["errorCode"])
	}
	for _, in := range r.l.chain(t, "INTENT") {
		want[in["opId"]] = "failed DENIED_POLICY"
	}
	for _, f := range fs {
		want[f.Meta.OpID] = "executed <nil>"
	}
	if len(want) != 3 || !maps.Equal(ends, want) || len(opRows(t, r.s)) != 0 {
		t.Errorf("the RESULTs are %q, want %q, and %v wait", ends, want, opRows(t, r.s))
	}

	r.l.signed(t, "taint.clear")
	clean := r.task(t, "claude")
	r.l.set(func(rec map[string]any, send func() error) error {
		if rec["type"] == "INTENT" {
			return audit.ErrNotSent
		}
		return send()
	})
	if rep := r.write(t, clean, "agent/claude", "clean", "b"); said(rep) != "DENIED_POLICY cedar" || len(r.facts(t)) != 2 {
		t.Errorf("a clean task's write without an ACK: %s, and the facts %+v", said(rep), r.facts(t))
	}
	r.l.set(nil)
	if rep := r.write(t, clean, "agent/claude", "clean", "b"); said(rep) != "ok" || r.newest(t).Tainted {
		t.Errorf("a clean task's write: %s, and the fact %+v", said(rep), r.newest(t))
	}
}

// #961 (B-G2, ARCHITECTURE.md §5.1): a tainted task forgets a bound fact that it can read, also another task's. The row says so and
// keeps the binding, no read finds it, and it keeps its place. Its INTENT names the workspace alone. An unbound fact of its own
// stays: policy asks about that forget as before. For a task of the next epoch the fact isn't there.
func TestBoundForget(t *testing.T) {
	r := newMemRig(t)
	first, second := r.task(t, "claude"), r.task(t, "claude")
	r.write(t, first, "agent/claude", "plain", "kestrel")
	plain := r.newest(t)
	r.taint(t, "task:"+first.id)
	notes := r.notes(t, first, "one", "two")
	forget := func(tk *task, f memory.Fact) rpcRep {
		t.Helper()
		return r.do(t, tk, "memory.forget", map[string]any{"factId": f.ID})
	}
	if got := r.own(t, second, true); !slices.Equal(got, []string{"two", "plain", "one"}) {
		t.Fatalf("a second task reads %q", got)
	}
	intents := len(r.l.chain(t, "INTENT"))
	if rep := forget(second, plain); said(rep) != "DENIED_POLICY cedar" || r.fact(t, plain.ID).State != memory.Active || len(r.l.chain(t, "INTENT")) != intents {
		t.Errorf("a tainted task's forget of a fact without a binding: %s, and it is %s", said(rep), r.fact(t, plain.ID).State)
	}
	rep := forget(second, notes[0])
	f, in := r.fact(t, notes[0].ID), r.l.chain(t, "INTENT")[intents]
	if said(rep) != "ok" || rep.Result["opId"] != f.Meta.OpID || f.State != memory.Forgotten || f.BoundTo != ws || f.BoundEpoch != notes[0].BoundEpoch || !f.Tainted || f.Changed < notes[0].Changed {
		t.Errorf("a forget of a bound fact: %s, and the row is %+v", said(rep), f)
	}
	if in["name"] != "memory.forget" || in["task"] != second.id || !reflect.DeepEqual(in["taintEpochs"], map[string]any{ws: float64(f.BoundEpoch)}) || r.l.record(t, f.Meta.OpID) != "1 [executed]" {
		t.Errorf("its INTENT is %v, and the chain has %s", in, r.l.record(t, f.Meta.OpID))
	}
	for _, tk := range []*task{first, second} {
		if got := r.own(t, tk, true); !slices.Equal(got, []string{"two", "plain"}) {
			t.Errorf("after it a task reads %q", got)
		}
	}
	if rep := forget(first, notes[0]); said(rep) != "NOT_FOUND_OR_NOT_OWNED gate" {
		t.Errorf("a second forget: %s", said(rep))
	}
	if u, err := r.s.memory.Used("claude#1", "claude", first.id, ws, f.BoundEpoch); err != nil || u.Bound != 2 {
		t.Errorf("%d facts of the epoch count (%v), want 2", u.Bound, err)
	}

	// the epoch ends between the view of a forget and its INTENT: the path starts again, and finds nothing
	n := 0
	r.l.set(func(rec map[string]any, send func() error) error {
		if rec["type"] == "INTENT" {
			if n++; n == 1 {
				r.l.signed(t, "workspace.restore")
			}
		}
		return send()
	})
	if rep := forget(second, notes[1]); said(rep) != "NOT_FOUND_OR_NOT_OWNED gate" || n != 1 {
		t.Errorf("a forget whose epoch ends: %s after %d INTENTs", said(rep), n)
	}
	r.l.set(nil)
	if f := r.fact(t, notes[1].ID); f.State != memory.Quarantined || !f.Bound() {
		t.Errorf("the fact of the old epoch is %+v", f)
	}
	if f := r.fact(t, notes[0].ID); f.State != memory.Forgotten || !f.Bound() {
		t.Errorf("the forgotten fact of the old epoch is %+v", f)
	}
	if rep := forget(r.task(t, "claude"), notes[1]); said(rep) != "NOT_FOUND_OR_NOT_OWNED gate" {
		t.Errorf("a forget in the next epoch: %s", said(rep))
	}
}

// #961 (ARCHITECTURE.md §5.1): a task that another agent's task sent binds its note to the workspace of its own agent. If only the
// workspace of that other agent is tainted, the note waits for a person, and so it does if its own is and the other's scope is
// named.
func TestBoundChild(t *testing.T) {
	r := newMemRig(t)
	parent := r.task(t, "codex")
	child := r.task(t, "codex", "claude")
	r.l.rootd(t, `{"type":"SUBJECT_ADD","task":"task:`+child.id+`","subject":"task:`+parent.id+`"}`, `{"type":"SUBJECT_ADD","task":"task:`+child.id+`","subject":"workspace:codex#2"}`)
	r.taint(t, "task:"+parent.id)
	if got := r.l.tainted(t, "task:"+child.id); !slices.Equal(got, []string{"task:" + parent.id, "workspace:codex#2"}) {
		t.Fatalf("auditd has %q of the child's subjects as tainted", got)
	}
	if rep := r.write(t, child, "agent/claude", "waits", "b"); said(rep) != quarantinedReply || r.newest(t).Bound() {
		t.Errorf("only the parent's workspace is tainted: %s, %+v", said(rep), r.newest(t))
	}
	r.taint(t, "task:"+child.id)
	f := r.notes(t, child, "note")[0]
	if w := r.l.subject(t, ws); f.BoundTo != ws || f.BoundEpoch != w.Epoch || f.First != "codex" || f.Scope != "agent/claude#1" {
		t.Errorf("the child's note is %+v, and its workspace %+v", f, w)
	}
	if rep := r.write(t, child, "agent/codex", "waits", "b"); said(rep) != quarantinedReply || r.newest(t).Bound() {
		t.Errorf("a note for the parent's agent: %s, %+v", said(rep), r.newest(t))
	}
}
