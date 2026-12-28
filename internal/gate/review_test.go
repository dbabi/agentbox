package gate

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"agentbox/internal/ids"
	"agentbox/internal/memory"
	"agentbox/internal/ops"
	"agentbox/internal/policy"
)

// put stores a fact as a task of codex wrote it into project/site, where it waits. set changes it.
func (r *memRig) put(t testing.TB, set ...func(*memory.Fact)) memory.Fact {
	t.Helper()
	now := time.Now().UnixMilli()
	f := memory.Fact{ID: ids.New(ids.Fact), Scope: "project/site", State: memory.Quarantined, Author: "codex#2", First: "codex", Title: "t", Body: "kestrel", Created: now, Changed: now,
		Meta: memory.Meta{Task: ids.New(ids.Task), Trace: trace, Chain: []string{"human:boxadmin", "agent:codex"}, OpID: ids.New(ids.Op)}}
	for _, s := range set {
		s(&f)
	}
	if full, err := r.s.memory.Put(f, memory.Limits{Rows: 1 << 20, Bytes: 1 << 30, File: 1 << 30, Bound: 1 << 20}); full != nil || err != nil {
		t.Fatal(full, err)
	}
	return f
}

func tainted(f *memory.Fact)   { f.Tainted = true }
func forgotten(f *memory.Fact) { f.State = memory.Forgotten }
func expired(f *memory.Fact)   { f.Expires = f.Created - 1 }
func released(f *memory.Fact)  { f.State, f.ApprovedBy = memory.Active, "boxadmin:ssh" }

// claudes is a fact of claude's own.
func claudes(f *memory.Fact) {
	f.Scope, f.Author, f.First, f.Meta.Chain = "agent/claude#1", "claude#1", "claude", []string{"agent:claude"}
}

// bound is a fact of claude's own that belongs to one taint epoch of its workspace (#961).
func bound(f *memory.Fact) { claudes(f); tainted(f); f.BoundTo, f.BoundEpoch = ws, 7 }

func scoped(scope string) func(*memory.Fact) { return func(f *memory.Fact) { f.Scope = scope } }
func says(title, body string) func(*memory.Fact) {
	return func(f *memory.Fact) { f.Title, f.Body = title, body }
}

// row is each column of the fact id, as the table has it, or nil.
func (r *memRig) row(t testing.TB, id string) map[string]any {
	t.Helper()
	rows, err := r.db.Read().Query(`SELECT * FROM facts WHERE id = ?`, id)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	if !rows.Next() {
		return nil
	}
	cols, err := rows.Columns()
	if err != nil {
		t.Fatal(err)
	}
	vals, to := make([]any, len(cols)), make([]any, len(cols))
	for i := range vals {
		to[i] = &vals[i]
	}
	if err := rows.Scan(to...); err != nil {
		t.Fatal(err)
	}
	row := map[string]any{}
	for i, c := range cols {
		row[c] = vals[i]
	}
	return row
}

// changed is the columns that differ between two rows, sorted.
func changed(a, b map[string]any) (out []string) {
	for c := range a {
		if a[c] != b[c] {
			out = append(out, c)
		}
	}
	slices.Sort(out)
	return out
}

// refused is a refusal as "word: sentence (detail)", or "ok".
func refused(rep map[string]any) string {
	if rep["ok"] == true {
		return "ok"
	}
	s := fmt.Sprintf("%v: %v", rep["reason"], rep["error"])
	if d, ok := rep["detail"]; ok {
		s += fmt.Sprintf(" (%v)", d)
	}
	return s
}

// decision is the args of a decision on f.
func decision(f memory.Fact) map[string]any {
	return map[string]any{"factId": f.ID, "bodyHash": f.BodyHash(), "approvedBy": "boxadmin:ssh"}
}

func with(m map[string]any, k string, v any) map[string]any {
	out := map[string]any{k: v}
	for key, val := range m {
		if key != k {
			out[key] = val
		}
	}
	return out
}

// #958: memory.list gives each fact that waits once and in the order of its write, whatever its id and its date say, over as
// many answers as that takes. None is larger than 64 KiB on the socket. A row has what the contract names and no more: no
// number of an agent in the scope, nothing of the text but the title, and no word of a binding.
func TestMemoryList(t *testing.T) {
	r := newMemRig(t)
	var want []string
	add := func(id string, set ...func(*memory.Fact)) {
		want = append(want, r.put(t, append(set, func(f *memory.Fact) {
			if id != "" {
				f.ID = id
			}
		})...).ID)
	}
	add("fact_01JF0000000000000000000009") // these two in one millisecond, the later write with the lower id
	add("fact_01JF0000000000000000000001", func(f *memory.Fact) { f.Created -= 1000 * 3600 * 1000 })
	for i := range 498 {
		add("", says(strings.Repeat("\x01", ops.MaxTitle), fmt.Sprint(i))) // six bytes for each byte
	}
	// list is what the pages behind after hold, and how many there are
	list := func(args map[string]any) (got []string, pages int, last map[string]any) {
		t.Helper()
		for more := true; more; pages++ {
			rep := r.human(t, "memory.list", args)
			line, err := json.Marshal(rep)
			if err != nil || rep["ok"] != true || len(line) > 64<<10 {
				t.Fatalf("an answer of %d bytes: %.200s (%v)", len(line), line, err)
			}
			for _, f := range rep["facts"].([]any) {
				got = append(got, f.(map[string]any)["id"].(string))
			}
			if more = rep["more"].(bool); more {
				args = with(args, "after", got[len(got)-1])
			}
			last = rep
		}
		return got, pages, last
	}
	got, pages, rep := list(nil)
	if !slices.Equal(got, want) || pages < 5 || rep["ended"] != nil {
		t.Errorf("%d facts over %d pages, want %d in their order; ended: %v", len(got), pages, len(want), rep["ended"])
	}

	r = newMemRig(t)
	two := says("two", "é")
	waits, note, mine := r.put(t, tainted, two, func(f *memory.Fact) { f.Expires = f.Created + 1e9 }), r.put(t, bound), r.put(t, claudes, two)
	gone := r.put(t, forgotten)
	row := func(f memory.Fact, scope, expires string) string {
		return fmt.Sprintf(`{"id":%q,"scope":%q,"state":%q,"tainted":%v,"author":%q,"task":%q,"createdAt":%d%s,"bytes":%d,"title":%q}`,
			f.ID, scope, f.State, f.Tainted, f.Author, f.Meta.Task, f.Created, expires, len(f.Body), f.Title)
	}
	first, own := row(waits, "project/site", fmt.Sprintf(`,"expiresAt":%d`, waits.Expires)), row(mine, "agent/claude", "")
	for _, c := range []struct{ line, want string }{
		{`{"call":"memory.list"}`, `{"ended":1,"facts":[` + first + `,` + own + `],"more":false,"ok":true}`},
		{`{"call":"memory.list","agent":"codex"}`, `{"facts":[` + first + `],"more":false,"ok":true}`},
		{`{"call":"memory.list","agent":"claude","after":"` + waits.ID + `"}`, `{"ended":1,"facts":[` + own + `],"more":false,"ok":true}`},
		{`{"call":"memory.list","agent":"cod"}`, `{"facts":[],"more":false,"ok":true}`},
		{`{"call":"memory.list","all":true}`, `{"facts":[` + first + `,` + row(note, "agent/claude", "") + `,` + own + `,` + row(gone, "project/site", "") + `],"more":false,"ok":true}`},
		{`{"call":"memory.list","after":"` + fact + `"}`, `{"error":"no such fact","ok":false,"reason":"no_fact"}`},
		{`{"call":"memory.list","agent":"Codex"}`, `{"error":"bad request","ok":false}`},
		{`{"call":"memory.list","after":"x"}`, `{"error":"bad request","ok":false}`},
	} {
		if got, err := json.Marshal(r.s.Control([]byte(c.line))); string(got) != c.want {
			t.Errorf("%s gives\n%s\nwant\n%s (%v)", c.line, got, c.want, err)
		}
	}
}

// #958: memory.get gives a fact in each state, with all that a person needs to decide, and nothing of a fact that is gone.
func TestMemoryGet(t *testing.T) {
	r := newMemRig(t)
	for name, f := range map[string]memory.Fact{
		"in quarantine": r.put(t, tainted), "released": r.put(t, released), "forgotten": r.put(t, forgotten), "expired": r.put(t, expired), "bound": r.put(t, bound),
		"for another agent": r.put(t, scoped("agent/claude")), "with a full body of what JSON escapes": r.put(t, says("<", strings.Repeat("<", ops.MaxBody))),
	} {
		want := map[string]any{"id": f.ID, "scope": map[bool]string{true: "agent/claude", false: "project/site"}[strings.HasPrefix(f.Scope, "agent/")], "state": f.State,
			"tainted": f.Tainted, "author": f.Author, "task": f.Meta.Task, "createdAt": f.Created, "bytes": len(f.Body), "title": f.Title, "chain": f.Meta.Chain, "trace": trace,
			"bound": name == "bound", "bodyHash": sum(f.Body), "body": f.Body}
		if f.Expires != 0 {
			want["expiresAt"] = f.Expires
		}
		if f.ApprovedBy != "" {
			want["approvedBy"] = f.ApprovedBy
		}
		got, err := json.Marshal(r.human(t, "memory.get", map[string]any{"factId": f.ID}))
		if whole := params(map[string]any{"ok": true, "fact": want}); string(got) != whole || err != nil {
			t.Errorf("a fact %s:\n%.2000s\nwant\n%.2000s", name, got, whole)
		}
	}
	for id, want := range map[string]string{fact: "no_fact: no such fact", "x": "<nil>: bad request", "": "<nil>: bad request"} {
		if got := refused(r.human(t, "memory.get", map[string]any{"factId": id})); got != want {
			t.Errorf("a get of %q: %s", id, got)
		}
	}
}

// #958: a release changes the state, who released the fact and when, and it ends a binding. A fact that another agent sent gets
// the number of the agent that has the name now. Nothing else changes, and nothing at all where the release is refused. The
// test reads the whole row of the table. A reject changes the state and the time alone.
func TestMemoryDecisions(t *testing.T) {
	r := newMemRig(t)
	const release, reject = "memory.release", "memory.reject"
	who, bind := []string{"approved_by", "changed_at", "state"}, []string{"approved_by", "changed_at", "state", "ws_epoch", "ws_subject"}
	state := []string{"changed_at", "state"}
	for _, c := range []struct {
		name, call string
		f          memory.Fact
		args       map[string]any // instead of those of the fact
		want       string
		changes    []string
		scope      string // after it, if it changes
	}{
		{"a tainted fact", release, r.put(t, tainted), nil, "ok", who, ""},
		{"a clean fact", release, r.put(t, claudes), nil, "ok", who, ""},
		{"a bound fact", release, r.put(t, bound), nil, "ok", bind, ""},
		{"a fact for another agent", release, r.put(t, scoped("agent/claude")), nil, "ok", []string{"approved_by", "changed_at", "scope", "state"}, "agent/claude#1"},
		{"a fact for an agent that there isn't", release, r.put(t, scoped("agent/nobody")), nil, "no_agent: no such active agent", nil, ""},
		{"a fact of a removed agent, whose name another has", release, r.put(t, claudes, func(f *memory.Fact) { f.Scope, f.Author = "agent/claude#9", "claude#9" }), nil, "no_agent: no such active agent", nil, ""},
		{"an active fact", release, r.put(t, released), nil, "not_quarantined: the state of the fact doesn't allow this: active", nil, ""},
		{"a forgotten fact", release, r.put(t, forgotten), nil, "not_quarantined: the state of the fact doesn't allow this: forgotten", nil, ""},
		{"an expired fact", release, r.put(t, expired), nil, "not_quarantined: the state of the fact doesn't allow this: expired", nil, ""},
		{"an unknown fact", release, r.put(t), map[string]any{"factId": fact, "bodyHash": sum("kestrel"), "approvedBy": "boxadmin:ssh"}, "no_fact: no such fact", nil, ""},
		{"another body", release, r.put(t), map[string]any{"bodyHash": sum("Kestrel"), "approvedBy": "boxadmin:ssh"}, "no_fact: no such fact", nil, ""},
		{"no hash", release, r.put(t), map[string]any{"approvedBy": "boxadmin:ssh"}, "<nil>: bad request", nil, ""},
		{"no signer", release, r.put(t), map[string]any{"bodyHash": sum("kestrel")}, "<nil>: bad request", nil, ""},
		{"a phone", release, r.put(t), map[string]any{"bodyHash": sum("kestrel"), "approvedBy": "boxadmin:passkey"}, "<nil>: bad request", nil, ""},

		{"a fact that waits", reject, r.put(t, tainted), nil, "ok", state, ""},
		{"a fact for another agent", reject, r.put(t, scoped("agent/nobody")), nil, "ok", state, ""},
		{"an active fact", reject, r.put(t, released), nil, "ok", state, ""},
		{"an active bound fact", reject, r.put(t, bound, func(f *memory.Fact) { f.State = memory.Active }), nil, "ok", state, ""},
		{"a forgotten fact", reject, r.put(t, forgotten), nil, "not_quarantined: the state of the fact doesn't allow this: forgotten", nil, ""},
		{"an expired fact", reject, r.put(t, expired), nil, "not_quarantined: the state of the fact doesn't allow this: expired", nil, ""},
		{"another body", reject, r.put(t), map[string]any{"bodyHash": sum("Kestrel")}, "no_fact: no such fact", nil, ""},
		{"no hash", reject, r.put(t), map[string]any{}, "<nil>: bad request", nil, ""},

		{"another body", "memory.purge", r.put(t), map[string]any{"bodyHash": sum("Kestrel")}, "no_fact: no such fact", nil, ""},
		{"no hash, and no purge has begun", "memory.purge", r.put(t), map[string]any{}, "no_fact: no such fact", nil, ""},
		{"half a hash", "memory.purge", r.put(t), map[string]any{"bodyHash": sum("kestrel")[:32]}, "<nil>: bad request", nil, ""},
	} {
		r.sql(t, `UPDATE facts SET changed_at = 5 WHERE id = ?`, c.f.ID)
		before, all := r.row(t, c.f.ID), len(r.facts(t))
		args := decision(c.f)
		if c.args != nil {
			args = c.args
			if args["factId"] == nil {
				args = with(args, "factId", c.f.ID)
			}
		}
		rep, after := r.human(t, c.call, args), map[string]any(nil)
		if after = r.row(t, c.f.ID); after == nil || len(r.facts(t)) != all {
			t.Fatalf("%s of %s: the fact is gone", c.call, c.name)
		}
		if got := refused(rep); got != c.want || !slices.Equal(changed(before, after), c.changes) {
			t.Errorf("%s of %s: %s, and it changes %v; want %s and %v", c.call, c.name, got, changed(before, after), c.want, c.changes)
		}
		if c.want != "ok" {
			continue
		}
		want := map[string]string{release: memory.Active, reject: memory.Forgotten}[c.call]
		if rep["state"] != want || after["state"] != want || after["changed_at"].(int64) <= 5 || c.call == release && after["approved_by"] != "boxadmin:ssh" || c.scope != "" && after["scope"] != c.scope {
			t.Errorf("%s of %s: %v, and the row %v", c.call, c.name, rep, after)
		}
	}
}

// #958: a person can release only what policy lets its writer write: Cedar decides once more, about the writer and its scope,
// with the fact's taint. An Ask is no obstacle, because the person has signed. Without the forbid the same release passes, and
// with no policy at all none does.
func TestMemoryReleasePolicy(t *testing.T) {
	r := newMemRig(t)
	load := func(text string) *policy.Set {
		t.Helper()
		set, err := policy.Load([]byte(text))
		if err != nil {
			t.Fatal(err)
		}
		return set
	}
	standing := r.put(t, scoped("procedural"))
	if got := refused(r.human(t, "memory.release", decision(standing))); got != "DENIED_POLICY: nothing changed; agentboxd's journal says why" || r.fact(t, standing.ID).State != memory.Quarantined {
		t.Errorf("a release of standing text: %s, and it is %s", got, r.fact(t, standing.ID).State)
	}
	all := r.s.Policy.Load()
	for what, forbid := range map[string]string{
		"the writer": `principal == Agentbox::Agent::"codex"`, "its scope": `resource == Agentbox::MemoryScope::"project/site"`, "taint": `context.tainted`, "its chain": `context.hop == 0`,
	} {
		f := r.put(t, tainted)
		r.s.Policy.Store(load(`@id("no") forbid(principal, action == Agentbox::Action::"memory.write", resource) when { ` + forbid + ` };`))
		if got := refused(r.human(t, "memory.release", decision(f))); !strings.HasPrefix(got, "DENIED_POLICY: ") || r.fact(t, f.ID).State != memory.Quarantined {
			t.Errorf("a forbid of %s: %s, and the fact is %s", what, got, r.fact(t, f.ID).State)
		}
		r.s.Policy.Store(nil)
		if got := refused(r.human(t, "memory.release", decision(f))); !strings.HasPrefix(got, "POLICY_ERROR: ") || r.fact(t, f.ID).State != memory.Quarantined {
			t.Errorf("no policy: %s, and the fact is %s", got, r.fact(t, f.ID).State)
		}
		r.s.Policy.Store(all)
		if got := refused(r.human(t, "memory.release", decision(f))); got != "ok" || r.fact(t, f.ID).State != memory.Active {
			t.Errorf("without the forbid: %s, and the fact is %s", got, r.fact(t, f.ID).State)
		}
	}
	// what Cedar gets, once for a fact that a chain of two agents wrote
	var got policy.Input
	r.s.Decide = func(set *policy.Set, in policy.Input) policy.Decision { got = in; return set.Authorize(in) }
	f := r.put(t, tainted, scoped("agent/claude"), func(f *memory.Fact) { f.Meta.Chain = []string{"human:boxadmin", "agent:gemini", "agent:codex"} })
	if rep := refused(r.human(t, "memory.release", decision(f))); rep != "ok" {
		t.Fatal(rep)
	}
	if want, err := ops.NewCtx(false, true, false, false, 1, 0, "codex"); err != nil || got.Op != "memory.write" || !slices.Equal(got.Chain, f.Meta.Chain) || got.Ctx != want || got.Resource.ID != "agent/claude" {
		t.Errorf("Cedar decides on %+v, want the context %+v (%v)", got, want, err)
	}
}

// #958, #34: what a clean task reads tells it nothing of the tainted facts that a person released: the reply is the same bytes.
// The reply has a clean fact, raise shows another task all 20, and one more clean fact does change the bytes.
func TestMemoryReleaseUnseen(t *testing.T) {
	r := newMemRig(t)
	reader, second := r.task(t, "claude"), r.task(t, "codex")
	put := func(title string, set ...func(*memory.Fact)) memory.Fact {
		return r.put(t, append(set, says(title, "a kestrel"))...)
	}
	r.release(t, put("clean"))
	var dirty []memory.Fact
	for i := range 20 {
		dirty = append(dirty, put(fmt.Sprint("tainted ", i), tainted))
	}
	forms := []map[string]any{{"scope": "project/site"}, {"scope": "project/site", "query": "kestrel"}}
	read := func() (out []string) {
		for _, a := range forms {
			out = append(out, r.line(reader, "memory.read", a))
		}
		return out
	}
	before := read()
	for _, f := range dirty {
		r.release(t, f)
	}
	if after := read(); !slices.Equal(after, before) || !strings.Contains(before[0], `"title":"clean"`) || len(r.l.tainted(t, "task:"+reader.id)) != 0 {
		t.Errorf("after 20 releases a clean task reads\n%s\nand before\n%s", after, before)
	}
	last := put("clean 21")
	r.release(t, last)
	if after := read(); after[0] == before[0] || after[1] == before[1] {
		t.Error("a clean fact that is released changes nothing that a task reads")
	}
	rep := r.do(t, second, "memory.read", map[string]any{"scope": "project/site", "raise": true})
	if got := titles(t, rep); len(got) != 20 || got[0] != "clean 21" || got[19] != "tainted 1" || rep.Result["result"].(map[string]any)["more"] != true {
		t.Errorf("with raise another task reads %v", got)
	}
}

// #958: memory.counts equals what the plain list shows of each writer, with an expired, a released, a forgotten and an ended
// bound fact beside it. rows and bytes are those that the writer's own limits count.
func TestMemoryCounts(t *testing.T) {
	r := newMemRig(t)
	var all []memory.Fact
	for _, who := range []func(*memory.Fact){claudes, func(*memory.Fact) {}} {
		for _, set := range []func(*memory.Fact){tainted, func(*memory.Fact) {}, expired, released, forgotten} {
			all = append(all, r.put(t, who, set, says("title", "é")))
		}
	}
	all = append(all, r.put(t, bound), r.put(t, claudes, func(f *memory.Fact) { f.First = "gemini" }))
	rep := r.human(t, "memory.counts", nil)
	authors, ok := rep["authors"].(map[string]any)
	if !ok || len(authors) != 2 {
		t.Fatalf("the counts are %v", rep)
	}
	for author, c := range authors {
		name, waiting, rows, size := unnumbered(author), 0, 0, 0
		for _, f := range r.human(t, "memory.list", map[string]any{"agent": name})["facts"].([]any) {
			if f.(map[string]any)["author"] == author {
				waiting++
			}
		}
		for _, f := range all {
			if f.Author == author && f.First == name {
				rows, size = rows+1, size+len(f.Title)+len(f.Body)
			}
		}
		if got, want := fmt.Sprint(c), fmt.Sprint(map[string]any{"waiting": waiting, "rows": rows, "bytes": size}); got != want || waiting < 2 {
			t.Errorf("%s has %v, and its list and its facts %v", author, got, want)
		}
		u, err := r.s.memory.Used(author, name, other, "", 0)
		if err != nil || fmt.Sprint(u.Rows, u.Bytes) != fmt.Sprint(rows, size) {
			t.Errorf("the limits of %s count %+v (%v)", author, u, err)
		}
	}
}

// #958: a purge that can't write the file anew says why. The fact is gone all the same, and memory.get says what has to be
// done. The same call without a hash ends it, or the next sweep does. One that can't delete the fact changes nothing. The store
// has a test of each reason (TestPurgeIncomplete).
func TestMemoryPurge(t *testing.T) {
	defer log.SetOutput(os.Stderr)
	defer func(n int64) { memory.VacuumMax = n }(memory.VacuumMax)
	const open = "purge_incomplete: old bytes may remain, run it again"
	for _, again := range []string{"the call", "the sweep"} {
		var out journal
		log.SetOutput(&out)
		r := newMemRig(t)
		f, stays := r.put(t, says("t", "a kestrel in the harbour")), r.put(t)
		get := func() string { return refused(r.human(t, "memory.get", map[string]any{"factId": f.ID})) }
		end := func() string {
			if again == "the sweep" {
				r.s.sweep(time.Now())
				return get()
			}
			return refused(r.human(t, "memory.purge", map[string]any{"factId": f.ID}))
		}
		r.sql(t, `CREATE TRIGGER no BEFORE INSERT ON purges BEGIN SELECT RAISE(ABORT, 'the disk is full'); END`)
		if got := refused(r.human(t, "memory.purge", decision(f))); got != "EFFECT_FAILED: nothing changed; agentboxd's journal says why" || get() != "ok" {
			t.Errorf("a purge whose first step fails: %s, and a get: %s", got, get())
		}
		r.sql(t, `DROP TRIGGER no`)

		memory.VacuumMax = 1
		if got := refused(r.human(t, "memory.purge", decision(f))); got != open+" (memory.db has over 128 MiB in use)" || get() != open || r.row(t, f.ID) != nil {
			t.Errorf("a purge with too much in use: %s, and a get: %s", got, get())
		}
		if got := end(); !strings.HasPrefix(got, open) {
			t.Errorf("%s while as much is in use: %s", again, got)
		}
		if again == "the sweep" && !strings.Contains(out.String(), "sweep: old bytes of purged facts may remain until the next sweep: "+f.ID+": ") {
			t.Errorf("a sweep that can't end a purge logs %s", &out)
		}
		memory.VacuumMax = 1 << 30
		if got := end(); got != map[string]string{"the call": "ok", "the sweep": "no_fact: no such fact"}[again] || get() != "no_fact: no such fact" || r.row(t, stays.ID) == nil {
			t.Errorf("%s after that: %s, then a get: %s, and the other fact is %v", again, got, get(), r.row(t, stays.ID))
		}
		if again == "the sweep" && !strings.Contains(out.String(), "the purges that had begun are done: "+f.ID+"\n") {
			t.Errorf("a sweep that ends a purge logs %s", &out)
		}
		if got := refused(r.human(t, "memory.purge", map[string]any{"factId": f.ID})); got != "no_fact: no such fact" {
			t.Errorf("a purge that is done, once more: %s", got)
		}
		if got := refused(r.human(t, "memory.purge", decision(f))); got != "ok" { // as when the sweep took the fact since the person signed
			t.Errorf("a purge of a fact that is gone: %s", got)
		}
		if strings.Contains(out.String(), "harbour") {
			t.Errorf("the journal has the text: %s", &out)
		}
	}
}

// #958: agentboxd ends the purges that had begun only once it is ready, and while a slow disk holds that up every other op works.
// Those on memory say so at once or after 10 s, and none hangs: a read, a write, a list, a removal of an agent. Then they
// work again. The test holds the purge, and the clock is a bubble's.
func TestMemoryPurgeAtStart(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		time.Sleep(time.Until(time.Date(2026, 12, 25, 0, 0, 0, 0, time.UTC)))
		r := newMemRig(t)
		tk := r.task(t, "claude")
		r.write(t, tk, "agent/claude", "mine", "kestrel")
		f := r.put(t)
		r.sql(t, `INSERT INTO purges(id, at) VALUES(?, 1)`, fact)
		r.start(t)
		held, let := make(chan struct{}), make(chan struct{})
		r.s.memory.Hold = func() { close(held); <-let }
		ctx, cancel := context.WithCancel(context.Background())
		kept := make(chan struct{})
		go func() { defer close(kept); r.s.Keep(ctx) }()
		<-held
		const status = `{"asks":{"max":3,"used":0,"granted":0,"open":0,"openBatch":0,"left":3},"taint":{"tainted":false,"workspaceBound":false},"open":[]}`
		r.s.Forward = func(map[string]any) ([]byte, error) { return []byte(`{"ok":true,"result":` + status + `}`), nil }
		if rep := r.do(t, tk, "ask.status", map[string]any{}); rep.Result["asks"] == nil {
			t.Errorf("ask.status during the purge: %+v", rep)
		}
		began := time.Now()
		const no, busy = "BROKER_UNAVAILABLE{gate} forwarder", "gate_unavailable: agentboxd doesn't answer; try again"
		for what, op := range map[string]func() string{
			"a read":    func() string { return said(r.do(t, tk, "memory.read", map[string]any{"scope": "agent/claude"})) },
			"a write":   func() string { return said(r.write(t, tk, "agent/claude", "t", "b")) },
			"a list":    func() string { return refused(r.human(t, "memory.list", nil)) },
			"a get":     func() string { return refused(r.human(t, "memory.get", map[string]any{"factId": f.ID})) },
			"a release": func() string { return refused(r.human(t, "memory.release", decision(f))) },
		} {
			t0 := time.Now()
			if got := op(); got != map[bool]string{true: no, false: busy}[what == "a read" || what == "a write"] || time.Since(t0) > useMax {
				t.Errorf("%s during the purge: %s, after %v", what, got, time.Since(t0))
			}
		}
		if rep := r.s.Control([]byte(`{"call":"agent.retire","agent":"gemini","n":3}`)); rep["ok"] != false {
			t.Errorf("a removal during the purge: %v", rep)
		}
		if time.Since(began) < factWait {
			t.Error("nothing waited for the purge")
		}
		close(let)
		synctest.Wait()
		if got := titles(t, r.do(t, tk, "memory.read", map[string]any{"scope": "agent/claude"})); !slices.Equal(got, []string{"mine"}) {
			t.Errorf("a read after the purge gives %v", got)
		}
		if got := said(r.write(t, tk, "agent/claude", "t", "b")); got != "ok" {
			t.Errorf("a write after the purge: %s", got)
		}
		if n := purges(t, r); n != 0 || r.row(t, f.ID)["state"] != memory.Quarantined {
			t.Errorf("%d purges are left, and the fact that nobody could release is %v", n, r.row(t, f.ID))
		}
		cancel()
		<-kept
	})
}

// useMax is the longest that an op may wait for a purge: for its turn, and then for the file.
const useMax = 21 * time.Second

func purges(t testing.TB, r *memRig) (n int) {
	t.Helper()
	if err := r.db.Read().QueryRow(`SELECT count(*) FROM purges`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// #958: memory.get waits for a change that runs. When rootd gets no answer to a release and asks how that ended, the answer
// is the end, not what was before. The test sees that the get waits.
func TestMemoryGetWaits(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		time.Sleep(time.Until(time.Date(2026, 12, 25, 0, 0, 0, 0, time.UTC)))
		r := newMemRig(t)
		f := r.put(t)
		in, let := make(chan struct{}), make(chan struct{})
		r.s.Decide = func(set *policy.Set, p policy.Input) policy.Decision { close(in); <-let; return set.Authorize(p) }
		released, got := make(chan map[string]any, 1), make(chan map[string]any, 1)
		go func() { released <- r.human(t, "memory.release", decision(f)) }()
		<-in
		go func() { got <- r.human(t, "memory.get", map[string]any{"factId": f.ID}) }()
		synctest.Wait()
		select {
		case rep := <-got:
			t.Errorf("a get in the middle of a release: %v", rep)
			got <- rep
		default:
		}
		close(let)
		rel, rep := <-released, <-got
		if fact, _ := rep["fact"].(map[string]any); rel["ok"] != true || fact["state"] != memory.Active || fact["approvedBy"] != "boxadmin:ssh" {
			t.Errorf("the release: %v, and the get after it: %v", rel, rep)
		}
	})
}

// #958: a decision waits at most 10 s for its turn, and a purge a minute: an approver has signed it, and would have to sign again.
func TestMemoryTurn(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		time.Sleep(time.Until(time.Date(2026, 12, 25, 0, 0, 0, 0, time.UTC)))
		r := newMemRig(t)
		f, twin := r.put(t), r.put(t)
		unlock, err := r.s.lockFacts(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		purged, began := make(chan string, 1), time.Now()
		go func() { purged <- refused(r.human(t, "memory.purge", decision(f))) }()
		if got := refused(r.human(t, "memory.reject", decision(twin))); got != "gate_unavailable: agentboxd doesn't answer; try again" || time.Since(began) != 10*time.Second {
			t.Errorf("a reject that gets no turn, after %v: %s", time.Since(began), got)
		}
		time.Sleep(49 * time.Second)
		unlock()
		if got := <-purged; got != "ok" {
			t.Errorf("a purge whose turn comes after 59 s: %s", got)
		}
	})
}

// #958: a memory.read that waits for auditd doesn't hold up a purge: it has read by then. The purge ends, no file of agentboxd's
// has the text that a task wrote, and the reader gets what it had read once auditd has its taint.
func TestMemoryPurgeBesideRead(t *testing.T) {
	r := newMemRig(t)
	writer, tk := r.task(t, "codex"), r.task(t, "claude")
	r.taint(t, "task:"+writer.id)
	r.write(t, writer, "project/site", "poison", "a kestrel in the harbour")
	f := r.newest(t)
	r.release(t, f)
	files := func() (in []string) {
		all, err := os.ReadDir(r.dir)
		if err != nil {
			t.Fatal(err)
		}
		for _, e := range all {
			if b, _ := os.ReadFile(filepath.Join(r.dir, e.Name())); bytes.Contains(b, []byte("harbour")) {
				in = append(in, e.Name())
			}
		}
		return in
	}
	if in := files(); len(in) == 0 {
		t.Error("before the purge no file has the text")
	}
	held, let := make(chan struct{}), make(chan struct{})
	r.l.set(func(rec map[string]any, send func() error) error {
		err := send()
		if rec["type"] == "READ_INTENT" {
			close(held)
			<-let
		}
		return err
	})
	read := make(chan rpcRep, 1)
	go func() {
		var rep rpcRep
		json.Unmarshal(r.s.call(tk, []byte(req("memory.read", `{"scope":"project/site","raise":true}`))), &rep)
		read <- rep
	}()
	<-held
	if got := refused(r.human(t, "memory.purge", decision(f))); got != "ok" {
		t.Errorf("a purge while a read waits for auditd: %s", got)
	}
	if in := files(); in != nil {
		t.Errorf("after the purge %v have the text", in)
	}
	select {
	case rep := <-read:
		t.Errorf("the read is answered before auditd has it: %+v", rep)
		read <- rep
	default:
	}
	close(let)
	if got := titles(t, <-read); !slices.Equal(got, []string{"poison"}) {
		t.Errorf("the read gives %v", got)
	}
	if got := titles(t, r.do(t, tk, "memory.read", map[string]any{"scope": "project/site", "raise": true})); len(got) != 0 {
		t.Errorf("a read after the purge gives %v", got)
	}
}

// #958: an answer never passes for a decision: an error of the file's in a list or a get is no empty list and no missing fact.
func TestMemoryHumanErrors(t *testing.T) {
	r := newMemRig(t)
	f := r.put(t)
	r.sql(t, `UPDATE facts SET meta = '{"chain":5}' WHERE id = ?`, f.ID)
	const no = "gate_unavailable: agentboxd doesn't answer; try again"
	for call, want := range map[string]string{"memory.list": no, "memory.get": no, "memory.release": "EFFECT_FAILED: nothing changed; agentboxd's journal says why",
		"memory.reject": "EFFECT_FAILED: nothing changed; agentboxd's journal says why"} {
		args := decision(f)
		if call == "memory.list" {
			args = nil
		}
		if got := refused(r.human(t, call, args)); got != want {
			t.Errorf("%s of a fact whose meta is damaged: %s", call, got)
		}
	}
	if err := r.db.Write(context.Background(), func(tx *sql.Tx) error { _, err := tx.Exec(`ALTER TABLE facts RENAME TO f`); return err }); err != nil {
		t.Fatal(err)
	}
	of := map[string]any{"agent": "claude", "n": 1, "epoch": 7}
	for call, args := range map[string]map[string]any{"memory.list": nil, "memory.get": {"factId": f.ID}, "memory.counts": nil, "memory.bound": of, "memory.digest": of} {
		if got := refused(r.human(t, call, args)); got != no {
			t.Errorf("%s with no table: %s", call, got)
		}
	}
	r.s.memory = nil // as in the services that have no facts
	if rep := r.s.Control([]byte(`{"call":"memory.list"}`)); rep["error"] != "unknown call" {
		t.Errorf("a service with no shared memory: %v", rep)
	}
}
