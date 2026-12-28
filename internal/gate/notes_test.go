package gate

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"

	"agentbox/internal/memory"
)

func active(f *memory.Fact) { f.State = memory.Active }
func inEpoch(epoch int64) func(*memory.Fact) {
	return func(f *memory.Fact) { f.BoundEpoch = epoch }
}

// #963: memory.bound gives each fact that counts for a workspace at an epoch, and memory.digest counts the workspace's facts since
// one and names them by a short hash. Neither gives a word of a text, and neither says less than all: a call that names no
// workspace or no epoch is refused, and so is one after what is no fact.
func TestMemoryNotes(t *testing.T) {
	r := newMemRig(t)
	older := r.put(t, bound, forgotten, inEpoch(6), says("older", "falcon"))
	first := r.put(t, bound, active, says("title", "kestrel"))
	r.put(t, claudes, tainted, says("no binding", "merlin"))
	r.put(t, bound, active, says("another workspace", "osprey"), func(f *memory.Fact) { f.BoundTo = "workspace:claude#2" })
	second := r.put(t, bound, forgotten, says("", "é\n"))
	ended := r.put(t, bound, says("ended", "harrier")) // it waits, as after the end of its epoch
	full := func(f memory.Fact) string {
		return fmt.Sprintf(`{"id":%q,"bodySha256":%q,"bodyLen":%d,"titleSha256":%q,"titleLen":%d,"state":%q,"createdAt":%d}`, f.ID, sum(f.Body), len(f.Body), sum(f.Title), len(f.Title), f.State, f.Created)
	}
	short := func(f memory.Fact) string { return fmt.Sprintf(`{"hash":%q,"len":%d}`, sum(f.Body)[:8], len(f.Body)) }
	const bad = `{"error":"bad request","ok":false}`
	for _, c := range []struct{ line, want string }{
		{`{"call":"memory.bound","agent":"claude","n":1,"epoch":7}`, `{"facts":[` + full(second) + `,` + full(first) + `],"ok":true}`},
		{`{"call":"memory.bound","agent":"claude","n":1,"epoch":6}`, `{"facts":[` + full(older) + `],"ok":true}`},
		{`{"call":"memory.bound","agent":"claude","n":1,"epoch":8}`, `{"facts":[],"ok":true}`},
		{`{"call":"memory.bound","agent":"claude","n":999,"epoch":7}`, `{"facts":[],"ok":true}`},
		{`{"call":"memory.bound","agent":"codex","n":1,"epoch":7}`, `{"facts":[],"ok":true}`},
		{`{"call":"memory.bound","agent":"claude","n":1}`, bad},
		{`{"call":"memory.bound","agent":"claude","n":1,"epoch":-7}`, bad},
		{`{"call":"memory.bound","agent":"claude","epoch":7}`, bad},
		{`{"call":"memory.bound","agent":"claude","n":1000,"epoch":7}`, bad},
		{`{"call":"memory.bound","agent":"claude","n":-1,"epoch":7}`, bad},
		{`{"call":"memory.bound","agent":"claude#1","n":1,"epoch":7}`, bad},
		{`{"call":"memory.bound","n":1,"epoch":7}`, bad},

		{`{"call":"memory.digest","agent":"claude","n":1}`, `{"count":4,"facts":[` + strings.Join([]string{short(ended), short(second), short(first), short(older)}, ",") + `],"last":"` + ended.ID + `","ok":true}`},
		{`{"call":"memory.digest","agent":"claude","n":1,"after":"` + first.ID + `"}`, `{"count":2,"facts":[` + short(ended) + `,` + short(second) + `],"last":"` + ended.ID + `","ok":true}`},
		{`{"call":"memory.digest","agent":"claude","n":1,"after":"` + ended.ID + `"}`, `{"count":0,"facts":[],"ok":true}`},
		{`{"call":"memory.digest","agent":"claude","n":3}`, `{"count":0,"facts":[],"ok":true}`},
		{`{"call":"memory.digest","agent":"claude","n":1,"after":"` + first.ID + `x"}`, bad},
		{`{"call":"memory.digest","agent":"claude","n":1,"after":"task_01JF0000000000000000000001"}`, bad},
		{`{"call":"memory.digest","agent":"claude"}`, bad},
		{`{"call":"memory.digest","agent":"","n":1}`, bad},
	} {
		if got, err := json.Marshal(r.s.Control([]byte(c.line))); string(got) != c.want || err != nil {
			t.Errorf("%s gives\n%s\nwant\n%s (%v)", c.line, got, c.want, err)
		}
	}
	// as many as an epoch can have, each as long as it can be: one line, of which rootd reads up to 1 MiB
	r.sql(t, `DELETE FROM facts`)
	r.sql(t, `WITH RECURSIVE i(x) AS (SELECT 1 UNION ALL SELECT x + 1 FROM i WHERE x < 1000)
		INSERT INTO facts(id, scope, state, taint, author, first, title, body, meta, created_at, changed_at, ws_subject, ws_epoch)
		SELECT printf('fact_01JF%022d', x), 'agent/claude#1', 'forgotten', 1, 'claude#1', 'claude', printf('%200d', x), printf('%16384d', x), '{}', 9007199254740991, 1, ?, 7 FROM i`, ws)
	line, err := json.Marshal(r.s.Control([]byte(`{"call":"memory.bound","agent":"claude","n":1,"epoch":7}`)))
	if n := strings.Count(string(line), `"bodyLen":16384,`); n != 1000 || len(line) > 300<<10 || err != nil {
		t.Errorf("%d facts in %d bytes, %v", n, len(line), err)
	}
}

// #963 (B-G9): a note that a task forgets in its epoch is in no task's read any more, with words of it and without. The list of the
// epoch and that of all facts still have it, as forgotten, and the digest had counted it before. A note that comes and goes between
// two digests is in the second.
func TestMemoryNotesForgotten(t *testing.T) {
	r := newMemRig(t)
	tk := r.task(t, "claude")
	r.taint(t, "task:"+tk.id)
	digest := func(after string) string {
		t.Helper()
		b, err := json.Marshal(r.human(t, "memory.digest", map[string]any{"agent": "claude", "n": 1, "after": after}))
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	want := func(count int, notes ...memory.Fact) string {
		var facts []string
		for _, f := range notes {
			facts = append(facts, fmt.Sprintf(`{"hash":%q,"len":%d}`, sum(f.Body)[:8], len(f.Body)))
		}
		return fmt.Sprintf(`{"count":%d,"facts":[%s],"last":%q,"ok":true}`, count, strings.Join(facts, ","), notes[0].ID)
	}
	forget := func(f memory.Fact) {
		t.Helper()
		if rep := r.do(t, tk, "memory.forget", map[string]any{"factId": f.ID}); said(rep) != "ok" {
			t.Fatal(said(rep))
		}
	}
	if got := digest(""); got != `{"count":0,"facts":[],"ok":true}` {
		t.Errorf("before the first note a digest gives %s", got)
	}
	one := r.notes(t, tk, "one")[0]
	if got := r.own(t, tk, false); !slices.Equal(got, []string{"one"}) {
		t.Fatalf("before the forget a task reads %q", got)
	}
	if got := digest(""); got != want(1, one) {
		t.Errorf("the digest gives %s, want %s", got, want(1, one))
	}
	forget(one)
	if got := r.own(t, r.task(t, "claude"), true); len(got) != 0 {
		t.Errorf("after the forget a task reads %q", got)
	}
	bound := r.human(t, "memory.bound", map[string]any{"agent": "claude", "n": 1, "epoch": one.BoundEpoch})["facts"].([]any)
	all := r.human(t, "memory.list", map[string]any{"all": true})["facts"].([]any)
	for what, list := range map[string][]any{"the list of the epoch": bound, "the list of all": all} {
		if len(list) != 1 || list[0].(map[string]any)["id"] != one.ID || list[0].(map[string]any)["state"] != "forgotten" {
			t.Errorf("%s has %v, want %s as forgotten", what, list, one.ID)
		}
	}
	if len(bound) == 1 && bound[0].(map[string]any)["bodySha256"] != sum(one.Body) {
		t.Errorf("the list of the epoch has %v for %q", bound[0], one.Body)
	}
	if got := digest(one.ID); got != `{"count":0,"facts":[],"ok":true}` {
		t.Errorf("a forget makes a new note: %s", got)
	}
	two := r.notes(t, tk, "two")[0]
	forget(two)
	if got := digest(one.ID); got != want(1, two) {
		t.Errorf("after a note came and went a digest gives %s, want %s", got, want(1, two))
	}
	// a note stays one, whatever becomes of it: the end of its epoch, and a person's reject. A release makes it a fact for all
	three := r.notes(t, tk, "three", "four", "five")
	if rep := r.human(t, "memory.reject", decision(three[0])); rep["ok"] != true {
		t.Fatal(rep)
	}
	r.l.signed(t, "taint.clear")
	r.human(t, "memory.list", nil)
	if got := digest(two.ID); got != want(3, three[2], three[1], three[0]) || r.fact(t, three[1].ID).State != memory.Quarantined {
		t.Errorf("after the end of the epoch a digest gives %s, want %s", got, want(3, three[2], three[1], three[0]))
	}
	r.release(t, r.fact(t, three[2].ID))
	if got := digest(two.ID); got != want(2, three[1], three[0]) {
		t.Errorf("after a release a digest gives %s, want %s", got, want(2, three[1], three[0]))
	}
}
