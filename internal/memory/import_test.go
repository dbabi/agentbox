package memory

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"agentbox/internal/bus"
)

// otherBox is another box's memory.db, and what puts a copy of its files where s's import looks for it, as a snapshot has them.
func otherBox(t *testing.T, s *Store) (old *Store, snap func()) {
	t.Helper()
	old = open(t)
	return old, func() {
		t.Helper()
		dir := filepath.Join(filepath.Dir(s.path), bus.ImportDir)
		if err := os.RemoveAll(dir); err != nil {
			t.Fatal(err)
		}
		if err := os.CopyFS(dir, os.DirFS(filepath.Dir(old.path))); err != nil {
			t.Fatal(err)
		}
	}
}

// #117: every fact of another box comes back tainted, and auditd hears of each before. What a person released stays active. What an agent
// kept for itself is bound to its workspace, which is tainted too, or waits for a person, who has 30 days for all that waits. Nothing else
// changes, and a second call starts over.
func TestImport(t *testing.T) {
	s, now := open(t), t0.Add(30*day)
	old, snap := otherBox(t, s)
	const mine, retired = "claude#1", "gone#4"
	for _, f := range []Fact{
		a(says("own", "own")),
		a(says("own, bound", "b"), bound(9)),
		a(says("own, expires", "b"), until(now.Add(day))),
		a(says("released", "r"), in("project/site"), released),
		a(says("released, tainted", "r"), in("agent/codex"), released, tainted),
		a(says("waits", "w"), in("project/site"), quarantined, tainted),
		a(says("waits, bound", "w"), bound(9), quarantined),
		a(says("forgotten", "f"), bound(9), func(f *Fact) { f.State = Forgotten }),
		a(says("purged", "p")),
		a(says("another's", "x"), by("codex#2")),
		a(says("of a removed agent", "x"), by(retired)),
	} {
		put(t, old, f)
	}
	if err := errors.Join(exec(t, old, `INSERT INTO purges SELECT id, 1 FROM facts WHERE title = 'purged'`),
		exec(t, old, `DELETE FROM facts WHERE title = 'own, expires'; INSERT INTO facts(n, id, scope, state, taint, author, first, expires_at, title, body, meta, created_at, changed_at)
		VALUES(1000, 'fact_x', 'agent/claude#1', 'active', 0, 'claude#1', 'claude', 5000, 'own, expires', 'b', '{"opId":"op_x"}', 3, 4)`), // and so a gap
		exec(t, old, `WITH RECURSIVE i(x) AS (SELECT 1 UNION ALL SELECT x + 1 FROM i WHERE x < 600)
		INSERT INTO facts(id, scope, state, taint, author, first, title, body, meta, created_at, changed_at)
		SELECT 'fact_' || (1000 - x), 'agent/claude#1', 'active', 0, 'claude#1', 'claude', 'bulk', x, '{}', 1, 1 FROM i`)); err != nil {
		t.Fatal(err)
	}
	snap()

	stay := t0.UnixMilli()
	want := map[string]row{
		"own": {Active, ws, 3, stay}, "own, bound": {Active, ws, 3, stay}, "own, expires": {Active, ws, 3, 4}, "bulk": {Active, ws, 3, 1},
		"released": {Active, "", 0, stay}, "released, tainted": {Active, "", 0, stay},
		"waits": {Quarantined, "", 0, now.UnixMilli()}, "waits, bound": {Quarantined, ws, 0, stay}, "forgotten": {Forgotten, "", 0, stay},
		"another's": {Quarantined, "", 0, now.UnixMilli()}, "of a removed agent": {Quarantined, "", 0, now.UnixMilli()},
	}
	epoch := func(w string) (int64, bool, error) {
		return map[string]int64{ws: 3, "workspace:codex#2": 8}[w], w == ws, nil
	}
	const same = `SELECT json_array(n, id, scope, author, first, approved_by, expires_at, title, body, json_remove(meta, '$.imported'), created_at)
		FROM facts WHERE title <> 'purged' ORDER BY n`
	list := func(s *Store, query string) (out []string) {
		t.Helper()
		got, err := s.db.Read().Query(query)
		if err != nil {
			t.Fatal(err)
		}
		defer got.Close()
		for got.Next() {
			var x string
			if err := got.Scan(&x); err != nil {
				t.Fatal(err)
			}
			out = append(out, x)
		}
		return out
	}
	for _, what := range []string{"the first import", "the second import"} {
		var told []string
		n, err := s.Import(t.Context(), false, now, epoch, func(id string) error {
			if told = append(told, id); len(list(s, `SELECT id FROM facts WHERE id = '`+id+`'`)) != 0 {
				return errors.New("the fact is there before auditd knows it")
			}
			return nil
		})
		if err != nil || n != 610 {
			t.Fatalf("%s: %d facts, %v", what, n, err)
		}
		if ids := list(s, `SELECT id FROM facts ORDER BY n`); !slices.Equal(told, ids) {
			t.Errorf("%s: auditd heard of %d facts, not of these %d", what, len(told), len(ids))
		}
		if got := rows(t, s); !reflect.DeepEqual(got, want) {
			t.Errorf("%s: %+v, want %+v", what, got, want)
		}
		if got, want := list(s, same), list(old, same); !slices.Equal(got, want) {
			t.Errorf("%s: %.300q, want %.300q", what, got, want)
		}
		if got := list(s, `SELECT title FROM facts WHERE taint = 0`); got != nil {
			t.Errorf("%s: not tainted are %q", what, got)
		}
	}

	// #963: a person hears of the note that still counts, and not of the one whose epoch was over on the other box
	if n, newest, err := s.NewNotes(ws, ""); err != nil || n != 1 || len(newest) != 1 || newest[0].BodySHA256 != hashOf("b") {
		t.Errorf("%d notes are new (%v): %+v, want 1, the one with the body b", n, err, newest)
	}
	// a task of the tainted workspace has its places for notes still, less the one that it had filled on the other box
	if u, err := s.Used(mine, "claude", "", ws, 3); err != nil || u.Bound != 1 {
		t.Errorf("%d notes count for the epoch (%v), want 1", u.Bound, err)
	}
	// it reads what its agent kept, and once a person has cleared the workspace, none does
	r := Reader{Agent: mine, Now: clock(now), Workspace: ws, Tainted: true, Epoch: 3}
	if got := reads(t, s, own, r, "own"); !slices.Contains(got, "own") {
		t.Errorf("a task of the workspace reads %q", got)
	}
	if err := s.End(ws, 4, now); err != nil {
		t.Fatal(err)
	}
	if r := rows(t, s)["own"]; r.State != Quarantined {
		t.Errorf("after the clear of the workspace: %+v", r)
	}
	// then the person hears of it, but not of what was a note for tainted tasks on the other box already
	var titles []string
	_, notes, err := s.List("claude", false, "", now, func(f Fact, _ int64) bool {
		if f.Title != "bulk" {
			titles = append(titles, f.Title)
		}
		return true
	})
	if want := []string{"own", "waits"}; err != nil || !slices.Equal(titles, want) || notes != 2 {
		t.Errorf("%q wait, and %d need nothing (%v), want %q and 2", titles, notes, err, want)
	}
	for _, at := range []time.Duration{29 * day, 30 * day} { // the first sweep of a file deletes nothing
		if err := s.Sweep(now.Add(at), map[string]int64{ws: 4}); err != nil {
			t.Fatal(err)
		}
	}
	left := rows(t, s)
	for title, stays := range map[string]bool{"own": true, "waits": true, "waits, bound": false, "forgotten": false} {
		if _, is := left[title]; is != stays {
			t.Errorf("30 days after the import %q is there: %v, want %v", title, is, stays)
		}
	}

	put(t, s, a(says("new", "new")))
	for range 2 { // again, when the answer got lost
		if n, err := s.Import(t.Context(), true, now, nil, nil); err != nil || n != 0 {
			t.Fatalf("undo: %d, %v", n, err)
		}
		if got := list(s, `SELECT title FROM facts`); !slices.Equal(got, []string{"new"}) {
			t.Errorf("after the undo there are %.200q", got)
		}
	}
	if in := has(t, s, "of a removed agent"); in != nil {
		t.Errorf("after the undo %v still hold a fact", in)
	}
}

// #117: what an agent had kept for itself on a box before the last one waits for a person from the first clear on. If the box is exported
// and imported again by then, it still waits, for 30 days more, and doesn't go without a word as a note for tainted tasks.
func TestImportTwice(t *testing.T) {
	s, now := open(t), t0.Add(40*day)
	last, snap := otherBox(t, s)
	first, snapFirst := otherBox(t, last)
	put(t, first, a(says("own", "own")))
	snapFirst()
	yes := func(string) (int64, bool, error) { return 1, true, nil }
	ok := func(string) error { return nil }
	if n, err := last.Import(t.Context(), false, t0, yes, ok); err != nil || n != 1 {
		t.Fatal(n, err)
	}
	if err := last.End(ws, 2, t0); err != nil {
		t.Fatal(err)
	}
	snap()
	if n, err := s.Import(t.Context(), false, now, yes, ok); err != nil || n != 1 {
		t.Fatal(n, err)
	}
	if got, want := rows(t, s)["own"], (row{Quarantined, "", 0, now.UnixMilli()}); got != want {
		t.Errorf("after the second import: %+v, want %+v", got, want)
	}
}

// #117: an import that fails leaves no fact that auditd doesn't know, and an undo looks at no file where there is nothing to take back.
func TestImportFails(t *testing.T) {
	s, down := open(t), errors.New("auditd is down")
	old, snap := otherBox(t, s)
	put(t, old, a(says("one", "1")))
	put(t, old, a(says("two", "2")))
	yes := func(string) (int64, bool, error) { return 1, true, nil }
	calls := 0
	snap()
	for name, f := range map[string]func() (int, error){
		"no epoch": func() (int, error) {
			return s.Import(t.Context(), false, t0, func(string) (int64, bool, error) { return 1, true, down }, func(string) error { return nil })
		},
		"no record": func() (int, error) {
			return s.Import(t.Context(), false, t0, yes, func(string) error {
				if calls++; calls == 2 {
					return down
				}
				return nil
			})
		},
	} {
		if n, err := f(); !errors.Is(err, down) || n != 0 || count(t, s, "facts") != 0 {
			t.Errorf("%s: %d facts of %d, %v", name, n, count(t, s, "facts"), err)
		}
	}
	path := filepath.Join(filepath.Dir(s.path), bus.ImportDir, "memory.db")
	if err := os.WriteFile(path, []byte(strings.Repeat("no database", 1000)), 0o600); err != nil {
		t.Fatal(err)
	}
	if n, err := s.Import(t.Context(), false, t0, yes, func(string) error { return nil }); err == nil || n != 0 || !strings.Contains(fmt.Sprint(err), path) {
		t.Errorf("a damaged file: %d, %v", n, err)
	}
	if n, err := s.Import(t.Context(), true, time.Time{}, nil, nil); err != nil || n != 0 {
		t.Errorf("the undo: %d, %v", n, err)
	}
	if n, err := (*Store)(nil).Import(t.Context(), true, t0, nil, nil); !errors.Is(err, ErrNoUse) || n != 0 {
		t.Errorf("with no store: %d, %v", n, err)
	}
}
