package memory

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	"agentbox/internal/bus"
	"agentbox/internal/ids"
	"agentbox/internal/ops"
)

const (
	day   = 24 * time.Hour
	own   = "agent/claude#1"
	ws    = "workspace:claude#1"
	large = 1 << 40
)

// free is limits that no test reaches by accident.
var free = Limits{Rows: large, Bytes: large, File: large, Bound: large}

// t0 is the time at which most facts of these tests are written.
var t0 = time.Date(2026, 12, 24, 19, 0, 0, 0, time.UTC)

// clock is one that stands at t.
func clock(t time.Time) func() time.Time { return func() time.Time { return t } }

func open(t testing.TB) *Store {
	t.Helper()
	s, err := Open(filepath.Join(t.TempDir(), "memory.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

func exec(t testing.TB, s *Store, q string, args ...any) error {
	t.Helper()
	return s.db.Write(context.Background(), func(tx *sql.Tx) error { _, err := tx.Exec(q, args...); return err })
}

// a is an active fact of claude#1 in its own scope, as a clean task writes it at t0, changed by set.
func a(set ...func(*Fact)) Fact {
	f := Fact{ID: ids.New(ids.Fact), Scope: own, State: Active, Author: "claude#1", First: "claude", Title: "t", Body: "b",
		Meta: Meta{Task: ids.New(ids.Task), OpID: ids.New(ids.Op)}, Created: t0.UnixMilli(), Changed: t0.UnixMilli()}
	for _, g := range set {
		g(&f)
	}
	return f
}

func put(t testing.TB, s *Store, f Fact) Fact {
	t.Helper()
	if full, err := s.Put(f, free); err != nil || full != nil {
		t.Fatalf("put: %v, %v", full, err)
	}
	return f
}

// Changes of a fact.
func says(title, body string) func(*Fact) { return func(f *Fact) { f.Title, f.Body = title, body } }
func in(scope string) func(*Fact)         { return func(f *Fact) { f.Scope = scope } }
func quarantined(f *Fact)                 { f.State = Quarantined }
func tainted(f *Fact)                     { f.Tainted = true }
func released(f *Fact)                    { f.ApprovedBy = "boxadmin:ssh" }
func bound(epoch int64) func(*Fact) {
	return func(f *Fact) { f.Tainted, f.BoundTo, f.BoundEpoch = true, ws, epoch }
}

// reads is the bodies that r gets of scope.
func reads(t testing.TB, s *Store, scope string, r Reader, query string) []string {
	t.Helper()
	return bodies(read(t, s, scope, r, query))
}

func read(t testing.TB, s *Store, scope string, r Reader, query string) Page {
	t.Helper()
	p, err := s.Read(context.Background(), scope, r, query)
	if err != nil {
		t.Fatalf("a read of %s for %.60q: %v", scope, query, err)
	}
	return p
}

func bodies(p Page) (out []string) {
	for _, f := range p.Facts {
		out = append(out, f.Body)
	}
	return out
}

// #34: the table takes a good row and refuses each that differs from it in one value. The check that each refusal names is
// its own, so none hides behind another. A fact's taint never changes, and nothing else keeps a fact from a change.
func TestTable(t *testing.T) {
	s := open(t)
	cols := []string{"id", "scope", "state", "taint", "author", "first", "approved_by", "expires_at", "title", "body", "meta", "created_at", "changed_at", "ws_subject", "ws_epoch"}
	insert := func(set map[string]any) error {
		row := map[string]any{"id": ids.New(ids.Fact), "scope": own, "state": Active, "taint": 0, "author": "claude#1", "first": "claude", "approved_by": nil,
			"expires_at": nil, "title": "t", "body": "b", "meta": "{}", "created_at": 1, "changed_at": 1, "ws_subject": nil, "ws_epoch": nil}
		for k, v := range set {
			row[k] = v
		}
		vals := make([]any, len(cols))
		for i, c := range cols {
			vals[i] = row[c]
		}
		return exec(t, s, `INSERT INTO facts(`+strings.Join(cols, ",")+`) VALUES(?`+strings.Repeat(",?", len(cols)-1)+`)`, vals...)
	}
	shared := map[string]any{"scope": "project/site", "approved_by": "boxadmin:ssh"}
	boundTo := map[string]any{"taint": 1, "ws_subject": ws, "ws_epoch": 7}
	for _, c := range []struct {
		name string
		good map[string]any
		bad  map[string]any // what differs
		want string         // of the refusal
	}{
		{"a state that there isn't", nil, map[string]any{"state": "released"}, "CHECK constraint failed: state IN"},
		{"a taint of 2", map[string]any{"state": Quarantined}, map[string]any{"taint": 2}, "CHECK constraint failed: taint IN"},
		{"meta that is no JSON", nil, map[string]any{"meta": "{"}, "CHECK constraint failed: json_valid(meta)"},
		{"no title", nil, map[string]any{"title": nil}, "NOT NULL constraint failed: facts.title"},
		{"a time as text", nil, map[string]any{"created_at": "now"}, "cannot store TEXT value in INTEGER column facts.created_at"},
		{"an active tainted fact that nobody released", nil, map[string]any{"taint": 1}, "state <> 'active' OR approved_by"},
		{"an active fact in a project that nobody released", shared, map[string]any{"approved_by": nil}, "state <> 'active' OR approved_by"},
		{"an active fact in another agent's scope", nil, map[string]any{"scope": "agent/claude#2"}, "state <> 'active' OR approved_by"},
		{"a workspace without its epoch", boundTo, map[string]any{"ws_epoch": nil}, "(ws_subject IS NULL) = (ws_epoch IS NULL)"},
		{"an epoch without its workspace", boundTo, map[string]any{"ws_subject": nil}, "(ws_subject IS NULL) = (ws_epoch IS NULL)"},
		{"a binding of a clean fact", boundTo, map[string]any{"taint": 0}, "ws_epoch IS NULL OR (taint = 1"},
		{"a binding in a project", boundTo, map[string]any{"scope": "project/site", "approved_by": "boxadmin:ssh"}, "ws_epoch IS NULL OR (taint = 1"},
		{"a binding to a branch", boundTo, map[string]any{"ws_subject": "ref:claude/site:refs/heads/x"}, "ws_epoch IS NULL OR (taint = 1"},
	} {
		if err := insert(c.good); err != nil {
			t.Errorf("%s: the good row: %v", c.name, err)
		}
		bad := map[string]any{}
		for _, m := range []map[string]any{c.good, c.bad} {
			for k, v := range m {
				bad[k] = v
			}
		}
		if err := insert(bad); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v, want %q", c.name, err, c.want)
		}
	}
	id := ids.New(ids.Fact)
	if err := errors.Join(insert(map[string]any{"id": id}), exec(t, s, `UPDATE facts SET taint = 0, state = 'forgotten' WHERE id = ?`, id)); err != nil {
		t.Errorf("a change that leaves the taint: %v", err)
	}
	if err := insert(map[string]any{"id": id}); err == nil || !strings.Contains(err.Error(), "UNIQUE constraint failed: facts.id") {
		t.Errorf("an id twice: %v", err)
	}
	if err := exec(t, s, `UPDATE facts SET taint = 1 WHERE id = ?`, id); err == nil || !strings.Contains(err.Error(), "taint never changes") {
		t.Errorf("a change of the taint: %v", err)
	}
}

// #34: a file that is no database, a directory that isn't there and a setting that reads back wrong each leave a store
// that fails every use, and says why. Once the file can be opened, the same store works.
func TestOpenLater(t *testing.T) {
	t.Chdir(t.TempDir())
	if err := os.WriteFile("damaged.db", []byte(strings.Repeat("not a database ", 100)), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		path, want string
		mend       func() error
	}{
		{"damaged.db", "damaged.db is damaged", func() error { return os.Rename("damaged.db", "moved") }},
		{"none/memory.db", "agentbox reconcile", func() error { return os.Mkdir("none", 0o700) }},
		{":memory:", "journal_mode is memory", nil}, // SQLite has no WAL for a database in memory
	} {
		s, err := Open(c.path)
		if s == nil || err == nil || !strings.Contains(err.Error(), c.want) {
			t.Fatalf("%s: a store %v, %v, want %q", c.path, s != nil, err, c.want)
		}
		if wrong := errors.Is(err, bus.ErrSetting); wrong != (c.path == ":memory:") {
			t.Errorf("%s: %v is about a setting: %v", c.path, err, wrong)
		}
		uses := map[string]func() error{
			"Used":       func() error { _, err := s.Used("claude#1", "claude", "task_1", ws, 1); return err },
			"Put":        func() error { _, err := s.Put(a(), free); return err },
			"Find":       func() error { _, err := s.Find("fact_1", own, Reader{Now: clock(t0)}); return err },
			"Read":       func() error { _, err := s.Read(context.Background(), own, Reader{Now: clock(t0)}, ""); return err },
			"Forget":     func() error { _, err := s.Forget(Fact{}, Reader{Now: clock(t0)}, "op_1"); return err },
			"OfOp":       func() error { _, err := s.OfOp("op_1"); return err },
			"Sweep":      func() error { return s.Sweep(t0, nil) },
			"End":        func() error { return s.End(ws, 1, t0) },
			"Workspaces": func() error { _, err := s.Workspaces(true, ""); return err },
			"Retire":     func() error { return s.Retire("claude", "claude#1") },
			"List": func() error {
				_, _, err := s.List("", true, "", t0, func(Fact, int64) bool { return true })
				return err
			},
			"Get":    func() error { _, err := s.Get("fact_1"); return err },
			"Counts": func() error { _, err := s.Counts(t0); return err },
			"Release": func() error {
				return s.Release(context.Background(), "fact_1", "", "", t0, func(Fact) (string, error) { return "", nil })
			},
			"Reject":    func() error { return s.Reject(context.Background(), "fact_1", "", t0) },
			"Purge":     func() error { return s.Purge(context.Background(), "fact_1", "", t0) },
			"EndPurges": func() error { _, err := s.EndPurges(context.Background()); return err },
		}
		for name, use := range uses {
			if err := use(); !errors.Is(err, ErrNoUse) || !strings.Contains(err.Error(), c.want) {
				t.Errorf("%s: %s: %v, want %q", c.path, name, err, c.want)
			}
		}
		if err := s.Close(); err != nil {
			t.Errorf("%s: %v", c.path, err)
		}
		if c.mend == nil {
			continue
		}
		if err := c.mend(); err != nil {
			t.Fatal(err)
		}
		for name, use := range uses {
			if err := use(); err != nil && !errors.Is(err, ErrNoFact) {
				t.Errorf("%s, once it can be opened: %s: %v", c.path, name, err)
			}
		}
		if err := s.Close(); err != nil {
			t.Error(err)
		}
	}
	var none *Store
	if _, err := none.Read(context.Background(), own, Reader{Now: clock(t0)}, "word"); err == nil {
		t.Error("a store that isn't there answers a read")
	}
	if err := none.Purge(context.Background(), "fact_1", "", t0); !errors.Is(err, ErrNoUse) {
		t.Errorf("a store that isn't there answers a purge: %v", err)
	}
}

// #34: each limit counts in the transaction that stores the fact: the last fact that fits is stored, and the next one gets
// the limit's name and number. Facts count in every state, for the pair of author and first agent, and by the bytes of
// their UTF-8 also past a NUL. A new process counts the same.
func TestLimits(t *testing.T) {
	p := filepath.Join(t.TempDir(), "memory.db")
	s, err := Open(p)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	task := func(id string) func(*Fact) { return func(f *Fact) { f.Meta.Task = id } }
	sent := func(f *Fact) { f.First = "codex" }
	other := func(f *Fact) { f.Author, f.Scope = "codex#2", "agent/codex#2" }
	text := "\x00é" // 3 bytes, and 2 characters
	put(t, s, a(says("t", text), task("task_1")))
	put(t, s, a(says("t", text), task("task_1"), quarantined, tainted, in("project/site")))
	put(t, s, a(says("t", text), task("task_2"), func(f *Fact) { f.State = Forgotten }))
	put(t, s, a(says("t", text), task("task_3"), sent))
	put(t, s, a(says("t", text), task("task_1"), other))
	want := Used{Task: 2, Rows: 3, Bytes: 12}
	for _, name := range []string{"the first process", "the next one"} {
		u, err := s.Used("claude#1", "claude", "task_1", "", 0)
		if u.File == 0 || err != nil {
			t.Fatalf("%s: %+v, %v", name, u, err)
		}
		u.File = 0
		if u != want {
			t.Errorf("%s counts %+v, want %+v", name, u, want)
		}
		if err := s.Close(); err != nil {
			t.Fatal(err)
		}
		if s, err = Open(p); err != nil {
			t.Fatal(err)
		}
	}
	u, err := s.Used("claude#1", "claude", "task_1", "", 0)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		name string
		l    Limits
		want *Cap
	}{
		{"the fourth of 4 facts", Limits{4, large, large, 0}, nil},
		{"the fifth", Limits{4, large, large, 0}, &Cap{"memory_rows", 4}},
		{"the 20th of 20 bytes", Limits{large, 20, large, 0}, nil},
		{"the 24th", Limits{large, 23, large, 0}, &Cap{"memory_bytes", 23}},
		{"a file that is full", Limits{large, large, u.File, 0}, &Cap{"memory_bytes", u.File}},
	} {
		full, err := s.Put(a(says("t", text), task("task_9")), c.l)
		if err != nil || (full == nil) != (c.want == nil) || full != nil && *full != *c.want {
			t.Errorf("%s: %v, %v, want %v", c.name, full, err, c.want)
		}
	}
	for i := range ops.MaxTaskFacts - 2 {
		if full, err := s.Put(a(task("task_1")), free); full != nil || err != nil {
			t.Fatalf("fact %d of its task: %v, %v", i+3, full, err)
		}
	}
	if full, err := s.Put(a(task("task_1")), free); err != nil || full == nil || *full != (Cap{"memory_writes_task", ops.MaxTaskFacts}) {
		t.Errorf("one more: %v, %v", full, err)
	}
	if u, err := s.Used("claude#1", "claude", "task_1", "", 0); err != nil || u.Task != ops.MaxTaskFacts || u.Rows != 5+ops.MaxTaskFacts-2 {
		t.Errorf("a refused fact counts: %+v, %v", u, err)
	}
	// two at once for the last place
	var wg sync.WaitGroup
	fulls := make([]*Cap, 2)
	for i := range fulls {
		wg.Go(func() {
			var err error
			if fulls[i], err = s.Put(a(other, task(fmt.Sprint("task_", i))), Limits{2, large, large, 0}); err != nil {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	if (fulls[0] == nil) == (fulls[1] == nil) {
		t.Errorf("of two facts for one place: %v, %v", fulls[0], fulls[1])
	}
}

// #34: a write holds up those of all agents, so it waits for no read: with each connection for reads taken, it is stored all
// the same.
func TestPutBesideReads(t *testing.T) {
	s := open(t)
	for range s.db.Read().Stats().MaxOpenConnections {
		c, err := s.db.Read().Conn(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
	}
	done := make(chan string, 1)
	go func() { full, err := s.Put(a(), free); done <- fmt.Sprint(full, err) }()
	select {
	case got := <-done:
		if got != "<nil> <nil>" {
			t.Error(got)
		}
	case <-time.After(10 * time.Second):
		t.Error("a write waits until a read ends")
	}
}

// #34: a read, a count and a search for one id each go through an index, so none takes longer for the facts of others. A start
// after a crash has one too: it asks for each op that was cut short. So do the count of an epoch's facts and its end (#961), and
// the notes of an epoch and the new ones (#963).
func TestPlans(t *testing.T) {
	s := open(t)
	r := Reader{Now: clock(t0)}
	plan := func(query string) (steps []string) {
		t.Helper()
		rows, err := s.db.Read().Query(`EXPLAIN QUERY PLAN `+query, r.args(sql.Named("scope", own), sql.Named("op", "op_1"), sql.Named("epoch", 1),
			sql.Named("after", ""), sql.Named("most", 1))...)
		if err != nil {
			t.Fatal(err)
		}
		defer rows.Close()
		for rows.Next() {
			var id, parent, x int
			var detail string
			if err := rows.Scan(&id, &parent, &x, &detail); err != nil {
				t.Fatal(err)
			}
			steps = append(steps, detail)
		}
		return steps
	}
	for _, c := range []struct{ name, query, index string }{
		{"a read", `SELECT n FROM facts WHERE scope = :scope AND ` + readable + ` ORDER BY n`, "facts_scope (scope=? AND state=?)"},
		{"a count", `SELECT count(*) FROM facts WHERE author = :scope AND first = :scope`, "facts_author (author=? AND first=?)"},
		{"a forget", `SELECT n FROM facts WHERE id = :scope AND ` + readable, "sqlite_autoindex_facts_1 (id=?)"},
		{"a start", `SELECT n FROM facts WHERE ` + ofOp, "facts_op (<expr>=?)"},
		{"a count of an epoch's facts", `SELECT count(*) FROM facts WHERE ` + ofEpoch, "facts_ws (ws_subject=? AND ws_epoch=?)"},
		{"the end of an epoch", `SELECT n FROM facts WHERE ` + over, "facts_ws (ws_subject=? AND ws_epoch<?)"},
		{"the notes of an epoch", epochNotes, "facts_ws (ws_subject=? AND ws_epoch=?)"},
		{"the facts of an import beside them", epochImports, "facts_ws (ws_subject=? AND ws_epoch=?)"},
	} {
		if got := plan(c.query); len(got) != 1 || !strings.HasPrefix(got[0], "SEARCH facts USING ") || !strings.HasSuffix(got[0], c.index) {
			t.Errorf("%s: %q", c.name, got)
		}
	}
	got := plan(newNotes)
	of := 0
	for _, step := range got {
		if strings.HasSuffix(step, "facts_ws (ws_subject=? AND ws_epoch>?)") {
			of++
		}
	}
	if of != 2 || slices.ContainsFunc(got, func(step string) bool { return strings.HasPrefix(step, "SCAN") }) {
		t.Errorf("the new notes: %q", got)
	}
}

// ROW13-11 in the store: a quarantined, a forgotten and an expired fact are in no read, with a query and without. The same
// read returns the fact once it is released, before it is forgotten and 1 ms before it expires.
func TestReadStates(t *testing.T) {
	s := open(t)
	for _, scope := range []string{own, "project/site"} {
		for _, query := range []string{"", "nginx"} {
			f := put(t, s, a(in(scope), says("web", "restart nginx"), quarantined, func(f *Fact) { f.Expires = t0.Add(day).UnixMilli() }))
			r := Reader{Now: clock(t0)}
			got := func(what string, now time.Time, want int) {
				t.Helper()
				r.Now = clock(now)
				found, err := s.Find(f.ID, own, r)
				if n := len(reads(t, s, scope, r, query)); err != nil || n != want || (found != nil) != (want == 1) {
					t.Errorf("%s, query %q: %s gives %d facts, by its id %v (%v), want %d", scope, query, what, n, found, err, want)
				}
			}
			got("a quarantined fact", t0, 0)
			if err := exec(t, s, `UPDATE facts SET state = 'active', approved_by = 'boxadmin:ssh' WHERE id = ?`, f.ID); err != nil {
				t.Fatal(err)
			}
			got("a released one", t0, 1)
			got("1 ms before it expires", t0.Add(day-time.Millisecond), 1)
			got("an expired one", t0.Add(day), 0)
			r.Now = clock(t0)
			found, err := s.Find(f.ID, own, r)
			if err != nil {
				t.Fatal(err)
			}
			if ok, err := s.Forget(*found, r, "op_2 "+f.ID); !ok || err != nil {
				t.Fatalf("forget: %v, %v", ok, err)
			}
			got("a forgotten one", t0, 0)
			if ok, err := s.Forget(*found, r, "op_3"); ok || err != nil {
				t.Errorf("a second forget: %v, %v", ok, err)
			}
			if of, err := s.OfOp("op_2 " + f.ID); err != nil || of == nil || of.ID != f.ID || of.State != Forgotten || of.BoundTo != f.BoundTo {
				t.Errorf("op_2 forgot %s, and is that of %+v: %v", f.ID, of, err)
			}
			for _, op := range []string{f.Meta.OpID, "op_3"} {
				if of, err := s.OfOp(op); of != nil || err != nil {
					t.Errorf("%s is that of %+v: %v", op, of, err)
				}
			}
		}
	}
}

// #34: a forget leaves the fact that came into the place of the one that was found. SQLite gives it the same number.
func TestForgetReplaced(t *testing.T) {
	s, r := open(t), Reader{Now: clock(t0)}
	found, err := s.Find(put(t, s, a()).ID, own, r)
	if err != nil || found == nil {
		t.Fatal(found, err)
	}
	if err := exec(t, s, `DELETE FROM facts`); err != nil {
		t.Fatal(err)
	}
	put(t, s, a(says("t", "another")))
	if ok, err := s.Forget(*found, r, "op_2"); ok || err != nil {
		t.Errorf("a forget of a fact that is gone: %v, %v", ok, err)
	}
	if got := reads(t, s, own, r, ""); !slices.Equal(got, []string{"another"}) {
		t.Errorf("after it a read gives %q", got)
	}
}

// #34 (§8): a fact with a binding is there only for a task of its workspace, while that is tainted at its epoch. A tainted
// fact without one taints its reader, so a clean reader doesn't get it, and nothing says so. A caller learns of one that
// the reader may get even if it isn't in the page.
func TestReader(t *testing.T) {
	s := open(t)
	put(t, s, a(says("t", "word clean")))
	put(t, s, a(says("t", "word bound"), bound(7)))
	taints := put(t, s, a(says("t", "word tainted"), tainted, released))
	at := func(r Reader) Reader { r.Now = clock(t0); return r }
	for _, c := range []struct {
		name   string
		r      Reader
		want   []string
		taints bool
	}{
		{"no workspace", at(Reader{}), []string{"word tainted", "word clean"}, true},
		{"its workspace at its epoch", at(Reader{Workspace: ws, Tainted: true, Epoch: 7}), []string{"word bound", "word tainted", "word clean"}, true},
		{"a clear of the workspace", at(Reader{Workspace: ws, Epoch: 7}), []string{"word tainted", "word clean"}, true},
		{"a later epoch", at(Reader{Workspace: ws, Tainted: true, Epoch: 8}), []string{"word tainted", "word clean"}, true},
		{"another workspace", at(Reader{Workspace: "workspace:claude#2", Tainted: true, Epoch: 7}), []string{"word tainted", "word clean"}, true},
		{"a clean reader", at(Reader{Workspace: ws, Clean: true}), []string{"word clean"}, false},
		{"a clean reader of a bound fact", at(Reader{Workspace: ws, Tainted: true, Epoch: 7, Clean: true}), []string{"word bound", "word clean"}, false},
	} {
		for _, query := range []string{"", "word"} {
			p := read(t, s, own, c.r, query)
			if got := bodies(p); !slices.Equal(slices.Sorted(slices.Values(got)), slices.Sorted(slices.Values(c.want))) || query == "" && !slices.Equal(got, c.want) || p.More {
				t.Errorf("%s, query %q: %q (more %v), want %q", c.name, query, got, p.More, c.want)
			}
			if want := map[bool]string{true: taints.ID}[c.taints]; p.Taints != want {
				t.Errorf("%s, query %q: the page is tainted by %q, want %q", c.name, query, p.Taints, want)
			}
		}
	}
	if p := read(t, s, own, at(Reader{}), "clean"); len(p.Facts) != 1 || p.Taints != taints.ID {
		t.Errorf("a search that finds only the clean fact: %q, tainted by %q", bodies(p), p.Taints)
	}
	if f, err := s.Find(taints.ID, own, at(Reader{Clean: true})); f == nil || err != nil {
		t.Errorf("a clean task can't find the tainted fact by its id: %v", err)
	}
}

// #34: a read gives a fact as it was stored. By its id a fact is found only in the scope of its reader or in a project, and
// then nothing else in its row makes the answer an error: policy has yet to say whether the reader may know that it is there.
func TestFindScope(t *testing.T) {
	s, r := open(t), Reader{Now: clock(t0)}
	for scope, want := range map[string]bool{own: true, "project/site": true, "agent/claude": false, "agent/claude#11": false, "agent/codex#2": false} {
		f := put(t, s, a(in(scope), released, says("title", "body"), func(f *Fact) { f.Meta.Chain = []string{"human:boxadmin", "agent:claude"} }))
		if p := read(t, s, scope, r, ""); fmt.Sprintf("%+v", p.Facts) != fmt.Sprintf("%+v", []Fact{f}) {
			t.Errorf("%s: stored %+v, read back %+v", scope, f, p.Facts)
		}
		if err := exec(t, s, `UPDATE facts SET meta = '[]' WHERE id = ?`, f.ID); err != nil {
			t.Fatal(err)
		}
		if got, err := s.Find(f.ID, own, r); err != nil || (got != nil) != want || want && (got.ID != f.ID || got.Scope != scope) {
			t.Errorf("%s: %+v, %v", scope, got, err)
		}
	}
}

// #34: facts with a binding and the others come by turns, at most 20 of each and 64 KiB in all, and the read says if there
// are more. The first that doesn't fit ends it.
func TestReadSize(t *testing.T) {
	r := Reader{Now: clock(t0), Workspace: ws, Tainted: true, Epoch: 1}
	for _, query := range []string{"", "word"} {
		for _, c := range []struct {
			name          string
			bound, others int
			size          int // bytes of each title and body
			want          string
			more          bool
		}{
			{"none", 0, 0, 100, "", false},
			{"two and one", 2, 1, 100, "b1 o0 b0", false},
			{"one and three", 1, 3, 100, "b0 o2 o1 o0", false},
			{"20 others", 0, 20, 100, "o19 o18 o17 o16 o15 o14 o13 o12 o11 o10 o9 o8 o7 o6 o5 o4 o3 o2 o1 o0", false},
			{"21 others", 0, 21, 100, "o20 o19 o18 o17 o16 o15 o14 o13 o12 o11 o10 o9 o8 o7 o6 o5 o4 o3 o2 o1", true},
			{"21 bound ones", 21, 1, 100, "b20 o0 b19 b18 b17 b16 b15 b14 b13 b12 b11 b10 b9 b8 b7 b6 b5 b4 b3 b2 b1", true},
			{"64 KiB", 2, 2, 16 << 10, "b1 o1 b0 o0", false},
			{"one byte more in each", 2, 2, 16<<10 + 1, "b1 o1 b0", true},
		} {
			s := open(t)
			fill := func(name string, set ...func(*Fact)) {
				body := name + " word "
				put(t, s, a(append(set, says("title", body+strings.Repeat("x", c.size-len("title")-len(body))))...))
			}
			for i := range max(c.bound, c.others) {
				if i < c.others {
					fill(fmt.Sprint("o", i))
				}
				if i < c.bound {
					fill(fmt.Sprint("b", i), bound(1))
				}
			}
			p := read(t, s, own, r, query)
			var got []string
			for _, b := range bodies(p) {
				name, _, _ := strings.Cut(b, " ")
				got = append(got, name)
			}
			if strings.Join(got, " ") != c.want || p.More != c.more {
				t.Errorf("%s, query %q: %q, more %v; want %q, %v", c.name, query, got, p.More, c.want, c.more)
			}
		}
	}
	// a fact of one byte too many ends the page, though a smaller one behind it would fit
	s := open(t)
	put(t, s, a(says("t", "small")))
	put(t, s, a(says("t", strings.Repeat("x", 16<<10))))
	for range 3 {
		put(t, s, a(says("t", strings.Repeat("x", 16<<10-1))))
	}
	if p := read(t, s, own, r, ""); len(p.Facts) != 3 || !p.More {
		t.Errorf("%d facts before one that doesn't fit, more %v", len(p.Facts), p.More)
	}
}

// #34: a search finds whole words, also in another form, in the title and in the body, the best match first and equal ones
// newest first. Facts with a binding don't change that order.
func TestSearch(t *testing.T) {
	s := open(t)
	n := int64(0)
	store := func(title, body string, set ...func(*Fact)) {
		t.Helper()
		n++
		put(t, s, a(append(set, says(title, body), func(f *Fact) { f.Created = n })...))
	}
	store("nginx", "restart nginx with systemctl reload nginx")
	store("tests", "the slow test needs nginx and a network, and it takes four minutes on this box")
	store("equal", "postgres port 5432")
	store("equal", "postgres port 5432")
	store("Größe", "das Café")
	r := Reader{Now: clock(t0), Workspace: ws, Tainted: true, Epoch: 1}
	titles := func(query string) string {
		t.Helper()
		var out []string
		for _, f := range read(t, s, own, r, query).Facts {
			out = append(out, fmt.Sprint(f.Title, f.Created))
		}
		return strings.Join(out, " ")
	}
	for query, want := range map[string]string{
		"nginx": "nginx1 tests2", "restarting": "nginx1", "ngin": "", "postgres": "equal4 equal3", "GRÖSSE": "", "größe": "Größe5", "cafe": "Größe5", "minutes nothing": "tests2",
	} {
		if got := titles(query); got != want {
			t.Errorf("%q finds %q, want %q", query, got, want)
		}
	}
	store("bound", "nginx nginx nginx", bound(1))
	store("bound", "nginx is mentioned in a long note about something else that has many other words", bound(1))
	if got := titles("nginx"); got != "bound7 nginx1 bound6 tests2" {
		t.Errorf("with two bound facts: %q", got)
	}
}

// #34: the order of a search says nothing of facts that its reader can't see. The control ranks the same facts in one
// index, where those others do change it.
func TestOrder(t *testing.T) {
	s := open(t)
	put(t, s, a(in("project/site"), released, says("deploy", "beta beta alpha")))
	put(t, s, a(in("project/site"), released, says("deploy", "alpha alpha beta")))
	r := Reader{Now: clock(t0)}
	const query = "alpha beta"
	before := reads(t, s, "project/site", r, query)
	for range 20 {
		put(t, s, a(says("deploy", "alpha"), func(f *Fact) { f.Author, f.Scope = "codex#2", "agent/codex#2" }))
	}
	if after := reads(t, s, "project/site", r, query); len(before) != 2 || !slices.Equal(before, after) {
		t.Errorf("before %q, after %q", before, after)
	}
	x, err := newIndex()
	if err != nil {
		t.Fatal(err)
	}
	defer x.close()
	rows, err := s.db.Read().Query(`SELECT n, title, body FROM facts`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	for rows.Next() {
		var n int64
		var title, body string
		if err := rows.Scan(&n, &title, &body); err != nil {
			t.Fatal(err)
		}
		if _, err := x.add[1].Exec(n, title, body); err != nil {
			t.Fatal(err)
		}
	}
	match, _ := Match(query)
	found, err := x.search(context.Background(), match)
	if err != nil {
		t.Fatal(err)
	}
	var shared []string
	for _, n := range found[1] {
		if n <= 2 {
			shared = append(shared, map[int64]string{1: "beta beta alpha", 2: "alpha alpha beta"}[n])
		}
	}
	if len(shared) != 2 || slices.Equal(shared, before) {
		t.Errorf("one index for all gives the same order, %q, so this test shows nothing", shared)
	}
}

// #34: an agent searches one at a time, and all agents together two. A further search waits until one of them ends, or gives
// up when its task does. A read without a word builds no index, so it doesn't wait.
func TestTurns(t *testing.T) {
	s := open(t)
	put(t, s, a(in("project/site"), released, says("t", "nginx")))
	search := func(agent, query string, waits bool) {
		t.Helper()
		ctx, cancel := context.WithTimeout(t.Context(), map[bool]time.Duration{true: 20 * time.Millisecond, false: 10 * time.Second}[waits])
		defer cancel()
		p, err := s.Read(ctx, "project/site", Reader{Agent: agent, Now: clock(t0)}, query)
		if waits != errors.Is(err, context.DeadlineExceeded) || !waits && (err != nil || len(p.Facts) != 1) {
			t.Errorf("%s searches for %q: %d facts, %v; it should wait: %v", agent, query, len(p.Facts), err, waits)
		}
	}
	turn := func(agent string) func() {
		t.Helper()
		ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
		defer cancel()
		end, err := s.turn(ctx, agent)
		if err != nil {
			t.Fatal(err)
		}
		return end
	}
	first := turn("claude#1")
	search("claude#1", "nginx", true)
	search("claude#1", "", false)
	search("codex#2", "nginx", false)
	second := turn("codex#2")
	search("gemini#3", "nginx", true)
	first()
	search("gemini#3", "nginx", false)
	search("claude#1", "nginx", false)
	second()
	search("codex#2", "nginx", false)
}

// #34: a fact that expires while a search waits for its turn isn't in the answer. The clock is a bubble's: it goes on only
// once the search waits.
func TestTurnsExpire(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s, r := open(t), Reader{Agent: "claude#1", Now: time.Now}
		put(t, s, a(says("t", "nginx"), func(f *Fact) { f.Expires = time.Now().Add(day).UnixMilli() }))
		if p := read(t, s, own, r, "nginx"); len(p.Facts) != 1 {
			t.Fatalf("before the fact expires: %d facts", len(p.Facts))
		}
		end, err := s.turn(t.Context(), r.Agent)
		if err != nil {
			t.Fatal(err)
		}
		got := make(chan int)
		go func() {
			p, err := s.Read(t.Context(), own, r, "nginx")
			if err != nil {
				t.Error(err)
			}
			got <- len(p.Facts)
		}()
		time.Sleep(day)
		end()
		if n := <-got; n != 0 {
			t.Errorf("%d facts that expired while the search waited", n)
		}
	})
}

// #34: no text of a query is an SQL error, and behind a stored word each of them finds that fact.
func TestHostileQueries(t *testing.T) {
	s := open(t)
	put(t, s, a(says("t", "zebra")))
	r := Reader{Now: clock(t0)}
	for _, q := range []string{`"`, `""`, `NEAR(`, `-x`, `title: x`, "\x00", "a\x00b", "\xff\xfe", "", " ", "*", "^x", "{title body}: x", "x AND", "NOT", "(((", "+", "x*", `"x`, "--",
		strings.Repeat("w ", 30<<10), strings.Repeat("a-", 30<<10), strings.Repeat(`"`, 60<<10), strings.Repeat("ü", 30<<10), strings.Repeat("x", 60<<10)} {
		if _, err := s.Read(context.Background(), own, r, q); err != nil {
			t.Errorf("%.40q: %v", q, err)
		}
		if got := reads(t, s, own, r, "zebra "+q); !slices.Equal(got, []string{"zebra"}) {
			t.Errorf("behind a stored word %.40q finds %q", q, got)
		}
	}
	for q, want := range map[string]struct {
		match string
		cut   bool
	}{
		"":           {"", false},
		"- * \x00":   {"", false},
		"½":          {`"½"`, false},
		"\ue123":     {"\"\ue123\"", false},
		`a "b" c-d`:  {`"a" OR """b""" OR "c-d"`, false},
		"a\x00\n\tb": {`"a" OR "b"`, false},
		strings.TrimSpace(strings.Repeat("w ", 32)): {strings.Repeat(`"w" OR `, 31) + `"w"`, false},
		strings.Repeat("w ", 33):                    {strings.Repeat(`"w" OR `, 31) + `"w"`, true},
	} {
		if match, cut := Match(q); match != want.match || cut != want.cut {
			t.Errorf("%.40q is %.80q, cut %v", q, match, cut)
		}
	}
	put(t, s, a(says("t", "\ue123"))) // a private-use character, which FTS5 has as a word
	if got := reads(t, s, own, r, "\ue123"); !slices.Equal(got, []string{"\ue123"}) {
		t.Errorf("a search for U+E123 finds %q", got)
	}
	if p := read(t, s, own, r, strings.Repeat("w ", 33)); !p.QueryCut || len(p.Facts) != 0 {
		t.Errorf("33 words: %+v", p)
	}
}

// #34: a sweep deletes a fact 30 days and 1 ms after it was forgotten, quarantined or expired, and not 1 ms before 30 days.
// Each was made long before that. An active fact stays, and one with a binding in any state while nobody knows of its epoch
// (TestSweepBound). Until sweeps have followed one another for a day, nothing goes, so a start with a clock that is wrong by
// far deletes nothing.
func TestSweep(t *testing.T) {
	s := open(t)
	old := func(f *Fact) { f.Created = t0.Add(-200 * day).UnixMilli() }
	expires := func(f *Fact) { f.Expires = t0.UnixMilli() }
	forgotten := func(f *Fact) { f.State = Forgotten }
	names := map[string][]func(*Fact){"forgotten": {forgotten}, "quarantined": {quarantined}, "expired": {expires, func(f *Fact) { f.Changed = f.Created }},
		"active": {func(f *Fact) { f.Changed = f.Created }}, "bound, forgotten": {bound(1), forgotten}, "bound, expired": {bound(1), expires}}
	for name, set := range names {
		put(t, s, a(append([]func(*Fact){old, says(name, "b")}, set...)...))
	}
	sweep := func(now time.Time) []string {
		t.Helper()
		if err := s.Sweep(now, nil); err != nil {
			t.Fatal(err)
		}
		rows, err := s.db.Read().Query(`SELECT title FROM facts ORDER BY title`)
		if err != nil {
			t.Fatal(err)
		}
		defer rows.Close()
		var out []string
		for rows.Next() {
			var x string
			if err := rows.Scan(&x); err != nil {
				t.Fatal(err)
			}
			out = append(out, x)
		}
		return out
	}
	all, kept := []string{"active", "bound, expired", "bound, forgotten", "expired", "forgotten", "quarantined"}, []string{"active", "bound, expired", "bound, forgotten"}
	due := t0.Add(30 * day)
	for _, c := range []struct {
		name string
		now  time.Time
		want []string
	}{
		{"a start 60 days ahead", t0.Add(60 * day), all},
		{"the clock is right again", due.Add(-36 * time.Hour), all},
		{"half a day later", due.Add(-24 * time.Hour), all},
		{"1 ms before 30 days", due.Add(-time.Millisecond), all},
		{"30 days", due, all},
		{"1 ms after", due.Add(time.Millisecond), kept},
	} {
		if got := sweep(c.now); !slices.Equal(got, c.want) {
			t.Errorf("%s: %q, want %q", c.name, got, c.want)
		}
	}
}

// #34: one byte that the disk changed in the meta of a fact stops no clean-up: the fact goes with the others. facts_op is
// an index on meta, and SQLite works out the entry of each fact that it deletes.
func TestDeleteDamaged(t *testing.T) {
	s := open(t)
	put(t, s, a())
	f := put(t, s, a())
	put(t, s, a())
	s.Close()
	file, err := os.ReadFile(s.path)
	if err != nil {
		t.Fatal(err)
	}
	task := []byte(f.Meta.Task + `"`)
	if n := bytes.Count(file, task); n != 1 {
		t.Fatalf("the file has the fact's task %d times", n)
	}
	if err := os.WriteFile(s.path, bytes.Replace(file, task, []byte(f.Meta.Task+` `), 1), 0o600); err != nil {
		t.Fatal(err)
	}
	if s, err = Open(s.path); err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	var valid, left int
	if err := s.db.Read().QueryRow(`SELECT sum(json_valid(meta)) FROM facts`).Scan(&valid); err != nil || valid != 2 {
		t.Fatalf("%d facts have a meta that is JSON (%v), want 2", valid, err)
	}
	if err := s.Retire("claude", "claude#1"); err != nil {
		t.Error(err)
	}
	if err := s.db.Read().QueryRow(`SELECT count(*) FROM facts`).Scan(&left); err != nil || left != 0 {
		t.Errorf("%d facts are left (%v)", left, err)
	}
}

// #34: a removed agent's facts go, in more than one step, and those that others sent to its name. Those of a later agent of
// the same name stay, and what the removed one wrote elsewhere.
func TestRetire(t *testing.T) {
	s := open(t)
	if err := exec(t, s, `WITH RECURSIVE c(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM c WHERE i < 600)
		INSERT INTO facts(id, scope, state, taint, author, first, title, body, meta, created_at, changed_at)
		SELECT 'fact_' || i, 'agent/claude#1', 'active', 0, 'claude#1', 'claude', 't', 'b', '{}', 1, 1 FROM c`); err != nil {
		t.Fatal(err)
	}
	codex := func(f *Fact) { f.Author = "codex#2" }
	put(t, s, a(in("agent/claude"), codex, quarantined))
	keep := []Fact{put(t, s, a(in("agent/claude#2"), func(f *Fact) { f.Author = "claude#2" })), put(t, s, a(in("agent/claude#11"), func(f *Fact) { f.Author = "claude#11" })),
		put(t, s, a(in("project/site"), quarantined)), put(t, s, a(in("agent/codex"), quarantined))}
	if err := s.Retire("claude", "claude#1"); err != nil {
		t.Fatal(err)
	}
	var left int
	if err := s.db.Read().QueryRow(`SELECT count(*) FROM facts`).Scan(&left); err != nil || left != len(keep) {
		t.Errorf("%d facts are left (%v), want %d", left, err, len(keep))
	}
	for _, f := range keep {
		var n int
		if err := s.db.Read().QueryRow(`SELECT count(*) FROM facts WHERE id = ?`, f.ID).Scan(&n); err != nil || n != 1 {
			t.Errorf("%s by %s is gone (%v)", f.Scope, f.Author, err)
		}
	}
}

// #34: SQLite overwrites what a delete frees, and each clean-up empties the write-ahead log. So the text of a deleted fact is in
// neither file any more, wherever it was before. A read that is in the way for too long fails no clean-up, and the next
// sweep empties the log.
func TestSecureDelete(t *testing.T) {
	const marker = "marker-7f3a"
	has := func(s *Store) (in []string) {
		t.Helper()
		for _, f := range []string{"memory.db", "memory.db-wal"} {
			b, err := os.ReadFile(filepath.Join(filepath.Dir(s.path), f))
			if err != nil {
				t.Fatal(err)
			}
			if strings.Contains(string(b), marker) {
				in = append(in, f)
			}
		}
		return in
	}
	old := func(f *Fact) { f.State, f.Changed = Forgotten, t0.Add(-31*day).UnixMilli() }
	for name, clean := range map[string]func(*Store) error{
		"Retire": func(s *Store) error { return s.Retire("claude", "claude#1") },
		"Sweep":  func(s *Store) error { return errors.Join(s.Sweep(t0, nil), s.Sweep(t0.Add(25*time.Hour), nil)) },
	} {
		for _, where := range []string{"memory.db-wal", "memory.db"} {
			s := open(t)
			put(t, s, a(says("t", strings.Repeat(marker, 1000)), old))
			if where == "memory.db" {
				if err := s.db.Truncate(); err != nil {
					t.Fatal(err)
				}
			}
			if got := has(s); !slices.Equal(got, []string{where}) {
				t.Fatalf("%s: the text is in %v before, want %s", name, got, where)
			}
			if err := clean(s); err != nil || len(has(s)) != 0 {
				t.Errorf("%s with the text in %s: %v, and it is still in %v", name, where, err, has(s))
			}
		}
	}

	s := open(t)
	put(t, s, a(says("t", strings.Repeat(marker, 1000))))
	if err := exec(t, s, `PRAGMA busy_timeout = 50`); err != nil {
		t.Fatal(err)
	}
	read, err := s.db.Read().Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer read.Rollback()
	var n int
	if err := read.QueryRow(`SELECT count(*) FROM facts`).Scan(&n); err != nil || n != 1 {
		t.Fatalf("%d facts, %v", n, err)
	}
	if err := s.Retire("claude", "claude#1"); err != nil || len(has(s)) == 0 {
		t.Fatalf("a clean-up beside a read: %v, and the text is in %v", err, has(s))
	}
	read.Rollback()
	if err := s.Sweep(t0, nil); err != nil || len(has(s)) != 0 {
		t.Errorf("the next sweep: %v, and the text is still in %v", err, has(s))
	}
}

// racing says that the race detector is on (race_test.go).
var racing bool

// cpu is the CPU time this process has used. What else the host does moves it far less than a clock (#1037).
func cpu(t *testing.T) time.Duration {
	var u syscall.Rusage
	if err := syscall.Getrusage(syscall.RUSAGE_SELF, &u); err != nil {
		t.Fatal(err)
	}
	return time.Duration(u.Utime.Nano() + u.Stime.Nano())
}

// #34: with 2,000 facts and 4 MiB in one scope, a search for 32 words, each in many of them, takes at most 500 ms of CPU time.
// The same work takes GitHub's amd64 runners 380 ms, and up to 590 ms if other machines share the core, so the test allows twice as
// much (#1037). A search that did its work three times would still fail there. One of ten searches has to be that fast. The race
// detector makes each several times slower, so with it the test only logs the time.
func TestSearchTime(t *testing.T) {
	s := open(t)
	if err := s.db.Write(context.Background(), func(tx *sql.Tx) error {
		st, err := tx.Prepare(`INSERT INTO facts(id, scope, state, taint, author, first, title, body, meta, created_at, changed_at) VALUES(?, ?, 'active', 0, 'claude#1', 'claude', ?, ?, '{}', 1, 1)`)
		if err != nil {
			return err
		}
		x := uint32(1)
		word := func(n uint32) string { x = x*1664525 + 1013904223; return fmt.Sprint("w", (x>>8)%n) }
		for i := range 2000 {
			var b strings.Builder
			for b.Len() < 4<<20/2000-16 {
				b.WriteString(word(64) + " " + word(20000) + " ")
			}
			if _, err := st.Exec(fmt.Sprint("fact_", i), own, word(64), b.String()); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	var words []string
	for i := range 32 {
		words = append(words, fmt.Sprint("w", i))
	}
	u, err := s.Used("claude#1", "claude", "", "", 0)
	if err != nil || u.Rows != 2000 || u.Bytes < 4<<20-32*2000 {
		t.Fatalf("%+v, %v", u, err)
	}
	const limit = time.Second
	best, tries := time.Hour, 10
	if racing {
		tries = 1
	}
	for ; tries > 0 && best > limit; tries-- {
		start := cpu(t)
		if p := read(t, s, own, Reader{Now: clock(t0)}, strings.Join(words, " ")); len(p.Facts) != maxEach || !p.More {
			t.Fatalf("%d facts, more %v", len(p.Facts), p.More)
		}
		best = min(best, cpu(t)-start)
	}
	t.Logf("%v of CPU time for %d facts with %d bytes", best, u.Rows, u.Bytes)
	if best > limit && !racing {
		t.Errorf("a search takes %v of CPU time", best)
	}
}
