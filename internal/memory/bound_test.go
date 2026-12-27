package memory

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"fmt"
	"maps"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"modernc.org/sqlite"
)

// row is what these tests read of one fact, past every rule of a read.
type row struct {
	State, To      string
	Epoch, Changed int64
}

// rows are all facts, by their title.
func rows(t testing.TB, s *Store) map[string]row {
	t.Helper()
	got, err := s.db.Read().Query(`SELECT title, state, coalesce(ws_subject, ''), coalesce(ws_epoch, 0), changed_at FROM facts`)
	if err != nil {
		t.Fatal(err)
	}
	defer got.Close()
	out := map[string]row{}
	for got.Next() {
		var name string
		var r row
		if err := got.Scan(&name, &r.State, &r.To, &r.Epoch, &r.Changed); err != nil {
			t.Fatal(err)
		}
		out[name] = r
	}
	return out
}

func named(title string) func(*Fact) { return func(f *Fact) { f.Title = title } }

// elsewhereBound moves a binding to a workspace that the tests' reader doesn't write in.
func elsewhereBound(f *Fact) { f.BoundTo = other }

const other = "workspace:claude#2"

// #961 (B-G10.1): the facts of one epoch of a workspace have a number of places. An active one takes a place, also once it has
// expired, and so does a forgotten one, whoever wrote it. The last place is given in the transaction that stores the fact:
// without one, nothing is stored.
func TestBoundPlaces(t *testing.T) {
	s := open(t)
	for _, set := range [][]func(*Fact){
		{bound(7)}, {bound(7), until(t0.Add(-day))}, {bound(7), forgotten}, // these three count
		{bound(7), quarantined}, {bound(6)}, {bound(8)}, {bound(7), elsewhereBound}, {tainted, quarantined}, {},
	} {
		put(t, s, a(set...))
	}
	count := func(want int64) {
		t.Helper()
		if u, err := s.Used("codex#2", "codex", "", ws, 7); err != nil || u.Bound != want {
			t.Errorf("%d facts count (%v), want %d", u.Bound, err, want)
		}
	}
	count(3)
	l := free
	for _, c := range []struct {
		name  string
		limit int64
		want  error
	}{{"the fourth of 4", 4, nil}, {"the fifth", 4, ErrNoPlace}, {"a limit of 0", 0, ErrNoPlace}} {
		l.Bound = c.limit
		full, err := s.Put(a(named(c.name), bound(7)), l)
		got, stored := rows(t, s)[c.name]
		if full != nil || err != c.want || stored != (err == nil) || stored && got != (row{Active, ws, 7, t0.UnixMilli()}) {
			t.Errorf("%s: %v, %v, want %v, and its row is %+v", c.name, full, err, c.want, got)
		}
	}
	count(4)
	if full, err := s.Put(a(named("no binding")), l); full != nil || err != nil || rows(t, s)["no binding"] != (row{State: Active, Changed: t0.UnixMilli()}) {
		t.Errorf("a clean fact beside a limit of 0: %v, %v, and its row is %+v", full, err, rows(t, s)["no binding"])
	}
	// two at once for the last place
	l.Bound = 5
	var wg sync.WaitGroup
	errs := make([]error, 2)
	for i := range errs {
		wg.Go(func() { _, errs[i] = s.Put(a(bound(7), named(fmt.Sprint("racer ", i))), l) })
	}
	wg.Wait()
	if errs[0] == errs[1] || errs[0] != nil && errs[0] != ErrNoPlace || errs[1] != nil && errs[1] != ErrNoPlace {
		t.Errorf("two facts for one place: %v", errs)
	}
	for i, err := range errs {
		if got, stored := rows(t, s)[fmt.Sprint("racer ", i)]; stored != (err == nil) || stored && got != (row{Active, ws, 7, t0.UnixMilli()}) {
			t.Errorf("the racer that gets %v has the row %+v", err, got)
		}
	}
	count(5)
}

// #961 (§8): an epoch that has ended takes the active facts of the epochs before the present one into quarantine, at the time of
// the step, and they keep their binding. Every other fact stays as it is, also one of a later epoch: then the caller's is old.
func TestEnd(t *testing.T) {
	s, id := open(t), map[string]string{}
	for name, set := range map[string][]func(*Fact){
		"first": {bound(1)}, "older": {bound(6)}, "expired": {bound(6), until(t0)}, "present": {bound(7)}, "later": {bound(8)},
		"forgotten": {bound(6), forgotten}, "waits": {bound(6), quarantined}, "elsewhere": {bound(6), elsewhereBound},
		"clean": {}, "tainted": {tainted, released},
	} {
		id[name] = put(t, s, a(append(set, named(name))...)).ID
	}
	want, now := rows(t, s), t0.Add(time.Hour)
	// With no fact to change it writes nothing. So it doesn't wait for a writer either: this one ends after it.
	if err := s.db.Write(context.Background(), func(*sql.Tx) error {
		done := make(chan error, 1)
		go func() { done <- s.End(ws, 1, now) }()
		select {
		case err := <-done:
			return err
		case <-time.After(10 * time.Second):
			return errors.New("it waits for the writer")
		}
	}); err != nil {
		t.Errorf("an end with nothing to do: %v", err)
	}
	for _, name := range []string{"first", "older", "expired"} {
		r := want[name]
		r.State, r.Changed = Quarantined, now.UnixMilli()
		want[name] = r
	}
	for _, at := range []time.Time{now, now.Add(time.Hour)} { // the second time there is nothing left to change
		if err := s.End(ws, 7, at); err != nil {
			t.Fatal(err)
		}
		if got := rows(t, s); !reflect.DeepEqual(got, want) {
			t.Errorf("at %v: %+v\nwant %+v", at, got, want)
		}
	}
	if err := s.End(ws, 9, now); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		active bool
		fact   string
		want   []string
	}{
		{true, "", []string{other}}, {false, "", []string{ws, other}}, {true, "elsewhere", []string{other}}, {true, "waits", nil}, {false, "waits", []string{ws}}, {true, "clean", nil},
	} {
		if got, err := s.Workspaces(c.active, id[c.fact]); err != nil || !slices.Equal(got, c.want) {
			t.Errorf("Workspaces(%v, %q) is %q, %v, want %q", c.active, c.fact, got, err, c.want)
		}
	}
}

// #961 (§8): a sweep leaves each fact with a binding while its epoch lasts, or while nobody knows whether it does. An active one
// stays past its expiry. Once the epoch has ended, a fact goes 30 days after its last change, and End is such a change.
func TestSweepBound(t *testing.T) {
	s := open(t)
	old := func(f *Fact) { f.Created = t0.Add(-200 * day).UnixMilli() }
	for name, set := range map[string][]func(*Fact){
		"active": {bound(7)}, "expired": {bound(7), until(t0)}, "forgotten": {bound(7), forgotten}, "waits": {bound(7), quarantined},
		"next": {bound(8)}, "next, forgotten": {bound(8), forgotten}, "elsewhere": {bound(7), forgotten, elsewhereBound},
	} {
		put(t, s, a(append(set, old, named(name))...))
	}
	left := slices.Sorted(maps.Keys(rows(t, s)))
	month := t0.Add(30 * day)
	lasts, over := map[string]int64{ws: 7, "workspace:codex#3": 9}, map[string]int64{ws: 8}
	sweep := func(name string, now time.Time, epochs map[string]int64, gone ...string) {
		t.Helper()
		if err := s.Sweep(now, epochs); err != nil {
			t.Fatal(err)
		}
		left = slices.DeleteFunc(left, func(f string) bool { return slices.Contains(gone, f) })
		if got := slices.Sorted(maps.Keys(rows(t, s))); !slices.Equal(got, left) {
			t.Errorf("%s: %q are left, want %q", name, got, left)
		}
	}
	sweep("the first sweep", month.Add(-day), nil)
	sweep("30 days, and the epoch has ended", month, over)
	sweep("a day later, and nobody knows of the epoch", month.Add(day), nil)
	sweep("31 days after the expiry, and the epoch lasts", month.Add(day), lasts)
	sweep("the epoch has ended", month.Add(day), over, "forgotten", "waits")
	if err := s.End(ws, 8, month.Add(day)); err != nil {
		t.Fatal(err)
	}
	for d := time.Duration(1); d <= 30; d++ { // sweeps follow one another, or none deletes
		sweep(fmt.Sprintf("%d days after the end", d), month.Add((1+d)*day), over)
	}
	sweep("1 ms more", month.Add(31*day+time.Millisecond), over, "active", "expired")
}

// ranks is what TestBoundRank's searches note: a fact's n, and the bm25 score by which the search sorts it.
var ranks []string

func init() {
	sqlite.MustRegisterScalarFunction("noted", 2, func(_ *sqlite.FunctionContext, args []driver.Value) (driver.Value, error) {
		ranks = append(ranks, fmt.Sprint(args[0], " ", args[1]))
		return args[1], nil
	})
}

// #961 (B-G5.3): facts with a binding change no score and no order: not those of another agent, and not those of the same
// agent's other facts. The search is the product's own, and notes the score by which it sorts each fact. Every fact here has
// words of the query, and one more fact in the reader's own scope does change the scores.
func TestBoundRank(t *testing.T) {
	order := tables[1].order
	tables[1].order = strings.Replace(order, "rank", "noted(rowid, rank)", 1)
	t.Cleanup(func() { tables[1].order = order })
	s := open(t)
	const query = "restart the nginx proxy"
	many := func(set ...func(*Fact)) {
		t.Helper()
		for i := range maxEach {
			put(t, s, a(append(set, says("nginx", strings.Repeat("restart the nginx proxy ", i+1)))...))
		}
	}
	for _, text := range []string{"restart nginx after the proxy changed", "the proxy is nginx, and nginx has two workers", "restart the box"} {
		put(t, s, a(says("note", text)))
		put(t, s, a(says("note", text), by("codex#2")))
	}
	type result struct {
		Facts  []Fact // without a binding
		Bound  int
		Scores []string
	}
	search := func(scope string, r Reader) (out result) {
		t.Helper()
		ranks, r.Now = nil, clock(t0)
		for _, f := range read(t, s, scope, r, query).Facts {
			if f.Bound() {
				out.Bound++
			} else {
				out.Facts = append(out.Facts, f)
			}
		}
		out.Scores = ranks
		return out
	}
	b := func() result { return search("agent/codex#2", Reader{Clean: true}) }
	mine := func() result { return search(own, Reader{Workspace: ws, Tainted: true, Epoch: 1}) }
	bBefore, before := b(), mine()
	if len(bBefore.Facts) != 3 || len(bBefore.Scores) != 3 || len(before.Facts) != 3 || len(before.Scores) != 3 {
		t.Fatalf("the searches give %+v and %+v, want 3 facts and 3 scores each", bBefore, before)
	}
	many(bound(1))
	if got := b(); !reflect.DeepEqual(got, bBefore) {
		t.Errorf("20 bound facts of another agent change %+v into %+v", bBefore, got)
	}
	if before.Bound = maxEach; !reflect.DeepEqual(mine(), before) {
		t.Errorf("20 bound facts change what their own agent gets without a binding: %+v, want %+v", mine(), before)
	}
	many()
	if got := b(); !reflect.DeepEqual(got, bBefore) {
		t.Errorf("20 facts of another agent change %+v into %+v", bBefore, got)
	}
	put(t, s, a(says("nginx", "the nginx proxy"), by("codex#2")))
	if got := b(); len(got.Facts) != 4 || slices.ContainsFunc(bBefore.Scores, func(x string) bool { return slices.Contains(got.Scores, x) }) {
		t.Errorf("one more fact in the reader's scope leaves a score of %q: %q", bBefore.Scores, got.Scores)
	}
}
