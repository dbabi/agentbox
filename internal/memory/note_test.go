package memory

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"agentbox/internal/ids"
)

// noteOf is what f's note has to be: the hashes and lengths of its two texts, and no word of them.
func noteOf(f Fact) Note {
	return Note{ID: f.ID, BodySHA256: fmt.Sprintf("%x", sha256.Sum256([]byte(f.Body))), BodyLen: len(f.Body),
		TitleSHA256: fmt.Sprintf("%x", sha256.Sum256([]byte(f.Title))), TitleLen: len(f.Title), State: f.State, CreatedAt: f.Created}
}

func notesOf(facts ...Fact) (all []Note) {
	for _, f := range facts {
		all = append(all, noteOf(f))
	}
	return all
}

// at is a fact whose id says that it was stored at t.
func at(t time.Time) func(*Fact) {
	return func(f *Fact) {
		const digits = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"
		id, ms := []byte(f.ID), t.UnixMilli()
		for i := len("fact_") + 9; i >= len("fact_"); i, ms = i-1, ms>>5 {
			id[i] = digits[ms&31]
		}
		f.ID = string(id)
	}
}

// byImport marks f as Import does.
func byImport(t *testing.T, s *Store, f Fact) {
	t.Helper()
	if err := exec(t, s, `UPDATE facts SET meta = json_set(meta, '$.imported', json('true')) WHERE id = ?`, f.ID); err != nil {
		t.Fatal(err)
	}
}

// #963 (B-G6.1): the notes of an epoch are the facts that count for it, active or forgotten, also once they have expired. The
// newest comes first, whatever its times say. Those of an older epoch, of another workspace, in quarantine or without a
// binding aren't among them, nor are those that came with an import: of these the active ones that haven't expired are counted.
func TestNotes(t *testing.T) {
	s := open(t)
	if got, imports, err := s.Notes(ws, 7, t0); err != nil || len(got) != 0 || imports != 0 {
		t.Errorf("an empty file: %+v, %d, %v", got, imports, err)
	}
	for _, set := range [][]func(*Fact){{bound(7)}, {bound(7), forgotten}, {bound(7), quarantined}, {bound(6)}, {bound(7), elsewhereBound}, {},
		{bound(7), until(t0)}, {bound(7), until(t0.Add(time.Millisecond))}, {bound(7), until(t0.Add(time.Hour))}} {
		byImport(t, s, put(t, s, a(append(set, says("of an import", "b"))...)))
	}
	put(t, s, a(says("older epoch", "b"), bound(6)))
	first := put(t, s, a(says("t", "b"), bound(7)))
	put(t, s, a(says("elsewhere", "b"), bound(7), elsewhereBound))
	second := put(t, s, a(says("é", strings.Repeat("long\x1b[2J\n", 1000)), bound(7), forgotten, func(f *Fact) { f.Created -= 5000 }))
	put(t, s, a(says("ended", "b"), bound(7), quarantined))
	put(t, s, a(says("no binding", "b")))
	third := put(t, s, a(says("", ""), bound(7), until(t0)))
	got, imports, err := s.Notes(ws, 7, t0)
	if want := notesOf(third, second, first); err != nil || !slices.Equal(got, want) || imports != 3 {
		t.Errorf("%+v, %d of an import, %v\nwant %+v and 3", got, imports, err, want)
	}
	// two hashes that anybody can look up, so that this test doesn't only compare one computation with another
	if n := got[2]; n.BodySHA256 != "3e23e8160039594a33894f6564e1b1348bbd7a0088d42c4acb73eeaed59c009d" || n.TitleSHA256 != "e3b98a4da31a127d4bde6e43033f66ba274cab0eb7eb1c70ec41402bf6273dd8" {
		t.Errorf("the body b and the title t: %+v", n)
	}
	if n := got[1]; n.TitleLen != 2 || n.BodyLen != 9000 {
		t.Errorf("lengths are bytes: %+v", n)
	}
}

// #963 (B-G9): the new notes of a workspace are those that were stored after a fact, in every state and of every epoch, but for
// those that a person has released or that came with an import. All are counted, and the newest 20 named. Without a fact all are
// new.
func TestNewNotes(t *testing.T) {
	s := open(t)
	is := func(what, after string, n int64, want ...Fact) {
		t.Helper()
		if got, newest, err := s.NewNotes(ws, after); err != nil || got != n || !slices.Equal(newest, notesOf(want...)) {
			t.Errorf("%s: %d, %+v, %v\nwant %d, %+v", what, got, newest, err, n, notesOf(want...))
		}
	}
	is("an empty file", "", 0)
	is("an empty file, after a fact", ids.New(ids.Fact), 0)
	put(t, s, a(says("no binding", "b")))
	put(t, s, a(says("elsewhere", "b"), bound(1), elsewhereBound))
	one := put(t, s, a(says("1", "one"), bound(1)))
	two := put(t, s, a(says("2", "two"), bound(2), forgotten))
	is("two epochs, one of them forgotten", "", 2, two, one)
	is("after the first", one.ID, 1, two)
	is("after the last", two.ID, 0)
	three := put(t, s, a(says("3", "three"), bound(1), quarantined)) // its epoch has ended before a digest came
	other := put(t, s, a(says("elsewhere", "b"), bound(3), elsewhereBound))
	is("one whose epoch has ended", two.ID, 1, three)
	is("after another workspace's fact", other.ID, 0)
	four := put(t, s, a(says("4", "four"), bound(3), quarantined))
	is("one more", two.ID, 2, four, three)
	if err := s.Release(t.Context(), four.ID, four.BodyHash(), "boxadmin:ssh", t0, func(f Fact) (string, error) { return f.Scope, nil }); err != nil {
		t.Fatal(err)
	}
	is("a released one doesn't count", two.ID, 1, three)
	is("after one that was released since", four.ID, 0)
	byImport(t, s, put(t, s, a(says("of an import", "b"), bound(3))))
	is("one that came with an import", two.ID, 1, three)
	var many []Fact
	for i := range 25 {
		many = append(many, put(t, s, a(says("t", strings.Repeat("x", i)), bound(3))))
	}
	slices.Reverse(many)
	is("more than 20", three.ID, 25, many[:20]...)
	is("exactly 20", many[20].ID, 20, many[:20]...)
	if _, _, err := (*Store)(nil).NewNotes(ws, ""); !errors.Is(err, ErrNoUse) {
		t.Errorf("no store: %v", err)
	}
}

// #963: what was stored after the fact that one asks after is new, whatever the ids say. If that fact is gone, the times in the ids
// decide: an id is made as its fact is stored. The row's own time is from before that, because the gate waits for auditd in between.
// Then a note of the same millisecond is new, and one that a clock stored which had gone back is not.
func TestNewNotesAfterOneThatIsGone(t *testing.T) {
	s := open(t)
	before := put(t, s, a(says("before", "b"), bound(1), at(t0.Add(-time.Millisecond))))
	mark := put(t, s, a(says("mark", "b"), bound(1), at(t0)))
	after := put(t, s, a(says("after", "b"), bound(1), at(t0.Add(time.Millisecond)), func(f *Fact) { f.Created = t0.Add(-time.Minute).UnixMilli() }))
	same := put(t, s, a(says("in the same millisecond", "b"), bound(1), at(t0), func(f *Fact) { f.ID = f.ID[:15] + strings.Repeat("0", 16) })) // before mark's id
	back := put(t, s, a(says("by a clock that went back", "b"), bound(1), at(t0.Add(-time.Hour))))
	want := []Fact{back, same, after}
	for _, gone := range []bool{false, true} {
		if gone {
			if err := s.Purge(t.Context(), mark.ID, mark.BodyHash(), t0); err != nil {
				t.Fatal(err)
			}
			want = want[1:]
		}
		if n, newest, err := s.NewNotes(ws, mark.ID); err != nil || n != int64(len(want)) || !slices.Equal(newest, notesOf(want...)) {
			t.Errorf("the mark is gone: %v: %d, %+v, %v, want %+v (and not %s)", gone, n, newest, err, notesOf(want...), before.ID)
		}
	}
}

// #963: a count that rootd takes is at most 20,000, however many facts there are. So a higher one is given as that, and doesn't
// make rootd refuse the answer.
func TestCountsEnd(t *testing.T) {
	s := open(t)
	const more = maxCount + 5
	if err := exec(t, s, `WITH RECURSIVE i(x) AS (SELECT 1 UNION ALL SELECT x + 1 FROM i WHERE x < ?)
		INSERT INTO facts(id, scope, state, taint, author, first, title, body, meta, created_at, changed_at)
		SELECT printf('fact_%026d', x), 'agent/claude#1', 'quarantined', 1, 'claude#1', 'codex', '', '', '{}', 1, 1 FROM i`, more); err != nil {
		t.Fatal(err)
	}
	if got, err := s.Counts(t0); err != nil || got["claude#1"].Waiting != maxCount {
		t.Errorf("%d facts wait: %+v, %v", more, got, err)
	}
	if err := exec(t, s, `UPDATE facts SET ws_subject = 'workspace:claude#1', ws_epoch = 1`); err != nil {
		t.Fatal(err)
	}
	if n, newest, err := s.NewNotes(ws, ""); err != nil || n != maxCount || len(newest) != 20 {
		t.Errorf("%d notes are new: %d, %d named, %v", more, n, len(newest), err)
	}
	if err := exec(t, s, `UPDATE facts SET state = 'active', meta = '{"imported":true}'`); err != nil {
		t.Fatal(err)
	}
	if all, imports, err := s.Notes(ws, 1, t0); err != nil || len(all) != 0 || imports != maxCount {
		t.Errorf("%d facts came with an import: %d, and %d notes, %v", more, imports, len(all), err)
	}
}
