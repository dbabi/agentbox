package memory

import (
	"bufio"
	"bytes"
	"cmp"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"math/rand/v2"
	"os"
	osexec "os/exec"
	"regexp"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"agentbox/internal/ids"
)

// readsEnv names the file that this test binary reads as another process (TestMain).
const readsEnv = "AGENTBOX_MEMORY_TEST_READS"

// TestMain runs the tests, or as the child of one holds a read of a memory.db until its input ends.
func TestMain(m *testing.M) {
	path := os.Getenv(readsEnv)
	if path == "" {
		os.Exit(m.Run())
	}
	db, err := sql.Open("sqlite", "file:"+path+"?mode=ro")
	if err == nil {
		var tx *sql.Tx
		if tx, err = db.Begin(); err == nil {
			var n int
			err = tx.QueryRow(`SELECT count(*) FROM facts`).Scan(&n) // from here on the read has its state of the file
		}
	}
	fmt.Println("reading", err)
	bufio.NewReader(os.Stdin).ReadString('\n')
}

// elsewhere has another process hold a read of s's file until end.
func elsewhere(t *testing.T, s *Store) (end func()) {
	t.Helper()
	c := osexec.Command(os.Args[0])
	c.Env = append(os.Environ(), readsEnv+"="+s.path)
	in, err1 := c.StdinPipe()
	out, err2 := c.StdoutPipe()
	if err := cmp.Or(err1, err2, c.Start()); err != nil {
		t.Fatal(err)
	}
	if line, err := bufio.NewReader(out).ReadString('\n'); line != "reading <nil>\n" {
		t.Fatalf("the other process: %q, %v", line, err)
	}
	end = func() { in.Close(); c.Wait() }
	t.Cleanup(end)
	return end
}

// has is which files of s hold text.
func has(t testing.TB, s *Store, text string) (in []string) {
	t.Helper()
	for _, name := range []string{"memory.db", "memory.db-wal", "memory.db-shm"} {
		b, err := os.ReadFile(strings.TrimSuffix(s.path, "memory.db") + name)
		if err != nil {
			t.Fatal(err)
		}
		if bytes.Contains(b, []byte(text)) {
			in = append(in, name)
		}
	}
	return in
}

// count is the number of rows in table.
func count(t testing.TB, s *Store, table string) (n int) {
	t.Helper()
	if err := s.db.Read().QueryRow(`SELECT count(*) FROM ` + table).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// why is what an Incomplete says of err, or another error's text.
func why(err error) string {
	if e := (Incomplete{}); errors.As(err, &e) {
		return e.Why
	}
	return fmt.Sprint(err)
}

// by is a fact that author wrote, in a scope of its own.
func by(author string) func(*Fact) {
	return func(f *Fact) { f.Author, f.Scope, f.First = author, "agent/"+author, strings.Split(author, "#")[0] }
}

func until(at time.Time) func(*Fact) { return func(f *Fact) { f.Expires = at.UnixMilli() } }
func forgotten(f *Fact)              { f.State = Forgotten }

// #958: the list has what waits for a person, the oldest write first, whatever its date and its id say: in quarantine, not
// expired and without a binding. all adds the rest, and agent takes the facts that an agent of that name wrote. Notes of an
// ended epoch are counted beside it. It goes on behind a fact, also behind one that doesn't wait any more, but not behind
// one that is gone.
func TestList(t *testing.T) {
	s := open(t)
	store := map[string]Fact{}
	for _, f := range []struct {
		title string
		set   []func(*Fact)
	}{
		{"first", []func(*Fact){quarantined}},
		{"clock back", []func(*Fact){quarantined, func(f *Fact) { f.Created = t0.Add(-day).UnixMilli() }}},
		{"active", nil},
		{"other", []func(*Fact){by("codex#2"), quarantined, in("project/site"), tainted}},
		{"forgotten", []func(*Fact){forgotten}},
		{"expired", []func(*Fact){quarantined, until(t0)}},
		{"in time", []func(*Fact){quarantined, until(t0.Add(time.Millisecond))}},
		{"ended", []func(*Fact){quarantined, bound(7)}},
		{"bound", []func(*Fact){bound(8)}},
		{"later one", []func(*Fact){by("claude#3"), quarantined}},
		{"like it", []func(*Fact){by("claude-2#4"), quarantined}},
		{"like it too", []func(*Fact){by("claud#5"), quarantined, bound(7)}},
	} {
		store[f.title] = put(t, s, a(append([]func(*Fact){says(f.title, strings.Repeat("é", len(store)))}, f.set...)...))
	}
	// list is the titles, in pages of n facts
	list := func(agent string, all bool, after string, n int) (titles []string, notes int) {
		t.Helper()
		for more := true; more; {
			got := 0
			var err error
			more, notes, err = s.List(agent, all, after, t0, func(f Fact, size int64) bool {
				if got == n {
					return false
				}
				got++
				titles, after = append(titles, f.Title), f.ID
				want := store[f.Title]
				if size != int64(len(want.Body)) || want.Meta.Task != f.Meta.Task {
					t.Errorf("%s: a body of %d bytes by %s, want %d by %s", f.Title, size, f.Meta.Task, len(want.Body), want.Meta.Task)
				}
				want.Body, want.First, want.Changed, want.BoundTo, want.BoundEpoch = "", "", 0, "", 0
				if fmt.Sprintf("%+v", f) != fmt.Sprintf("%+v", want) {
					t.Errorf("listed %+v, stored %+v", f, want)
				}
				return true
			})
			if err != nil {
				t.Fatal(err)
			}
		}
		return titles, notes
	}
	every := []string{"first", "clock back", "active", "other", "forgotten", "expired", "in time", "ended", "bound", "later one", "like it", "like it too"}
	for _, c := range []struct {
		agent string
		all   bool
		after string
		want  []string
		notes int
	}{
		{"", false, "", []string{"first", "clock back", "other", "in time", "later one", "like it"}, 2},
		{"", true, "", every, 2},
		{"claude", false, "", []string{"first", "clock back", "in time", "later one"}, 1},
		{"claude", true, "", []string{"first", "clock back", "active", "forgotten", "expired", "in time", "ended", "bound", "later one"}, 1},
		{"codex", false, "", []string{"other"}, 0},
		{"gemini", true, "", nil, 0},
		{"", false, "active", []string{"other", "in time", "later one", "like it"}, 2},
		{"codex", false, "other", nil, 0},
	} {
		after := ""
		if c.after != "" {
			after = store[c.after].ID
		}
		for _, n := range []int{1, 2, 100} {
			if got, notes := list(c.agent, c.all, after, n); !slices.Equal(got, c.want) || notes != c.notes {
				t.Errorf("agent %q, all %v, after %q, %d in a page: %q and %d notes, want %q and %d", c.agent, c.all, c.after, n, got, notes, c.want, c.notes)
			}
		}
	}
	if err := exec(t, s, `DELETE FROM facts WHERE id = ?`, store["first"].ID); err != nil {
		t.Fatal(err)
	}
	for _, after := range []string{store["first"].ID, "x"} {
		if _, _, err := s.List("", true, after, t0, func(Fact, int64) bool { t.Error("a fact behind one that is gone"); return true }); !errors.Is(err, ErrNoFact) {
			t.Errorf("behind one that is gone: %v", err)
		}
	}
}

// #958: the counts have an author for each number of a name. What waits is what the plain list has. The other two are what the
// limits count, so facts for which another agent sent the work aren't in them.
func TestCounts(t *testing.T) {
	s := open(t)
	put(t, s, a(says("t", "é"), quarantined))
	put(t, s, a(says("t", "é")))
	put(t, s, a(says("t", "é"), quarantined, until(t0)))
	put(t, s, a(says("t", "é"), quarantined, bound(1)))
	put(t, s, a(says("t", "é"), quarantined, func(f *Fact) { f.First = "codex" }))
	put(t, s, a(by("claude#3"), forgotten))
	put(t, s, a(by("codex#2"), quarantined, func(f *Fact) { f.First = "claude" }))
	got, err := s.Counts(t0)
	if want := map[string]Count{"claude#1": {Waiting: 2, Rows: 4, Bytes: 12}, "claude#3": {Rows: 1, Bytes: 2}, "codex#2": {Waiting: 1}}; err != nil || fmt.Sprint(got) != fmt.Sprint(want) {
		t.Errorf("%v, %v, want %v", got, err, want)
	}
	if u, err := s.Used("claude#1", "claude", "", "", 0); err != nil || u.Rows != got["claude#1"].Rows || u.Bytes != got["claude#1"].Bytes {
		t.Errorf("the limits count %+v (%v), and a person sees %+v", u, err, got["claude#1"])
	}
}

// #958: a release takes a fact that waits, and a reject also an active one, each with a binding too. Both want the body that the
// person saw. Whatever stops one changes nothing, and so does a release that its caller doesn't allow.
func TestDecide(t *testing.T) {
	s := open(t)
	no := errors.New("no")
	for _, c := range []struct {
		name            string
		set             []func(*Fact)
		release, reject string
	}{
		{"quarantined", []func(*Fact){quarantined}, "<nil>", "<nil>"},
		{"quarantined, for 1 ms more", []func(*Fact){quarantined, until(t0.Add(time.Millisecond))}, "<nil>", "<nil>"},
		{"quarantined, bound", []func(*Fact){quarantined, bound(3)}, "<nil>", "<nil>"},
		{"active", nil, "the fact is active", "<nil>"},
		{"active, bound", []func(*Fact){bound(3)}, "the fact is active", "<nil>"},
		{"forgotten", []func(*Fact){forgotten}, "the fact is forgotten", "the fact is forgotten"},
		{"forgotten, long ago", []func(*Fact){forgotten, until(t0)}, "the fact is forgotten", "the fact is forgotten"},
		{"active, expired", []func(*Fact){until(t0)}, "the fact is expired", "the fact is expired"},
		{"quarantined, expired", []func(*Fact){quarantined, until(t0)}, "the fact is expired", "the fact is expired"},
	} {
		for _, reject := range []bool{false, true} {
			f := put(t, s, a(c.set...))
			now, may := t0.Add(-time.Hour), func(got Fact) (string, error) { return "agent/" + got.Author + "0", nil }
			try := func(id, hash string, at time.Time, may func(Fact) (string, error)) string {
				if reject {
					return fmt.Sprint(s.Reject(t.Context(), id, hash, at))
				}
				return fmt.Sprint(s.Release(t.Context(), id, hash, "boxadmin:ssh", at, may))
			}
			is := func(what string, want Fact) {
				t.Helper()
				if got, err := s.Get(f.ID); err != nil || fmt.Sprintf("%+v", got) != fmt.Sprintf("%+v", want) {
					t.Errorf("%s, reject %v, %s: %+v (%v), want %+v", c.name, reject, what, got, err, want)
				}
			}
			if got := try(ids.New(ids.Fact), f.BodyHash(), now, may); got != ErrNoFact.Error() {
				t.Errorf("%s, reject %v: a fact that isn't there: %s", c.name, reject, got)
			}
			if got := try(f.ID, a(says("t", "B")).BodyHash(), now, may); got != ErrNoFact.Error() {
				t.Errorf("%s, reject %v: another body: %s", c.name, reject, got)
			}
			is("a refusal", f)
			if want := c.release; !reject && want == "<nil>" {
				if got := try(f.ID, f.BodyHash(), t0, func(Fact) (string, error) { return "", no }); got != "no" {
					t.Errorf("%s: a release that isn't allowed: %s", c.name, got)
				}
				is("a refusal", f)
			}
			want := f
			answer := c.reject
			if reject && answer == "<nil>" {
				want.State, want.Changed = Forgotten, t0.UnixMilli()
			}
			if !reject {
				if answer = c.release; answer == "<nil>" {
					want.State, want.Changed, want.ApprovedBy, want.Scope, want.BoundTo, want.BoundEpoch = Active, t0.UnixMilli(), "boxadmin:ssh", "agent/claude#10", "", 0
				}
			}
			if got := try(f.ID, f.BodyHash(), t0, may); got != answer {
				t.Errorf("%s, reject %v: %s, want %s", c.name, reject, got, answer)
			}
			is("after it", want)
		}
	}
}

// ROW13-13 in the store: a purge deletes a fact in any state and every byte of its text. Before it the text is in the file. A
// purge with another hash, or without one, deletes nothing. One for a fact that the daily sweep took a moment before does the
// rest all the same.
func TestPurge(t *testing.T) {
	s := open(t)
	for name, set := range map[string]func(*Fact){"active": func(*Fact) {}, "quarantined": quarantined, "forgotten": forgotten, "bound": bound(1), "expired": until(t0)} {
		f := put(t, s, a(says("title "+name, strings.Repeat("body "+name+" ", 1000)), set))
		if err := s.db.Truncate(); err != nil {
			t.Fatal(err)
		}
		for _, text := range []string{"title " + name, "body " + name} {
			if got := has(t, s, text); !slices.Equal(got, []string{"memory.db"}) {
				t.Errorf("%s: before the purge %q is in %v", name, text, got)
			}
		}
		for _, hash := range []string{"", a(says("t", "x")).BodyHash()} {
			if err := s.Purge(t.Context(), f.ID, hash, t0); !errors.Is(err, ErrNoFact) {
				t.Errorf("%s: a purge with the hash %q: %v", name, hash, err)
			}
		}
		if got, err := s.Get(f.ID); err != nil || got.Title != f.Title {
			t.Errorf("%s: after them: %+v, %v", name, got, err)
		}
		if err := s.Purge(t.Context(), f.ID, f.BodyHash(), t0); err != nil {
			t.Errorf("%s: %v", name, err)
		}
		if _, err := s.Get(f.ID); !errors.Is(err, ErrNoFact) {
			t.Errorf("%s: after the purge: %v", name, err)
		}
		for _, text := range []string{"title " + name, "body " + name} {
			if got := has(t, s, text); got != nil {
				t.Errorf("%s: after the purge %q is in %v", name, text, got)
			}
		}
	}
	f := put(t, s, a(says("t", "body swept")))
	if err := exec(t, s, `DELETE FROM facts`); err != nil {
		t.Fatal(err)
	}
	if got := has(t, s, "body swept"); got == nil {
		t.Error("a delete alone leaves no text")
	}
	if err := s.Purge(t.Context(), f.ID, f.BodyHash(), t0); err != nil || has(t, s, "body swept") != nil || count(t, s, "purges") != 0 {
		t.Errorf("a purge of a fact that is gone: %v, its text is in %v, and %d purges wait", err, has(t, s, "body swept"), count(t, s, "purges"))
	}
}

// #958: thousands of purges begin, between writes of facts of many sizes, and end together as they do at a start. Then no text
// of a purged fact is in the files, and those of the others are. A fact's text is one word over and over that no other fact
// has, so any piece of it longer than two words shows. Before the end some of them do, and the write-ahead log is empty then:
// secure_delete overwrites a row, and not what SQLite left behind when it moved that before.
func TestPurges(t *testing.T) {
	const facts, step = 20000, 200
	s, r := open(t), rand.New(rand.NewPCG(2, 2))
	var stored []Fact
	purged := map[string]bool{}
	for len(stored) < facts {
		if err := s.db.Write(t.Context(), func(tx *sql.Tx) error {
			for range step {
				w := fmt.Sprintf("q%06dz", len(stored))
				n := 1 + r.IntN(60)
				if r.IntN(50) == 0 {
					n *= 30 // over several pages
				}
				f := a(says(w, strings.Repeat(w, n)))
				stored = append(stored, f)
				if _, err := tx.Exec(`INSERT INTO facts(id, scope, state, taint, author, first, title, body, meta, created_at, changed_at) VALUES(?,?,'active',0,'claude#1','claude',?,?,'{}',1,1)`,
					f.ID, own, f.Title, f.Body); err != nil {
					return err
				}
			}
			for range step {
				if f := stored[r.IntN(len(stored))]; !purged[f.Title] {
					if err := begin(tx, f.ID, f.BodyHash(), t0); err != nil {
						return err
					}
					purged[f.Title] = true
				}
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.db.Truncate(); err != nil {
		t.Fatal(err)
	}
	// text is how many facts have some in the files: purged ones, and others
	text := func() (left, kept int) {
		seen := map[string]bool{}
		for _, name := range []string{"", "-wal", "-shm"} {
			b, err := os.ReadFile(s.path + name)
			if err != nil {
				t.Fatal(err)
			}
			for _, w := range regexp.MustCompile(`q[0-9]{6}z`).FindAll(b, -1) {
				seen[string(w)] = true
			}
		}
		for w := range seen {
			if purged[w] {
				left++
			} else {
				kept++
			}
		}
		return left, kept
	}
	others := facts - len(purged)
	left, kept := text()
	t.Logf("of %d purged facts %d have some text in the files before the purges end", len(purged), left)
	if left == 0 || kept != others || len(purged) < 5000 || count(t, s, "purges") != len(purged) {
		t.Fatalf("before: text of %d of %d purged facts and of %d of %d others, and %d purges have begun", left, len(purged), kept, others, count(t, s, "purges"))
	}
	// from here on only the purge's own checkpoint: SQLite's, after each 1,000 pages, would hide one that comes before the VACUUM
	if err := s.db.Write(t.Context(), func(tx *sql.Tx) error { _, err := tx.Exec(`PRAGMA wal_autocheckpoint = 0`); return err }); err != nil {
		t.Fatal(err)
	}
	if ids, err := s.EndPurges(t.Context()); err != nil || len(ids) != len(purged) || count(t, s, "purges") != 0 {
		t.Fatalf("%d purges ended: %v, and %d are left", len(ids), err, count(t, s, "purges"))
	}
	if left, kept := text(); left != 0 || kept != others {
		t.Errorf("after: text of %d of %d purged facts and of %d of %d others", left, len(purged), kept, others)
	}
}

// #958: a purge can't end while another process reads the file. The fact is gone at once, and the file remembers the rest until
// a second purge or the next sweep does it. So does a purge of a file with too much in use, and one whose SQLite fails. In
// each case the text is still there before. A first step that fails deletes nothing.
func TestPurgeIncomplete(t *testing.T) {
	defer func(n int64) { VacuumMax = n }(VacuumMax)
	const text = "body of a purge that can't end"
	for _, c := range []struct {
		name, why string
		stop      func(*Store) (end func())
	}{
		{"another process reads", Whys[0], func(s *Store) func() { return elsewhere(t, s) }},
		{"too much in use", Whys[1], func(*Store) func() { old := VacuumMax; VacuumMax = 1 << 10; return func() { VacuumMax = old } }},
		{"SQLite fails", Whys[2], func(s *Store) func() {
			if err := exec(t, s, `CREATE TRIGGER stop BEFORE DELETE ON purges BEGIN SELECT RAISE(ABORT, 'stopped'); END`); err != nil {
				t.Fatal(err)
			}
			return func() { exec(t, s, `DROP TRIGGER stop`) }
		}},
	} {
		for _, again := range []string{"a second purge", "the sweep"} {
			s := open(t)
			f := put(t, s, a(says("t", strings.Repeat(text, 100))))
			put(t, s, a())
			if err := errors.Join(s.db.Truncate(), exec(t, s, `PRAGMA busy_timeout = 50`)); err != nil {
				t.Fatal(err)
			}
			end := c.stop(s)
			if err := s.Purge(t.Context(), f.ID, f.BodyHash(), t0); why(err) != c.why {
				t.Errorf("%s: %v, want %q", c.name, err, c.why)
			}
			if _, err := s.Get(f.ID); !errors.As(err, new(Incomplete)) || why(err) != "" || count(t, s, "facts") != 1 {
				t.Errorf("%s: after it the fact is %v", c.name, err)
			}
			if c.why != Whys[2] && has(t, s, text) == nil { // the trigger lets VACUUM by
				t.Errorf("%s: the text is gone already", c.name)
			}
			if ids, err := s.EndPurges(t.Context()); why(err) != c.why || !slices.Equal(ids, []string{f.ID}) {
				t.Errorf("%s: the sweep ends %v: %v", c.name, ids, err)
			}
			end()
			var err error
			if again == "the sweep" {
				_, err = s.EndPurges(t.Context())
			} else {
				err = s.Purge(t.Context(), f.ID, "", t0)
			}
			if err != nil || has(t, s, text) != nil || count(t, s, "purges") != 0 || count(t, s, "facts") != 1 {
				t.Errorf("%s, then %s: %v, the text is in %v", c.name, again, err, has(t, s, text))
			}
			if err := s.Purge(t.Context(), f.ID, "", t0); !errors.Is(err, ErrNoFact) {
				t.Errorf("%s: a third purge: %v", c.name, err)
			}
			if ids, err := s.EndPurges(t.Context()); len(ids) != 0 || err != nil {
				t.Errorf("%s: a sweep with nothing to end: %v, %v", c.name, ids, err)
			}
		}
	}
	s := open(t)
	f := put(t, s, a())
	if err := exec(t, s, `CREATE TRIGGER stop BEFORE INSERT ON purges BEGIN SELECT RAISE(ABORT, 'stopped'); END`); err != nil {
		t.Fatal(err)
	}
	if err := s.Purge(t.Context(), f.ID, f.BodyHash(), t0); err == nil || errors.As(err, new(Incomplete)) || !strings.Contains(err.Error(), "stopped") {
		t.Errorf("a first step that fails: %v", err)
	}
	if _, err := s.Get(f.ID); err != nil {
		t.Errorf("after it: %v", err)
	}
}

// #958: a purge starts once each use of the file has ended. If its own time ends before that, it does nothing.
func TestPurgeWaits(t *testing.T) {
	s := open(t)
	f := put(t, s, a())
	var used atomic.Bool
	s.Hold = func() {
		if used.Load() {
			t.Error("a purge runs beside a use of the file")
		}
	}
	for _, c := range []struct {
		ends bool // the purge's time, while it waits
		want error
	}{{true, ErrNoUse}, {false, nil}} {
		_, done, err := s.use()
		if err != nil {
			t.Fatal(err)
		}
		used.Store(true)
		ctx, cancel := context.WithCancel(t.Context())
		purged := make(chan error, 1)
		go func() { purged <- s.Purge(ctx, f.ID, f.BodyHash(), t0) }()
		for len(s.door) == 0 {
			time.Sleep(time.Millisecond)
		}
		time.Sleep(20 * time.Millisecond) // a purge that doesn't wait comes to Hold
		if c.ends {
			cancel()
		}
		used.Store(false)
		done()
		if err := <-purged; !errors.Is(err, c.want) {
			t.Errorf("a purge whose time ends %v: %v", c.ends, err)
		}
		if _, err := s.Get(f.ID); c.ends != (err == nil) {
			t.Errorf("a purge whose time ends %v, and then the fact is %v", c.ends, err)
		}
		cancel()
	}
}

// #958: from when a purge begins no use of the file starts. One waits for at most 10 s and then says why, and it goes on if
// the purge ends before that. A search that waits for its turn is no use yet, so it holds up no purge.
func TestUseWaits(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := open(t)
		f, other := put(t, s, a()), put(t, s, a())
		turn, err := s.turn(t.Context(), "claude#1")
		if err != nil {
			t.Fatal(err)
		}
		read := make(chan int, 1)
		go func() {
			p, err := s.Read(t.Context(), own, Reader{Agent: "claude#1", Now: clock(t0)}, "b")
			if err != nil {
				t.Error(err)
			}
			read <- len(p.Facts)
		}()
		synctest.Wait() // the search waits for its turn
		held, release, purged := make(chan struct{}), make(chan struct{}), make(chan error, 1)
		s.Hold = func() { close(held); <-release }
		go func() { purged <- s.Purge(t.Context(), f.ID, f.BodyHash(), t0) }()
		<-held
		start := time.Now()
		if _, err := s.Get(other.ID); !errors.Is(err, ErrNoUse) || !strings.Contains(err.Error(), "a purge has") || time.Since(start) != 10*time.Second {
			t.Errorf("a use beside a purge, after %v: %v", time.Since(start), err)
		}
		ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
		defer cancel()
		if err := s.Purge(ctx, other.ID, other.BodyHash(), t0); !errors.Is(err, context.DeadlineExceeded) {
			t.Errorf("a second purge that waits for the first: %v", err)
		}
		turn()
		synctest.Wait() // now the search waits for the purge
		select {
		case <-read:
			t.Error("a search ends beside a purge")
		default:
		}
		close(release)
		if err, n := <-purged, <-read; err != nil || n != 1 {
			t.Errorf("the purge: %v, and the search finds %d facts", err, n)
		}
	})
}
