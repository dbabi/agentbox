package cas

import (
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"agentbox/internal/budgets"
	"agentbox/internal/ids"

	"golang.org/x/sys/unix"
	_ "modernc.org/sqlite"
)

// fix is a store over a temp cas/ and a rootd.db with one writer, as rootd opens it, and a pending table with the
// columns the store reads.
type fix struct {
	s            *Store
	db           *sql.DB
	size, free   uint64
	fenced, full atomic.Int32
	b            budgets.Budgets
}

func newFix(t *testing.T) *fix {
	t.Helper()
	dir := t.TempDir()
	c := filepath.Join(dir, "cas")
	if err := os.Mkdir(c, 0o755); err != nil {
		t.Fatal(err)
	}
	db, err := sql.Open("sqlite", "file:"+filepath.Join(dir, "rootd.db")+"?_pragma=journal_mode(WAL)&_pragma=synchronous(FULL)&_pragma=busy_timeout(10000)&_txlock=immediate")
	if err != nil {
		t.Fatal(err)
	}
	db.SetMaxOpenConns(1)
	for _, q := range []string{Schema, `CREATE TABLE pending(id TEXT PRIMARY KEY, state TEXT NOT NULL) STRICT`} {
		if _, err := db.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	f := &fix{db: db, size: 100 << 30, free: 50 << 30, b: budgets.Budgets{}}
	f.s = &Store{DB: db, Dir: c, Budgets: func() (budgets.Budgets, error) { return f.b, nil },
		Space:  func() (uint64, uint64, error) { return f.size, f.free, nil },
		Fenced: func() bool { return f.fenced.Load() != 0 }, Full: func() { f.full.Add(1) }}
	if err := f.s.Init(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { removeTree(c); db.Close() })
	return f
}

// stage writes files (path: content; a path ending in / is a dir, a "+x" suffix on the content makes it executable)
// into a fresh dir obj under stage, and returns its path.
func stage(t *testing.T, stage string, files map[string]string) string {
	t.Helper()
	root := filepath.Join(stage, fmt.Sprintf("obj%d", len(must(os.ReadDir(stage)))))
	if err := os.Mkdir(root, 0o700); err != nil {
		t.Fatal(err)
	}
	for p, c := range files {
		q := filepath.Join(root, p)
		if strings.HasSuffix(p, "/") {
			if err := os.MkdirAll(q, 0o700); err != nil {
				t.Fatal(err)
			}
			continue
		}
		os.MkdirAll(filepath.Dir(q), 0o700)
		mode := os.FileMode(0o600)
		if b, ok := strings.CutSuffix(c, "+x"); ok {
			c, mode = b, 0o700
		}
		if err := os.WriteFile(q, []byte(c), mode); err != nil {
			t.Fatal(err)
		}
	}
	return root
}

func must[T any](v T, _ error) T { return v }

func sum(s string) string { h := sha256.Sum256([]byte(s)); return hex.EncodeToString(h[:]) }

func pnd() string { return ids.New(ids.Pending) }

// count is one integer query's answer.
func (f *fix) count(t *testing.T, q string, args ...any) int {
	t.Helper()
	var n int
	if err := f.db.QueryRow(q, args...).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// The digest's format is pinned: SHA-256 over each entry's JCS in walk order, {mode, path} for a dir and {mode, path,
// sha256, size} for a file, with the canonical modes, the root no entry. A file's own permission bits other than its
// execute bit don't move it; the execute bit, a name or a byte does. Anything but a file or a dir is refused.
func TestTreeDigest(t *testing.T) {
	f := newFix(t)
	tk := must(f.s.Admit(pnd(), "", Ctx, 0))
	defer tk.Close()
	st := must(tk.Stage())
	root := stage(t, st, map[string]string{"b/": "", "b/x": "hi", "a.txt": "<&>\n", "run": "#!/bin/sh+x", "<\u00e9\">": "u"})
	want := sha256.New()
	for _, e := range []string{ // <é">, a.txt, b, b/x, run: byte order of each dir's names; JCS escapes only " and \ here
		`{"mode":292,"path":"<é\">","sha256":"` + sum("u") + `","size":1}`,
		`{"mode":292,"path":"a.txt","sha256":"` + sum("<&>\n") + `","size":4}`, `{"mode":365,"path":"b"}`,
		`{"mode":292,"path":"b/x","sha256":"` + sum("hi") + `","size":2}`, `{"mode":365,"path":"run","sha256":"` + sum("#!/bin/sh") + `","size":9}`,
	} {
		want.Write([]byte(e))
	}
	d, n, err := TreeDigest(root)
	if err != nil || d != hex.EncodeToString(want.Sum(nil)) || n != 1+4+2+9 {
		t.Fatalf("TreeDigest: %s %d %v", d, n, err)
	}
	os.Chmod(filepath.Join(root, "b", "x"), 0o644) // no execute bit: the same canonical mode
	if d2, _, _ := TreeDigest(root); d2 != d {
		t.Fatal("a read bit moved the digest")
	}
	for _, change := range []func(){
		func() { os.Chmod(filepath.Join(root, "b", "x"), 0o755) },
		func() { os.WriteFile(filepath.Join(root, "b", "x"), []byte("ho"), 0o755) },
		func() { os.Rename(filepath.Join(root, "a.txt"), filepath.Join(root, "a.md")) },
	} {
		change()
		d2, _, err := TreeDigest(root)
		if err != nil || d2 == d {
			t.Fatalf("a change kept the digest %s (%v)", d2, err)
		}
		d = d2
	}
	if err := os.Symlink("/etc/passwd", filepath.Join(root, "link")); err != nil {
		t.Fatal(err)
	}
	if _, _, err := TreeDigest(root); !errors.Is(err, ErrNotRegular) {
		t.Fatalf("a symlink: %v", err)
	}
	os.Remove(filepath.Join(root, "link"))
	if err := syscall.Mkfifo(filepath.Join(root, "fifo"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := TreeDigest(root); !errors.Is(err, ErrNotRegular) {
		t.Fatalf("a FIFO: %v", err)
	}
	os.Remove(filepath.Join(root, "fifo"))
	if os.WriteFile(filepath.Join(root, "bad\xff"), nil, 0o600) == nil { // APFS refuses the name itself
		if _, _, err := TreeDigest(root); err == nil {
			t.Fatal("a name that is not UTF-8 hashed")
		}
	}
	if _, _, err := TreeDigest(filepath.Join(root, "run")); !errors.Is(err, ErrNotRegular) {
		t.Fatalf("a file as the root: %v", err)
	}
}

// Put stores a staged object at its address, cas/<dir>/<digest>, with the canonical modes, its row and its holder's
// ref; the same object again gets the new holder and no second copy. Kinds key apart: a file whose bytes are a tree's
// JCS listing has that tree's digest, yet stores beside it and blocks nothing. Put takes only its own staging dir.
func TestPutAddresses(t *testing.T) {
	f := newFix(t)
	h1, h2 := pnd(), pnd()
	t1, t2 := must(f.s.Admit(h1, "", Ctx, 0)), must(f.s.Admit(h2, "", Ctx, 0))
	defer t1.Close()
	defer t2.Close()
	files := map[string]string{"d/": "", "d/f": "data", "x": "tool+x"}
	d1, err := t1.Put(stage(t, must(t1.Stage()), files))
	if err != nil {
		t.Fatal(err)
	}
	p := f.s.Path(Ctx, d1)
	if want, _, _ := TreeDigest(p); want != d1 || p != filepath.Join(f.s.Dir, "ctx", d1) {
		t.Fatalf("stored at %s, which hashes %s", p, want)
	}
	for q, m := range map[string]os.FileMode{"": 0o555, "d": 0o555, "d/f": 0o444, "x": 0o555} {
		if st, err := os.Lstat(filepath.Join(p, q)); err != nil || st.Mode().Perm() != m {
			t.Errorf("%q: mode %v (%v), want %v", q, st.Mode().Perm(), err, m)
		}
	}
	if f.count(t, `SELECT count(*) FROM cas WHERE kind='ctx' AND digest=? AND size=8`, d1) != 1 ||
		f.count(t, `SELECT count(*) FROM cas_refs WHERE kind='ctx' AND digest=? AND holder=?`, d1, h1) != 1 {
		t.Fatal("no row or ref")
	}
	src := stage(t, must(t2.Stage()), files)
	if d2, err := t2.Put(src); err != nil || d2 != d1 {
		t.Fatalf("the same tree again: %s %v", d2, err)
	}
	if _, err := os.Lstat(src); !errors.Is(err, os.ErrNotExist) || f.count(t, `SELECT count(*) FROM cas`) != 1 ||
		f.count(t, `SELECT count(*) FROM cas_refs WHERE digest=?`, d1) != 2 {
		t.Fatal("a second copy, or no second holder")
	}
	if p, err := f.s.Open(Ctx, d1); err != nil || p != f.s.Path(Ctx, d1) {
		t.Fatalf("Open: %s %v", p, err)
	}
	// a file of kind file whose bytes are the JCS listing of a tree: the same digest, its own key
	listing := `{"mode":292,"path":"f","sha256":"` + sum("v") + `","size":1}`
	t3 := must(f.s.Admit(pnd(), "", File, int64(len(listing))))
	defer t3.Close()
	fp := filepath.Join(must(t3.Stage()), "f")
	os.WriteFile(fp, []byte(listing), 0o755)
	df, err := t3.Put(fp)
	if err != nil {
		t.Fatal(err)
	}
	t4 := must(f.s.Admit(pnd(), "", Ctx, 0))
	defer t4.Close()
	dt, err := t4.Put(stage(t, must(t4.Stage()), map[string]string{"f": "v"}))
	if err != nil || dt != df {
		t.Fatalf("the tree %s, its listing as a file %s (%v)", dt, df, err)
	}
	if st, err := os.Lstat(f.s.Path(File, df)); err != nil || !st.Mode().IsRegular() || st.Mode().Perm() != 0o444 {
		t.Fatalf("the file object: %v %v", st, err)
	}
	if _, err := f.s.Open(File, dt); err != nil {
		t.Fatal(err)
	}
	if _, err := f.s.Open(Debs, dt); !errors.Is(err, ErrNoObject) {
		t.Fatalf("Open of a key the store doesn't hold: %v", err)
	}
	// Put takes nothing outside the ticket's staging dir, and only files and dirs
	other := t.TempDir()
	if _, err := t1.Put(other); err == nil {
		t.Fatal("Put took a dir outside its staging dir")
	}
	if _, err := t1.Put(must(t1.Stage())); err == nil {
		t.Fatal("Put took its staging dir itself")
	}
	ln := stage(t, must(t1.Stage()), map[string]string{"a": "b"})
	os.Symlink("/etc", filepath.Join(ln, "l"))
	if _, err := t1.Put(ln); !errors.Is(err, ErrNotRegular) {
		t.Fatalf("a tree with a symlink: %v", err)
	}
	// a file with a second name, which could change its bytes after the hash, in a tree or alone
	hl := stage(t, must(t1.Stage()), map[string]string{"a": "b"})
	if err := os.Link(filepath.Join(hl, "a"), filepath.Join(other, "a")); err != nil {
		t.Fatal(err)
	}
	if _, err := t1.Put(hl); !errors.Is(err, ErrNotRegular) {
		t.Fatalf("a tree with a hard link: %v", err)
	}
	f2 := filepath.Join(must(t3.Stage()), "g")
	os.WriteFile(f2, []byte("g"), 0o600)
	if err := os.Link(f2, filepath.Join(other, "g")); err != nil {
		t.Fatal(err)
	}
	if _, err := t3.Put(f2); !errors.Is(err, ErrNotRegular) {
		t.Fatalf("a file with a hard link: %v", err)
	}
	if err := Ref(f.db, Debs, sum("none"), h1); !errors.Is(err, ErrNoObject) {
		t.Fatalf("Ref of no object: %v", err)
	}
	if err := Ref(f.db, Ctx, d1, "app:1:image"); err != nil || f.count(t, `SELECT count(*) FROM cas_refs WHERE holder='app:1:image'`) != 1 {
		t.Fatalf("Ref: %v", err)
	}
	if err := Unref(f.db, Ctx, d1, "app:1:image"); err != nil || f.count(t, `SELECT count(*) FROM cas_refs WHERE holder='app:1:image'`) != 0 {
		t.Fatalf("Unref: %v", err)
	}
	if err := Ref(f.db, Ctx, d1, "a holder"); err == nil {
		t.Fatal("a holder with a space")
	}
}

// A crash after a Put's row and before its rename leaves the row with no object: no object on disk is ever left that
// no row counts. A Put of the same object later repairs it, and the sweep drops a row nobody repaired, with its refs.
func TestPutCrash(t *testing.T) {
	f := newFix(t)
	crash := true
	testCrash = func(p string) bool { return p == "put.row" && crash }
	t.Cleanup(func() { testCrash = nil })
	h := pnd()
	tk := must(f.s.Admit(h, "", Ctx, 0))
	defer tk.Close()
	src := stage(t, must(tk.Stage()), map[string]string{"f": "x"})
	d, _, _ := TreeDigest(src)
	if _, err := tk.Put(src); err == nil {
		t.Fatal("no crash")
	}
	if _, err := os.Lstat(f.s.Path(Ctx, d)); !errors.Is(err, os.ErrNotExist) || f.count(t, `SELECT count(*) FROM cas WHERE digest=?`, d) != 1 {
		t.Fatal("the crash left an object, or no row")
	}
	if _, err := f.s.Open(Ctx, d); !errors.Is(err, ErrNoObject) {
		t.Fatalf("Open of a row with no object: %v", err)
	}
	crash = false
	if d2, err := tk.Put(stage(t, must(tk.Stage()), map[string]string{"f": "x"})); err != nil || d2 != d {
		t.Fatalf("the Put after: %s %v", d2, err)
	}
	if _, err := f.s.Open(Ctx, d); err != nil {
		t.Fatalf("not repaired: %v", err)
	}
	// a row a crash left that no Put repairs: the sweep drops it and its refs
	crash = true
	t2 := must(f.s.Admit(pnd(), "", Ctx, 0))
	defer t2.Close()
	src = stage(t, must(t2.Stage()), map[string]string{"g": "y"})
	d3, _, _ := TreeDigest(src)
	t2.Put(src)
	crash = false
	f.db.Exec(`INSERT INTO pending VALUES(?, 'pending')`, t2.holder) // its row lives: only the missing object drops it
	if err := f.s.Sweep(); err != nil {
		t.Fatal(err)
	}
	if f.count(t, `SELECT count(*) FROM cas WHERE digest=?`, d3) != 0 || f.count(t, `SELECT count(*) FROM cas_refs WHERE digest=?`, d3) != 0 {
		t.Fatal("the sweep kept a row with no object")
	}
	if _, err := f.s.Open(Ctx, d); err != nil {
		t.Fatalf("the sweep dropped a whole object: %v", err)
	}
}

// Admission's order (§5.2): the kind's cap, the agent's own pending CAS-binding P, the box's three, then BUSY for the
// quota fence, the disk reserve and the store's limit, each only once the ones before it passed. A human or maint
// skips only the two counts. Each refusal names its what and limit; only the store's limit raises Full.
func TestAdmitOrder(t *testing.T) {
	f := newFix(t)
	f.b = budgets.Budgets{"os.plan_max_bytes": 1000, "deploy.ctx_max_bytes": 500, "cas.max_bytes": 2000, "disk.reserve_bytes": 100}
	refusal := func(err error) Refusal {
		var r *Refusal
		if !errors.As(err, &r) {
			t.Fatalf("not a refusal: %v", err)
		}
		return *r
	}
	for _, c := range []struct {
		kind Kind
		n    int64
		what string
		lim  int64
	}{{Debs, 1001, "closure_too_large", 1000}, {Ctx, 501, "context_too_large", 500}, {File, FileMax + 1, "file_too_large", FileMax}} {
		if r := refusal(must2(f.s.Admit(pnd(), "a", c.kind, c.n))); r.What != c.what || r.Limit != c.lim {
			t.Errorf("%s %d: %+v", c.kind, c.n, r)
		}
	}
	a := must(f.s.Admit(pnd(), "a", Debs, 10))
	defer a.Close()
	// a's slot is taken: its cap still comes first, then own_cas_pending, even with the fence up
	f.fenced.Store(1)
	if r := refusal(must2(f.s.Admit(pnd(), "a", Debs, 1001))); r.What != "closure_too_large" {
		t.Fatalf("the cap after the count: %+v", r)
	}
	if r := refusal(must2(f.s.Admit(pnd(), "a", File, 1))); r.What != "own_cas_pending" || r.Limit != 1 {
		t.Fatalf("a second binding of one agent: %+v", r)
	}
	f.fenced.Store(0)
	b, c := must(f.s.Admit(pnd(), "b", Ctx, 0)), must(f.s.Admit(pnd(), "c", File, 0))
	defer b.Close()
	defer c.Close()
	f.fenced.Store(1)
	if r := refusal(must2(f.s.Admit(pnd(), "d", File, 1))); r.What != "" || r.Limit != 3 || !strings.Contains(r.Why, "3 CAS-binding") {
		t.Fatalf("a fourth agent with the fence up: %+v", r)
	}
	// a human skips the counts, not the room
	if r := refusal(must2(f.s.Admit(pnd(), "", Debs, 1))); r.What != "" || r.Why != "the quota fence is up" {
		t.Fatalf("a human with the fence up: %+v", r)
	}
	f.fenced.Store(0)
	f.free = 100
	if r := refusal(must2(f.s.Admit(pnd(), "", Debs, 1))); r.What != "" || r.Limit != 100 || !strings.Contains(r.Why, "disk.reserve_bytes") {
		t.Fatalf("free space at the reserve: %+v", r)
	}
	f.free = 101
	if f.full.Load() != 0 {
		t.Fatal("Full before the limit")
	}
	// a's 10 reserved bytes count: 10 + 996 passes the limit of 1005, 10 + 995 doesn't
	f.b["cas.max_bytes"] = 1005
	if r := refusal(must2(f.s.Admit(pnd(), "", Debs, 996))); r.What != "" || r.Limit != 1005 || f.full.Load() != 1 {
		t.Fatalf("past the limit: %+v, full %d", r, f.full.Load())
	}
	h := must(f.s.Admit(pnd(), "", Debs, 995))
	defer h.Close()
	if r := refusal(must2(f.s.Admit(pnd(), "", Debs, 1001))); r.What != "closure_too_large" || f.full.Load() != 1 {
		t.Fatalf("the cap comes before the limit: %+v", r)
	}
	if r := refusal(must2(f.s.Admit(pnd(), "", File, 1))); r.Limit != 1005 || f.full.Load() != 2 {
		t.Fatalf("1005 + 1: %+v", r)
	}
	h2 := must(f.s.Admit(pnd(), "", File, 0))
	h2.Close()
	if f.count(t, `SELECT count(*) FROM cas_reservations`) != 4 { // a, b, c, h
		t.Fatal("a refusal left a reservation, or a Close kept one")
	}
	// cas.max_bytes 0 is 10% of the pool
	f.b["cas.max_bytes"], f.size = 0, 10000
	if r := refusal(must2(f.s.Admit(pnd(), "", Ctx, 1))); r.Limit != 1000 {
		t.Fatalf("10%% of the pool: %+v", r)
	}
	f.b = nil
	f.s.Budgets = func() (budgets.Budgets, error) { return nil, errors.New("line 1: not key = <integer>") }
	if r := refusal(must2(f.s.Admit(pnd(), "e", Ctx, 0))); r.What != "" {
		t.Fatalf("budgets.toml that doesn't parse: %+v", r)
	}
}

func must2[T any](_ T, err error) error { return err }

// With room for two 1 GiB plans, a third agent's gets BUSY at bind: pending rows reserve the bytes they write after
// approval, and the store's limit counts them.
func TestReserve(t *testing.T) {
	f := newFix(t)
	f.b = budgets.Budgets{"cas.max_bytes": 5 << 29} // 2.5 GiB
	var rows []string
	for _, agent := range []string{"a", "b"} {
		tk, err := f.s.Admit(pnd(), agent, Debs, 1<<30)
		if err != nil {
			t.Fatalf("%s: %v", agent, err)
		}
		bind(t, f, tk, tk.holder)
		rows = append(rows, tk.holder)
	}
	_, err := f.s.Admit(pnd(), "c", Debs, 1<<30)
	var r *Refusal
	if !errors.As(err, &r) || r.What != "" || r.Limit != 5<<29 || f.full.Load() != 1 {
		t.Fatalf("the third agent's plan: %v", err)
	}
	// a ticket that learns its size later is held to the same room
	tk := must(f.s.Admit(pnd(), "c", Debs, 0))
	defer tk.Close()
	if err := tk.Add(1 << 29); err != nil {
		t.Fatal(err)
	}
	if err := tk.Add(1); !errors.As(err, &r) || r.What != "" {
		t.Fatalf("Add past the limit: %v", err)
	}
	// a row's effect stores its bytes through a pin: no admission, and they come off its reservation
	f.fenced.Store(1)
	p := must(f.s.Pin(rows[0]))
	defer p.Close()
	src := stage(t, must(p.Stage()), map[string]string{"x.deb": strings.Repeat("d", 4096)})
	d, err := p.Put(Debs, src)
	if err != nil {
		t.Fatalf("a pinned Put with the fence up: %v", err)
	}
	if st, err := os.Lstat(filepath.Join(f.s.Dir, "debs", d)); err != nil || !st.IsDir() { // debs/, its kind's dir
		t.Fatalf("the plan's debs are not at debs/%s: %v", d, err)
	}
	if f.count(t, `SELECT bytes FROM cas_reservations WHERE holder=?`, rows[0]) != 1<<30-4096 || f.count(t, `SELECT sum(size) FROM cas`) != 4096 {
		t.Fatal("the stored bytes did not come off the reservation")
	}
	// a closed pin stages nothing: its dir would stay live
	p.Close()
	if _, err := p.Stage(); err == nil || len(f.s.liveSet()) != 1 { // the third agent's ticket alone
		t.Fatal("Stage on a closed pin")
	}
}

// bind is the floor's insert transaction: row id, then the ticket's Bind.
func bind(t *testing.T, f *fix, tk *Ticket, id string) {
	t.Helper()
	tx, err := f.db.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	if _, err := tx.Exec(`INSERT INTO pending VALUES(?, 'pending')`, id); err != nil {
		t.Fatal(err)
	}
	if err := tk.Bind(tx, id); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	tk.Close()
}

// The ticket on every exit: Close drops the slot, the reservation, the refs and the staging dir unless a row of its id
// took them. Bind to a run row's own id moves them there, and Bind fails once the reservation is gone. Add charges
// against the kind's cap on all the ticket charged.
func TestTicket(t *testing.T) {
	f := newFix(t)
	f.b = budgets.Budgets{"deploy.ctx_max_bytes": 100}
	h := pnd()
	tk := must(f.s.Admit(h, "a", Ctx, 40))
	st := must(tk.Stage())
	d := must(tk.Put(stage(t, st, map[string]string{"f": "abc"})))
	if f.count(t, `SELECT bytes FROM cas_reservations WHERE holder=?`, h) != 37 {
		t.Fatal("a Put's bytes stayed on the reservation")
	}
	var r *Refusal
	if err := tk.Add(61); !errors.As(err, &r) || r.What != "context_too_large" || r.Limit != 100 {
		t.Fatalf("Add past the cap: %v", err)
	}
	if err := tk.Add(60); err != nil {
		t.Fatal(err)
	}
	// a binding that stored all it writes settles: a deploy's context charged ahead of its copy (#747)
	if err := tk.Settle(); err != nil || f.count(t, `SELECT bytes FROM cas_reservations WHERE holder=?`, h) != 0 {
		t.Fatalf("Settle: %v", err)
	}
	os.WriteFile(filepath.Join(st, "partial"), []byte("x"), 0o600) // a copy the binding left half done
	tk.Close()
	if f.count(t, `SELECT count(*) FROM cas_reservations`)+f.count(t, `SELECT count(*) FROM cas_refs`) != 0 || len(f.s.liveSet()) != 0 {
		t.Fatal("a closed ticket kept its slot, refs or live entries")
	}
	if _, err := os.Lstat(st); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("its staging dir stayed")
	}
	if err := tk.Add(1); err == nil {
		t.Fatal("Add on a closed ticket")
	}
	if err := tk.Settle(); err == nil {
		t.Fatal("Settle on a closed ticket")
	}
	// a closed ticket stages nothing: a dir made after Close would stay live, with no Close left to free it. A quote's
	// binding has no ticket (admitCAS), and its Stage is an error, not a panic
	if _, err := tk.Stage(); err == nil || len(f.s.liveSet()) != 0 {
		t.Fatal("Stage on a closed ticket")
	}
	if _, err := (*Ticket)(nil).Stage(); err == nil {
		t.Fatal("Stage with no ticket")
	}
	if n, err := f.s.Collect(); err != nil || n != 1 {
		t.Fatalf("Collect: %d %v", n, err)
	}
	if _, err := os.Lstat(f.s.Path(Ctx, d)); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("Collect left the object")
	}
	// the slot is free again; an ask's row of the ticket's id keeps what it holds past Close
	tk = must(f.s.Admit(h, "a", Ctx, 0))
	d = must(tk.Put(stage(t, must(tk.Stage()), map[string]string{"f": "abc"})))
	bind(t, f, tk, h)
	if f.count(t, `SELECT count(*) FROM cas_reservations WHERE holder=? AND agent='a'`, h) != 1 || f.count(t, `SELECT count(*) FROM cas_refs WHERE holder=?`, h) != 1 {
		t.Fatal("Close dropped what the row took")
	}
	if _, err := f.s.Admit(pnd(), "a", File, 0); !errors.As(err, &r) || r.What != "own_cas_pending" {
		t.Fatalf("the row holds the agent's slot: %v", err)
	}
	// a run row has its own id: Bind moves the refs and the reservation to it
	h2, run := pnd(), pnd()
	tk = must(f.s.Admit(h2, "b", Ctx, 5))
	d2 := must(tk.Put(stage(t, must(tk.Stage()), map[string]string{"g": "x"})))
	bind(t, f, tk, run)
	if f.count(t, `SELECT count(*) FROM cas_reservations WHERE holder=? AND agent='b' AND bytes=4`, run) != 1 ||
		f.count(t, `SELECT count(*) FROM cas_refs WHERE holder=? AND digest=?`, run, d2) != 1 ||
		f.count(t, `SELECT count(*) FROM cas_refs WHERE holder=?`, h2)+f.count(t, `SELECT count(*) FROM cas_reservations WHERE holder=?`, h2) != 0 {
		t.Fatal("Bind did not move them to the run row")
	}
	// a reservation the sweep dropped binds no row
	tk = must(f.s.Admit(pnd(), "c", Ctx, 0))
	defer tk.Close()
	f.db.Exec(`DELETE FROM cas_reservations WHERE holder=?`, tk.holder)
	tx, _ := f.db.Begin()
	if err := tk.Bind(tx, tk.holder); err == nil {
		t.Fatal("Bind with no reservation")
	}
	tx.Rollback()
	_ = d
}

// The sweep drops the refs and reservations of pnd_ ids with no open row (none, or a final one) but a live ticket's,
// rows whose object is missing, objects no row names, and staging leftovers, then collects. It keeps an open or
// indeterminate row's, a later owner's and a live ticket's staging dir. Untracked dirs in debs/ go too: each plan's debs
// have a row, so a dir with none is an orphan.
func TestSweep(t *testing.T) {
	f := newFix(t)
	obj := func(holder string) string {
		tk := must(f.s.Admit(pnd(), "", Ctx, 0))
		defer tk.Close()
		d := must(tk.Put(stage(t, must(tk.Stage()), map[string]string{"f": holder})))
		if err := Ref(f.db, Ctx, d, holder); err != nil {
			t.Fatal(err)
		}
		return d
	}
	gone, final, open, indet, app := pnd(), pnd(), pnd(), pnd(), "app:7:image"
	f.db.Exec(`INSERT INTO pending VALUES(?, 'expired'), (?, 'pending'), (?, 'indeterminate')`, final, open, indet)
	keep := map[string]string{open: obj(open), indet: obj(indet), app: obj(app)}
	drop := map[string]string{gone: obj(gone), final: obj(final)}
	for h := range map[string]bool{gone: true, final: true, open: true} {
		f.db.Exec(`INSERT INTO cas_reservations VALUES(?, 'debs', '', 10, 1)`, h) // a human's: the box count stays free
	}
	live := must(f.s.Admit(pnd(), "b", Ctx, 0)) // its reservation has no row yet
	defer live.Close()
	liveStage := must(live.Stage())
	liveObj := must(live.Put(stage(t, liveStage, map[string]string{"f": "live"})))
	// orphans: an object no row names in ctx/ and files/, staging leftovers, a row with no object
	orphanCtx, orphanFile := filepath.Join(f.s.Dir, "ctx", sum("o")), filepath.Join(f.s.Dir, "files", sum("p"))
	os.MkdirAll(filepath.Join(orphanCtx, "d"), 0o700)
	os.WriteFile(orphanFile, []byte("p"), 0o444)
	leftover := filepath.Join(f.s.Dir, ".stage", pnd()+".t")
	os.MkdirAll(filepath.Join(leftover, "x"), 0o700)
	os.Chmod(filepath.Join(leftover, "x"), 0o555)
	f.db.Exec(`INSERT INTO cas VALUES('file', ?, 5, 1)`, sum("missing"))
	f.db.Exec(`INSERT INTO cas_refs VALUES('file', ?, ?)`, sum("missing"), open)
	// what an older root CLI left in debs/: a plan and a work dir, which no row tracks
	plan, work := filepath.Join(f.s.Dir, "debs", sum("plan")), filepath.Join(f.s.Dir, "debs", ".plan-123")
	os.MkdirAll(filepath.Join(plan, "debs"), 0o755)
	os.MkdirAll(work, 0o755)
	if err := f.s.Sweep(); err != nil {
		t.Fatal(err)
	}
	for h, d := range keep {
		if f.count(t, `SELECT count(*) FROM cas_refs WHERE holder=? AND digest=?`, h, d) != 1 {
			t.Errorf("%s: its ref went", h)
		}
		if _, err := f.s.Open(Ctx, d); err != nil {
			t.Errorf("%s: its object went: %v", h, err)
		}
	}
	for h, d := range drop {
		if f.count(t, `SELECT count(*) FROM cas_refs WHERE holder=?`, h)+f.count(t, `SELECT count(*) FROM cas_reservations WHERE holder=?`, h) != 0 {
			t.Errorf("%s: dangling, kept", h)
		}
		if _, err := os.Lstat(f.s.Path(Ctx, d)); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("%s: its object stayed", h)
		}
	}
	if f.count(t, `SELECT count(*) FROM cas_reservations WHERE holder=?`, open) != 1 || f.count(t, `SELECT count(*) FROM cas_reservations WHERE holder=?`, live.holder) != 1 ||
		f.count(t, `SELECT count(*) FROM cas_refs WHERE holder=? AND digest=?`, live.holder, liveObj) != 1 {
		t.Error("an open row's or a live ticket's reservation or ref went")
	}
	if _, err := os.Lstat(liveStage); err != nil {
		t.Error("a live ticket's staging dir went")
	}
	for _, p := range []string{orphanCtx, orphanFile, leftover, plan, work} {
		if _, err := os.Lstat(p); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("%s stayed", p)
		}
	}
	if f.count(t, `SELECT count(*) FROM cas WHERE digest=?`, sum("missing"))+f.count(t, `SELECT count(*) FROM cas_refs WHERE digest=?`, sum("missing")) != 0 {
		t.Error("a row with no object stayed")
	}
	// once the live ticket ends with no row, the next sweep has nothing of it left
	live.Close()
	f.db.Exec(`INSERT INTO cas_reservations VALUES(?, 'ctx', 'b', 0, 1)`, live.holder) // as a cut Close would leave it
	if err := f.s.Sweep(); err != nil {
		t.Fatal(err)
	}
	if f.count(t, `SELECT count(*) FROM cas_reservations WHERE holder=?`, live.holder) != 0 {
		t.Error("an ended ticket's reservation stayed")
	}
	if _, err := os.Lstat(f.s.Path(Ctx, liveObj)); !errors.Is(err, os.ErrNotExist) {
		t.Error("an ended ticket's object stayed")
	}
}

// Init makes cas/ 0700 with its four dirs; it never makes cas/ itself, which must be reconcile's subvolume.
func TestInit(t *testing.T) {
	f := newFix(t)
	if st, _ := os.Stat(f.s.Dir); st.Mode().Perm() != 0o700 {
		t.Fatalf("cas/ is %v", st.Mode().Perm())
	}
	var names []string
	for _, e := range must(os.ReadDir(f.s.Dir)) {
		names = append(names, e.Name())
	}
	sort.Strings(names)
	if strings.Join(names, " ") != ".stage ctx debs files" {
		t.Fatalf("cas/ holds %v", names)
	}
	if err := (&Store{Dir: filepath.Join(t.TempDir(), "none")}).Init(); err == nil {
		t.Fatal("Init made a missing cas/")
	}
	// #741: a cas/ that is right already is not written again, which a full 2/0 would refuse
	changed := func() unix.Timespec {
		var st unix.Stat_t
		if err := unix.Lstat(f.s.Dir, &st); err != nil {
			t.Fatal(err)
		}
		return st.Ctim
	}
	at := changed()
	time.Sleep(20 * time.Millisecond) // past the clock tick that a file's change time counts in
	if err := f.s.Init(); err != nil || changed() != at {
		t.Fatalf("Init wrote a cas/ that was right already: %v", err)
	}
}

// Many bindings at once, of one agent and of several: one agent's leave it one slot, ten agents' three, and the
// refused ones leave nothing behind.
func TestAdmitConcurrent(t *testing.T) {
	for _, agents := range []int{1, 10} {
		f := newFix(t)
		var wg sync.WaitGroup
		var ok atomic.Int32
		tks := make(chan *Ticket, 100)
		for i := range 100 {
			wg.Add(1)
			go func() {
				defer wg.Done()
				tk, err := f.s.Admit(pnd(), fmt.Sprint("a", i%agents), File, 1)
				var r *Refusal
				switch {
				case err == nil:
					ok.Add(1)
					tks <- tk
				case !errors.As(err, &r):
					t.Error(err)
				}
			}()
		}
		wg.Wait()
		close(tks)
		if want := min(agents, BoxPending); int(ok.Load()) != want || f.count(t, `SELECT count(*) FROM cas_reservations`) != want {
			t.Errorf("%d agents: %d admitted, want %d", agents, ok.Load(), want)
		}
		for tk := range tks {
			tk.Close()
		}
	}
}
