package rootd

import (
	"bytes"
	"database/sql"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"agentbox/internal/ops"
	"agentbox/internal/rootd/accounts"
	"agentbox/internal/rootd/cas"
	"agentbox/internal/wsfs"
)

// fileRig is the git rig with a content store and claude's app web, its store under the rig's dir, which file.write
// writes as the test's user when the test is not root.
type fileRig struct {
	*gitRig
	app  accounts.App
	root string // web's store, /srv/app-<M> on a box
}

func newFileRig(t *testing.T) *fileRig {
	t.Helper()
	g := &fileRig{gitRig: newGitRig(t)}
	g.withCAS(t)
	g.roomy(t)
	g.s.cfg.SrvDir = filepath.Join(g.dir, "srv")
	g.app = testApp(t, g.s.db, "claude", "web")
	g.root = filepath.Join(g.s.cfg.SrvDir, g.app.User())
	if err := os.MkdirAll(g.root, 0o700); err != nil {
		t.Fatal(err)
	}
	if os.Geteuid() != 0 {
		old := writeOwner
		writeOwner = func(accounts.App) (int, int) { return os.Getuid(), os.Getgid() }
		t.Cleanup(func() { writeOwner = old })
	}
	return g
}

// put writes rel in web's store, as the app would.
func (g *fileRig) put(t *testing.T, rel, b string, mode fs.FileMode) {
	t.Helper()
	p := filepath.Join(g.root, rel)
	os.MkdirAll(filepath.Dir(p), 0o755)
	if err := os.WriteFile(p, []byte(b), mode); err != nil {
		t.Fatal(err)
	}
	os.Chmod(p, mode)
}

func (g *fileRig) get(t *testing.T, rel string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(g.root, rel))
	if err != nil {
		t.Fatalf("%s: %v", rel, err)
	}
	return string(b)
}

// write is task's file.write of content to path, with Cedar's Run.
func (g *fileRig) write(task, path, content string) reply {
	return g.opIn(task, "file.write", map[string]any{"path": path, "content": content})
}

// temps are the names of write temps in web's store, below dir.
func (g *fileRig) temps(t *testing.T) []string {
	t.Helper()
	var out []string
	filepath.WalkDir(g.root, func(p string, d fs.DirEntry, err error) error {
		if err == nil && strings.HasPrefix(d.Name(), ".agentbox-") {
			out = append(out, d.Name())
		}
		return nil
	})
	return out
}

func (g *fileRig) n(t *testing.T, q string, args ...any) int {
	t.Helper()
	var n int
	if err := g.s.db.QueryRow(q, args...).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func (g *fileRig) state(id string) string {
	var st, reason string
	g.s.db.QueryRow(`SELECT state, coalesce(reason, '') FROM pending WHERE id=?`, id).Scan(&st, &reason)
	return strings.TrimSuffix(st+" "+reason, " ")
}

// #28: a clean task's write runs at once, with its INTENT and RESULT: the file holds the content, owned by the app
// with the replaced mode, no temp is left, and the replaced bytes stay in CAS under file:<M>:<sha256 of path>. A new
// file gets 0640 and keeps nothing; a dir is never made.
func TestFileWriteRuns(t *testing.T) {
	g := newFileRig(t)
	g.put(t, "site/index.html", "old\n", 0o755)
	rep := g.write(g.task, "/srv/web/site/index.html", "new\n")
	if rep["ok"] != true {
		t.Fatalf("a clean write: %v", rep)
	}
	id := str(rep, "opId")
	if g.record("INTENT", id) == "" || !strings.Contains(g.record("RESULT", id), `"status":"executed"`) || g.state(id) != "executed" {
		t.Errorf("%s: INTENT %q, RESULT %q, row %s", id, g.record("INTENT", id), g.record("RESULT", id), g.state(id))
	}
	fi, _ := os.Lstat(filepath.Join(g.root, "site/index.html"))
	uid, gid := writeOwner(g.app)
	if st := fi.Sys().(*syscall.Stat_t); g.get(t, "site/index.html") != "new\n" || fi.Mode() != 0o755 || int(st.Uid) != uid || int(st.Gid) != gid {
		t.Errorf("the file: %q %v %d:%d", g.get(t, "site/index.html"), fi.Mode(), st.Uid, st.Gid)
	}
	if tmp := g.temps(t); len(tmp) > 0 {
		t.Errorf("temps left: %q", tmp)
	}
	holder := keptHolder(g.app.M, "/srv/web/site/index.html")
	if g.n(t, `SELECT count(*) FROM cas_refs WHERE kind='file' AND digest=? AND holder=?`, sha("old\n"), holder) != 1 ||
		g.n(t, `SELECT count(*) FROM file_writes WHERE id=? AND kept=1 AND prev=? AND ino IS NULL`, id, sha("old\n")) != 1 {
		t.Errorf("the replaced copy is not kept: %s", g.dump(t))
	}
	if p, err := g.s.cas.Open(cas.File, sha("old\n")); err != nil {
		t.Errorf("the copy: %v", err)
	} else if b, _ := os.ReadFile(p); string(b) != "old\n" {
		t.Errorf("the copy holds %q", b)
	}
	// a new file: 0640, nothing kept; its pending row's own holds end with it
	rep = g.write(g.startTaskID(t), "/srv/web/site/new.txt", "x")
	if rep["ok"] != true {
		t.Fatalf("a creation: %v", rep)
	}
	if fi, _ := os.Lstat(filepath.Join(g.root, "site/new.txt")); g.get(t, "site/new.txt") != "x" || fi.Mode() != 0o640 {
		t.Errorf("a creation: %v", fi.Mode())
	}
	if g.n(t, `SELECT count(*) FROM file_writes WHERE id=?`, str(rep, "opId")) != 0 || g.n(t, `SELECT count(*) FROM cas_refs WHERE holder LIKE 'pnd_%'`) != 0 {
		t.Errorf("a creation kept something: %s", g.dump(t))
	}
	// a missing dir is no file to create
	d := denialOf(t, "file.write", nil, g.write(g.startTaskID(t), "/srv/web/none/x", "x"))
	if d.Code != "INVALID_ARGS" || d.Subject.Pointer != "/path" {
		t.Errorf("a missing dir: %s", d.JSON())
	}
	if _, err := os.Lstat(filepath.Join(g.root, "none")); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("a dir was made: %v", err)
	}
}

func (g *fileRig) dump(t *testing.T) string {
	var b strings.Builder
	rows, _ := g.s.db.Query(`SELECT kind, digest, holder FROM cas_refs`)
	for rows.Next() {
		var k, d, h string
		rows.Scan(&k, &d, &h)
		b.WriteString(k + " " + d[:8] + " " + h + "\n")
	}
	rows.Close()
	rows, _ = g.s.db.Query(`SELECT id, prev, kept FROM file_writes`)
	for rows.Next() {
		var id, prev string
		var kept int
		rows.Scan(&id, &prev, &kept)
		b.WriteString("file_writes " + id + " " + prev + " " + string(rune('0'+kept)) + "\n")
	}
	rows.Close()
	return b.String()
}

// #28: what the bind refuses, before any P and with nothing new in CAS: a link, a FIFO, a dir, a file of two links, a
// path through a link, a temp's name and bytes that are not UTF-8 are INVALID_ARGS at /path; a replaced file over 64
// KiB ADMISSION_REJECTED{file_too_large}, and content over it too (the args cap keeps it from a task); a file the app
// changes while the bind reads it is STALE{cas_changed}, since its path is a good one; another agent's app and a missing
// one are one NOT_FOUND_OR_NOT_OWNED, byte for byte but the id.
func TestFileWriteRefusals(t *testing.T) {
	g := newFileRig(t)
	out := filepath.Join(g.dir, "outside")
	os.WriteFile(out, []byte("canary"), 0o600)
	g.put(t, "f", "f", 0o644)
	os.Symlink(out, filepath.Join(g.root, "link"))
	os.Symlink(g.dir, filepath.Join(g.root, "dirlink"))
	syscall.Mkfifo(filepath.Join(g.root, "fifo"), 0o644)
	os.Mkdir(filepath.Join(g.root, "dir"), 0o755)
	g.put(t, "two", "two", 0o644)
	os.Link(filepath.Join(g.root, "two"), filepath.Join(g.root, "two2"))
	g.put(t, "bin", "\xff\xfe", 0o644)
	g.put(t, "big", strings.Repeat("x", cas.FileMax+1), 0o644)
	otherApp(t, g.gitRig, "codex", "theirs")
	pending, objects := g.n(t, `SELECT count(*) FROM pending WHERE kind!='run'`), g.n(t, `SELECT count(*) FROM cas`)
	for path, want := range map[string]string{"/srv/web/link": "INVALID_ARGS", "/srv/web/dirlink/outside": "INVALID_ARGS", "/srv/web/fifo": "INVALID_ARGS",
		"/srv/web/dir": "INVALID_ARGS", "/srv/web/two": "INVALID_ARGS", "/srv/web/f/x": "INVALID_ARGS", "/srv/web/.agentbox-pnd_x.tmp": "INVALID_ARGS",
		"/srv/web/bin": "INVALID_ARGS", "/srv/web/big": "ADMISSION_REJECTED file_too_large"} {
		d := denialOf(t, "file.write", nil, g.write(g.startTaskID(t), path, "new"))
		if got := strings.TrimSpace(d.Code + " " + d.What); got != want || d.Code == "INVALID_ARGS" && d.Subject.Pointer != "/path" {
			t.Errorf("%s: %s, want %s", path, d.JSON(), want)
		}
		if d.Code == "ADMISSION_REJECTED" && (d.Limit == nil || *d.Limit != cas.FileMax) {
			t.Errorf("%s: limit %v", path, d.Limit)
		}
	}
	if b, _ := os.ReadFile(out); string(b) != "canary" {
		t.Errorf("the canary holds %q", b)
	}
	readTarget = func(string, string) ([]byte, error) {
		return nil, &fs.PathError{Op: "reread", Path: "f", Err: wsfs.ErrChanged}
	}
	rows := g.n(t, `SELECT count(*) FROM pending`)
	d := denialOf(t, "file.write", nil, g.write(g.startTaskID(t), "/srv/web/f", "new"))
	readTarget = wsfs.ReadTarget
	if d.Code != "STALE" || d.What != "cas_changed" || g.n(t, `SELECT count(*) FROM pending`) != rows {
		t.Errorf("a file changed while the bind reads it: %s, or a row of it", d.JSON())
	}
	var miss []string
	for _, path := range []string{"/srv/theirs/x", "/srv/nope/x"} {
		d := denialOf(t, "file.write", nil, g.write(g.startTaskID(t), path, "new"))
		d.ID = ""
		miss = append(miss, string(d.JSON()))
	}
	if miss[0] != miss[1] || !strings.Contains(miss[0], `"NOT_FOUND_OR_NOT_OWNED"`) {
		t.Errorf("another agent's app and a missing one: %q", miss)
	}
	// content over the cap, which no task's request carries under the args cap, is refused before admission
	c := &bindCtx{row: taskRow{agent: "claude", task: g.task, uid: 70001}, res: resolved{app: g.app}, id: g.s.pendingID()}
	if _, rep := (fileWrite{}).Bind(g.s, c, map[string]any{"path": "/srv/web/f", "content": strings.Repeat("y", cas.FileMax+1)}); rep == nil ||
		!strings.Contains(string(rep["denial"].(ops.Denial).JSON()), "file_too_large") || c.ticket != nil {
		t.Errorf("content over the cap: %v", rep)
	}
	if n, m := g.n(t, `SELECT count(*) FROM pending WHERE kind!='run'`), g.n(t, `SELECT count(*) FROM cas`); n != pending || m != objects {
		t.Errorf("the refusals made %d asks and %d objects", n-pending, m-objects)
	}
}

// #28: a tainted task's write asks: on the laptop or the phone, its P binds the template's keys and the line diff from
// the replaced file to the content; a creation keeps no copy to revert to, so its ask is the laptop's alone, and no
// phone may approve it. An approval writes the file.
func TestFileWriteAsks(t *testing.T) {
	g := newFileRig(t)
	g.put(t, "conf", "a\nb\nc\n", 0o600)
	task := g.startTaskID(t)
	g.taintTask(t, task)
	d := denialOf(t, "file.write", nil, g.write(task, "/srv/web/conf", "a\nB\nc\n"))
	if d.Code != "NEEDS_SIGNATURE" || d.Reason != "tainted" || d.Channel != "cli_or_phone" {
		t.Fatalf("a tainted write: %s", d.JSON())
	}
	bound, plain := g.boundOf(t, d.ID)
	if bound["previousSha256"] != sha("a\nb\nc\n") || bound["contentSha256"] != sha("a\nB\nc\n") || bound["app"] != "web" ||
		plain["diff"] != "@@ -1,3 +1,3 @@\n a\n-b\n+B\n c\n" || !g.phoneOK(t, d.ID) {
		t.Errorf("its P: %v %q, phone %v", bound, plain, g.phoneOK(t, d.ID))
	}
	if ap := g.approve(t, d.ID); ap["state"] != "executed" || g.get(t, "conf") != "a\nB\nc\n" {
		t.Errorf("the approval: %v, the file %q", ap, g.get(t, "conf"))
	}
	task = g.startTaskID(t)
	g.taintTask(t, task)
	d = denialOf(t, "file.write", nil, g.write(task, "/srv/web/created", "new\n"))
	if d.Code != "NEEDS_SIGNATURE" || d.Channel != "cli" || g.phoneOK(t, d.ID) {
		t.Errorf("a tainted creation: %s, phone %v", d.JSON(), g.phoneOK(t, d.ID))
	}
	if _, plain := g.boundOf(t, d.ID); plain["diff"] != "@@ -0,0 +1,1 @@\n+new\n" {
		t.Errorf("a creation's diff %q", plain["diff"])
	}
}

// phoneOK reports whether a phone may approve row id (phoneEligible).
func (g *fileRig) phoneOK(t *testing.T, id string) bool {
	var op, task string
	var batch sql.NullString
	g.s.db.QueryRow(`SELECT op, task, batch FROM pending WHERE id=?`, id).Scan(&op, &task, &batch)
	return phoneEligible(op, task, batch)
}

func (g *fileRig) boundOf(t *testing.T, id string) (map[string]any, map[string]string) {
	t.Helper()
	return (&deployRig{gitRig: g.gitRig}).boundOf(t, id)
}

// #28 the P golden: a tainted write's P, bound from a fixed file and content, as it stores it, byte for byte.
func TestFileWritePGolden(t *testing.T) {
	g := newFileRig(t)
	g.put(t, "notes.md", "# Notes\nkeep\nold line\n", 0o644)
	task := g.startTaskID(t)
	g.taintTask(t, task)
	args := map[string]any{"path": "/srv/web/notes.md", "content": "# Notes\nkeep\nnew line\n\x1b[31mred\n"}
	d := denialOf(t, "file.write", nil, g.opIn(task, "file.write", args))
	bound, plain := g.boundOf(t, d.ID)
	for k, v := range plain {
		if k != "content" {
			bound[k] = v
		}
	}
	for _, k := range []string{"appId", "contentLen", "previousLen"} {
		n, _ := bound[k].(json.Number).Int64()
		bound[k] = n
	}
	st, err := buildP(fixedIn("file.write", args, bound, false))
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	e := json.NewEncoder(&out)
	e.SetEscapeHTML(false)
	e.SetIndent("", "  ")
	e.Encode(map[string]any{"P": st.op, "H": st.h, "Bound": st.bound, "Plaintext": st.plaintext})
	path := filepath.Join("testdata", "p-file-write.golden")
	if *update {
		os.WriteFile(path, out.Bytes(), 0o644)
	}
	want, err := os.ReadFile(path)
	if err != nil || !bytes.Equal(out.Bytes(), want) {
		t.Errorf("P's bytes differ from %s (go test ./internal/rootd -run '^TestFileWritePGolden$' -update rewrites it):\n%s", path, out.Bytes())
	}
}

// #28: the re-check before the INTENT: a file that changed since the bind, a second name added to it, and the bound
// copy gone from CAS are STALE{cas_changed}; an app removed since, NOT_FOUND_OR_NOT_OWNED; with no INTENT and nothing
// written. A temp name planted at the write's own fails it with EFFECT_FAILED and unlinks nothing. So does a temp the app
// takes away before the rename, though it changes its file too: the rename never ran, so the row is not indeterminate,
// which would hold the agent's CAS slot until a human's op resolve.
func TestFileWriteRecheck(t *testing.T) {
	g := newFileRig(t)
	ask := func(rel string) string {
		task := g.startTaskID(t)
		g.taintTask(t, task)
		d := denialOf(t, "file.write", nil, g.write(task, "/srv/web/"+rel, "new"))
		if d.Code != "NEEDS_SIGNATURE" {
			t.Fatalf("%s: %s", rel, d.JSON())
		}
		return d.ID
	}
	for _, c := range []struct {
		rel, want string
		change    func(id string)
	}{
		{"changed", "refused STALE:cas_changed", func(string) { g.put(t, "changed", "the app's own", 0o644) }},
		{"linked", "refused STALE:cas_changed", func(string) { os.Link(filepath.Join(g.root, "linked"), filepath.Join(g.root, "linked2")) }},
		{"gone", "refused STALE:cas_changed", func(string) { os.Remove(filepath.Join(g.root, "gone")) }},
		{"swept", "refused STALE:cas_changed", func(id string) {
			p, _ := g.s.cas.Open(cas.File, sha("old"))
			os.Chmod(filepath.Dir(p), 0o700)
			os.Remove(p)
		}},
		{"planted", "failed EFFECT_FAILED", func(id string) { g.put(t, wsfs.TempName(id), "planted", 0o600) }},
		{"taken", "failed EFFECT_FAILED", func(id string) {
			g.s.cfg.SealCrash = func(p string) {
				if p == "file.write.temp" {
					os.Remove(filepath.Join(g.root, wsfs.TempName(id)))
					g.put(t, "taken", "the app's own", 0o644)
				}
			}
		}},
	} {
		g.put(t, c.rel, "old", 0o644)
		id := ask(c.rel)
		c.change(id)
		g.approve(t, id)
		g.s.cfg.SealCrash = nil
		if got := g.state(id); got != c.want {
			t.Errorf("%s: %s, want %s", c.rel, got, c.want)
		}
		if refused := strings.HasPrefix(c.want, "refused"); refused != (g.intents(id) == 0) {
			t.Errorf("%s: %d INTENTs", c.rel, g.intents(id))
		}
		if g.n(t, `SELECT count(*) FROM cas_reservations`)+g.n(t, `SELECT count(*) FROM file_writes`) != 0 {
			t.Errorf("%s: a CAS slot or a file_writes row is left: %s", c.rel, g.dump(t))
		}
		if c.rel == "planted" && g.get(t, wsfs.TempName(id)) != "planted" {
			t.Errorf("the planted temp holds %q", g.get(t, wsfs.TempName(id)))
		}
		if b, err := os.ReadFile(filepath.Join(g.root, c.rel)); err == nil && string(b) == "new" {
			t.Errorf("%s: written", c.rel)
		}
	}
	// a rename whose dir isn't synced did replace the file: only the reconcile, which reads it, may settle that write
	if out := writeFailed(&fs.PathError{Op: "fsync", Path: "f", Err: wsfs.ErrUnsynced}); !out.unknown || out.d.Code != "" {
		t.Errorf("an unsynced rename: %+v", out)
	}
	g.put(t, "kept", "old", 0o644)
	id := ask("kept")
	if _, err := g.s.db.Exec(`UPDATE apps SET state='retired' WHERE m=?`, g.app.M); err != nil {
		t.Fatal(err)
	}
	g.approve(t, id)
	if got := g.state(id); got != "refused NOT_FOUND_OR_NOT_OWNED" || g.get(t, "kept") != "old" {
		t.Errorf("a retired app: %s", got)
	}
}

// #28 recovery: rootd dies at pending.intent, at file.write.temp with the temp written and at pending.effect; at its
// restart, before it listens (its first pass alone), each row settles by the file's hash, failed, failed and executed,
// with no temp left, and the landed write's copy kept, also one that rootd renamed but died before it kept. A file
// planted under a dead write's temp name, of another inode, stays. A link where the target's dir was hides both the temp
// and the file: the row ends indeterminate, for op resolve, and never stays executing.
func TestFileWriteRecovery(t *testing.T) {
	g := newFileRig(t)
	for _, c := range []struct{ point, want, file string }{
		{"pending.intent", "failed EFFECT_FAILED", "old"}, {"file.write.temp", "failed EFFECT_FAILED", "old"}, {"pending.effect", "executed", "new"}} {
		rel := strings.ReplaceAll(c.point, ".", "-")
		g.put(t, rel, "old", 0o644)
		task := g.startTaskID(t)
		g.taintTask(t, task)
		d := denialOf(t, "file.write", nil, g.write(task, "/srv/web/"+rel, "new"))
		fired := g.crashAt(c.point)
		g.approveOnly(t, g.key, d.ID)
		g.wait()
		if !fired() || g.state(d.ID) != "executing" {
			t.Fatalf("%s: fired %v, row %s", c.point, fired(), g.state(d.ID))
		}
		if c.point == "file.write.temp" && len(g.temps(t)) != 1 {
			t.Fatalf("no temp at %s: %q", c.point, g.temps(t))
		}
		g.s.cfg.SealCrash = nil
		g.s.reconcileStart()
		if got := g.state(d.ID); got != c.want || g.get(t, rel) != c.file || len(g.temps(t)) != 0 {
			t.Errorf("%s: %s, the file %q, temps %q", c.point, got, g.get(t, rel), g.temps(t))
		}
		if kept := g.n(t, `SELECT count(*) FROM file_writes WHERE id=? AND kept=1`, d.ID); kept != map[bool]int{true: 1, false: 0}[c.file == "new"] {
			t.Errorf("%s: %d kept rows", c.point, kept)
		}
	}
	// dead is an approved write of rel whose rootd died with its temp written
	dead := func(rel string) string {
		g.put(t, rel, "old", 0o644)
		task := g.startTaskID(t)
		g.taintTask(t, task)
		d := denialOf(t, "file.write", nil, g.write(task, "/srv/web/"+rel, "new"))
		g.crashAt("file.write.temp")
		g.approveOnly(t, g.key, d.ID)
		g.wait()
		g.s.cfg.SealCrash = nil
		return d.ID
	}
	// one that died right after its rename: no temp, and its row still has the temp's inode
	id := dead("renamed")
	os.Rename(filepath.Join(g.root, wsfs.TempName(id)), filepath.Join(g.root, "renamed"))
	g.s.reconcileStart()
	if got := g.state(id); got != "executed" || g.get(t, "renamed") != "new" || g.n(t, `SELECT count(*) FROM file_writes WHERE id=? AND kept=1`, id) != 1 {
		t.Errorf("a rename with no record: %s, the file %q: %s", got, g.get(t, "renamed"), g.dump(t))
	}
	// a temp swapped for another file under its name: recovery leaves it
	id = dead("swapped")
	tmp := filepath.Join(g.root, wsfs.TempName(id))
	// renamed over the temp, made while the temp still holds its inode: a file system that reuses a freed inode
	// number at once (tmpfs, ext4) would give a file made after a remove the temp's own (#28)
	os.WriteFile(tmp+".racer", []byte("planted"), 0o600)
	os.Rename(tmp+".racer", tmp)
	g.s.reconcileStart()
	if got := g.state(id); got != "failed EFFECT_FAILED" || g.get(t, wsfs.TempName(id)) != "planted" {
		t.Errorf("a swapped temp: %s, %q", got, g.get(t, wsfs.TempName(id)))
	}
	id = dead("d/f")
	os.Rename(filepath.Join(g.root, "d"), filepath.Join(g.root, "moved"))
	os.Symlink("moved", filepath.Join(g.root, "d"))
	g.s.reconcileStart()
	if got := g.state(id); got != "indeterminate INDETERMINATE" {
		t.Errorf("a link where the target's dir was: %s", got)
	}
}

// #28: an app keeps at most keptMax replaced copies, oldest first out; a copy goes from its holder only with the last
// row that names it.
func TestFileKeptCap(t *testing.T) {
	g := newFileRig(t)
	defer func(n int) { keptMax = n }(keptMax)
	keptMax = 3
	g.put(t, "f", "v0", 0o644)
	var ids []string
	for _, v := range []string{"v1", "v0", "v1", "v2", "v3"} { // replaced: v0 v1 v0 v1 v2
		rep := g.write(g.startTaskID(t), "/srv/web/f", v)
		if rep["ok"] != true {
			t.Fatalf("%s: %v", v, rep)
		}
		ids = append(ids, str(rep, "opId"))
	}
	var kept []string
	rows, _ := g.s.db.Query(`SELECT id FROM file_writes WHERE kept=1 ORDER BY at, id`)
	for rows.Next() {
		var id string
		rows.Scan(&id)
		kept = append(kept, id)
	}
	rows.Close()
	h := keptHolder(g.app.M, "/srv/web/f")
	refs := func(v string) int {
		return g.n(t, `SELECT count(*) FROM cas_refs WHERE digest=? AND holder=?`, sha(v), h)
	}
	if !slices.Equal(kept, ids[2:]) || refs("v0") != 1 || refs("v1") != 1 || refs("v2") != 1 {
		t.Errorf("kept %q of %q, refs v0 %d v1 %d v2 %d:\n%s", kept, ids, refs("v0"), refs("v1"), refs("v2"), g.dump(t))
	}
	rep := g.write(g.startTaskID(t), "/srv/web/f", "v4") // replaces v3; ids[2], v0's last, goes
	if rep["ok"] != true || refs("v0") != 0 || refs("v3") != 1 {
		t.Errorf("one more: %v, refs v0 %d v3 %d", rep, refs("v0"), refs("v3"))
	}
}

// #28: agentbox file revert makes a human-started P, the laptop's alone, that writes back the copy a write kept: it
// binds the file there now, which it keeps in turn, and an approval puts the old bytes back. A creation keeps nothing
// to revert to, and a write it doesn't know is refused. A refusal of its binder, admission's (BUSY while the quota fence is
// up) or the replaced file's (over the cap), makes no P and writes its own DENY record, with the limit (#738).
func TestFileRevert(t *testing.T) {
	g := newFileRig(t)
	g.put(t, "page", "first\n", 0o644)
	rep := g.write(g.task, "/srv/web/page", "second\n")
	if rep["ok"] != true {
		t.Fatal(rep)
	}
	id := str(rep, "opId")
	rv := g.s.fileRevert(id, "boxadmin")
	pid := str(rv, "pending")
	if rv["ok"] != true || pid == "" {
		t.Fatalf("file revert: %v", rv)
	}
	var task, human string
	g.s.db.QueryRow(`SELECT task, coalesce(human, '') FROM pending WHERE id=?`, pid).Scan(&task, &human)
	bound, plain := g.boundOf(t, pid)
	if task != "" || human != "boxadmin" || g.phoneOK(t, pid) || bound["previousSha256"] != sha("second\n") || bound["contentSha256"] != sha("first\n") ||
		plain["diff"] != "@@ -1,1 +1,1 @@\n-second\n+first\n" {
		t.Errorf("the revert's P: task %q human %q phone %v, %v %q", task, human, g.phoneOK(t, pid), bound, plain)
	}
	if ap := g.approve(t, pid); ap["state"] != "executed" || g.get(t, "page") != "first\n" {
		t.Errorf("the revert: %v, the file %q", ap, g.get(t, "page"))
	}
	if g.n(t, `SELECT count(*) FROM file_writes WHERE id=? AND kept=1 AND prev=?`, pid, sha("second\n")) != 1 {
		t.Errorf("the revert keeps no copy of what it replaced: %s", g.dump(t))
	}
	rep = g.write(g.startTaskID(t), "/srv/web/fresh", "x")
	for _, bad := range []string{str(rep, "opId"), "pnd_01JF0000000000000000000009", "x"} {
		if rv := g.s.fileRevert(bad, "boxadmin"); rv["ok"] == true {
			t.Errorf("file revert %s: %v", bad, rv)
		}
	}
	asks := g.n(t, `SELECT count(*) FROM pending`)
	for _, c := range []struct {
		code, detail string
		limit        any
		set          func()
	}{
		{"BUSY", "the quota fence is up", nil, func() { g.s.fenced.Store(true) }},
		{"ADMISSION_REJECTED", "the file it replaces: 65537 bytes, over the file cap", float64(cas.FileMax), func() {
			g.s.fenced.Store(false)
			g.put(t, "page", strings.Repeat("x", cas.FileMax+1), 0o644)
		}},
	} {
		c.set()
		n := len(g.denies(0))
		if rv := g.s.fileRevert(id, "boxadmin"); rv["ok"] == true || str(rv, "error") != "file revert: "+c.code+": "+c.detail {
			t.Errorf("%s: %v", c.code, rv)
		}
		ds := g.denies(n + 1)
		if len(ds) != n+1 {
			t.Fatalf("%s: %d DENY records more, want 1", c.code, len(ds)-n)
		}
		if d := ds[n]; d["code"] != c.code || d["op"] != "file.write" || d["agent"] != "claude" || d["detail"] != c.detail || d["limit"] != c.limit {
			t.Errorf("%s: its DENY record %v", c.code, d)
		}
	}
	if n := g.n(t, `SELECT count(*) FROM pending`); n != asks || g.n(t, `SELECT count(*) FROM cas_reservations`) != 0 {
		t.Errorf("the refused reverts made %d P: %s", n-asks, g.dump(t))
	}
}

// #28: a quote reads no /srv or CAS file, so a tainted write's price is its worst case, a creation's CLI-only ask, and
// never exact.
func TestFileWriteQuote(t *testing.T) {
	g := newFileRig(t)
	g.put(t, "f", "old", 0o644)
	g.taintTask(t, g.task)
	r := g.quoted(t, g.task, []any{it("file.write", map[string]any{"path": "/srv/web/f", "content": "c"})})
	if r.Items[0] != (ops.QuoteItem{Cost: "ask_cli", Reason: "tainted"}) {
		t.Errorf("a tainted write's quote: %+v", r.Items[0])
	}
	if g.n(t, `SELECT count(*) FROM cas`) != 0 {
		t.Error("a quote wrote CAS")
	}
}

// #28: agent.remove's retire drops what its apps' writes kept, the copies' holds and their rows, and a write that was
// running then lands but keeps nothing: no app of a retired agent comes back to free it.
func TestFileKeptRemove(t *testing.T) {
	g := newFileRig(t)
	g.put(t, "f", "old", 0o644)
	if rep := g.write(g.task, "/srv/web/f", "new"); rep["ok"] != true || g.n(t, `SELECT count(*) FROM file_writes WHERE kept=1`) != 1 {
		t.Fatalf("%v: %s", rep, g.dump(t))
	}
	g.s.cfg.SealCrash = func(p string) {
		if p != "file.write.temp" {
			return
		}
		if _, err := accounts.Retire(g.s.db, "claude", time.Now(), retireRows("claude")); err != nil {
			t.Error(err)
		}
	}
	if rep := g.write(g.startTaskID(t), "/srv/web/f", "newer"); rep["ok"] != true || g.get(t, "f") != "newer" {
		t.Errorf("a write that ran during the retire: %v, the file %q", rep, g.get(t, "f"))
	}
	if g.n(t, `SELECT count(*) FROM file_writes`)+g.n(t, `SELECT count(*) FROM cas_refs WHERE holder LIKE 'file:%'`) != 0 {
		t.Errorf("left: %s", g.dump(t))
	}
}

// #28: each clean write leaves a final row for good, so what runs under rootd.db's one writer at each binding and each ask
// finds its rows by an index, however many final rows there are: both moves of the expiry pass (expireAsks) and the
// agent's asks in 24 h (askCaps).
func TestPendingIndexes(t *testing.T) {
	g := newGitRig(t)
	for q, search := range map[string]string{
		`UPDATE pending SET reason=NULL WHERE state='pending' AND expires_at <= 1`:   "pending USING INDEX pending_state (state=? AND expires_at<?)",
		`UPDATE pending SET reason=NULL WHERE state='approved' AND approved_at <= 1`: "pending USING INDEX pending_state (state=?)",
		`SELECT p.op FROM pending p JOIN task_registry t ON t.task = p.task WHERE p.agent='a' AND t.uid=1 AND p.kind='ask' AND p.batch IS NULL AND
			p.created_at > 1 ORDER BY p.created_at`: "p USING INDEX pending_asks (agent=? AND created_at>?)",
	} {
		var id, parent, unused int
		var plan string
		if err := g.s.db.QueryRow(`EXPLAIN QUERY PLAN `+q).Scan(&id, &parent, &unused, &plan); err != nil || plan != "SEARCH "+search {
			t.Errorf("%s: %q, %v", q, plan, err)
		}
	}
	// #910: so does the clean-up of the snapshots of each cleared workspace, which runs every minute
	rows, err := g.s.db.Query(`EXPLAIN QUERY PLAN `+staleClears, "workspace:a#1", 0)
	must(t, err)
	defer rows.Close()
	looks := 0
	for rows.Next() {
		var id, parent, unused int
		var plan string
		must(t, rows.Scan(&id, &parent, &unused, &plan))
		if strings.Contains(plan, " pending") {
			if looks++; !strings.HasPrefix(plan, "SEARCH pending USING INDEX ") || !strings.Contains(plan, " (task=?") { // '', a human's
				t.Errorf("the clean-up: %q", plan)
			}
		}
	}
	if err := rows.Err(); err != nil || looks == 0 {
		t.Errorf("the clean-up looks %d times at the pending table: %v", looks, err)
	}
}
