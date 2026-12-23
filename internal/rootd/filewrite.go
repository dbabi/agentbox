package rootd

import (
	"cmp"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log"
	"maps"
	"os"
	"path"
	"path/filepath"
	"strconv"
	"strings"
	"unicode/utf8"

	"agentbox/internal/ids"
	"agentbox/internal/linediff"
	"agentbox/internal/ops"
	"agentbox/internal/rootd/accounts"
	"agentbox/internal/rootd/cas"
	"agentbox/internal/wsfs"
)

// file.write (ARCHITECTURE.md §5.2, §5.3, §5.4, #28) writes one text file under the caller's own app's store,
// /srv/app-<M>, which the agent names /srv/<app>/<rel>. The bind keeps the file it replaces in CAS and P binds a line
// diff against it; the effect re-reads the file, writes a temp beside it on the temp's own fd and renames it over
// (internal/wsfs WriteFile); the replaced copy stays in CAS under file:<M>:<sha256 of path>, so a human's agentbox
// file revert writes it back. A clean task's write runs at once, a tainted one's asks: on the laptop or the phone, but
// a creation, which keeps no copy to revert to, on the laptop only.

// fileSchema is rootd.db's file_writes table: a row for each write whose effect made its temp, by its pending id: the
// app, the path, the replaced file's digest (absent for a creation), the temp's inode number, which recovery checks
// before it unlinks a leftover temp, and kept once the write landed and its replaced copy is kept in CAS. A creation's
// row goes when it lands: it keeps nothing.
const fileSchema = `CREATE TABLE IF NOT EXISTS file_writes(id TEXT PRIMARY KEY, m INTEGER NOT NULL CHECK(m BETWEEN 1 AND 999),
  path TEXT NOT NULL, prev TEXT NOT NULL CHECK(prev = 'absent' OR length(prev) = 64 AND prev NOT GLOB '*[^0-9a-f]*'),
  ino INTEGER, kept INTEGER NOT NULL DEFAULT 0 CHECK(kept IN (0,1)), at INTEGER NOT NULL) STRICT;
CREATE INDEX IF NOT EXISTS file_writes_kept ON file_writes(m, at) WHERE kept = 1;`

// keptMax is how many replaced copies one app keeps, oldest first out: one app must not fill the shared store (#28). A
// var, so tests lower it.
var keptMax = 1024

// writeOwner is the owner a write gives the file: the app's user and group, app-<M>. A var, so a test that runs as a
// user, not root, owns what it writes.
var writeOwner = func(a accounts.App) (uid, gid int) { return a.UID(), a.UID() }

// leasesSysctl turns file leases and delegations (fcntl's F_SETLEASE and F_SETDELEG) on or off, box-wide.
const leasesSysctl = "/proc/sys/fs/leases-enable"

// noLeases turns them off at rootd's start, before recovery (#28). An app owns its store, so it could take a delegation
// on a dir or file there: each create, rename or unlink of rootd's then waits for it, 45 s (fs.lease-break-time) or for as
// long as the app keeps taking new ones, and so do the write, its CAS slot and rootd's stop. Nothing on the box needs one.
func noLeases() {
	if err := os.WriteFile(leasesSysctl, []byte("0\n"), 0o644); err != nil {
		log.Printf("file leases stay on, so an app can hold up the writes to its files: %v", err)
	}
}

// keptHolder is the CAS holder of app m's copies of path, its replaced files.
func keptHolder(m int, path string) string { return "file:" + strconv.Itoa(m) + ":" + sha(path) }

// fileWrite is file.write's executor, for an agent's write and a human's revert alike. It runs in rootd.
type fileWrite struct{}

// srv is app a's data store, /srv/app-<M>, or under cfg.SrvDir in tests.
func (s *server) srv(a accounts.App) string {
	if s.cfg.SrvDir != "" {
		return filepath.Join(s.cfg.SrvDir, a.User())
	}
	return a.Srv()
}

// invalidPath is INVALID_ARGS at /path: a path whose file a write may not read or replace (§5.3), or that holds a
// write's temp name.
func invalidPath(err error) reply {
	return denyBecause(ops.Deny(ops.InvalidArgs, "", ops.Slots{Op: "file.write", By: "floor", Subject: ops.Subject{Pointer: "/path"}, Expect: "valid"}),
		"floor.file_path", escaped(err.Error()))
}

// tooLarge is ADMISSION_REJECTED{file_too_large}, the file kind's cap, for what, n bytes: the content or the file it
// replaces (§5.2 Binding admission).
func tooLarge(what string, n int) reply {
	return casRefusal("file.write", &cas.Refusal{What: "file_too_large", Limit: cas.FileMax, Why: fmt.Sprintf("%s: %d bytes, over the file cap", what, n)})
}

// tempLike reports a name of the form of a write's temp, which no write may target: its temp would be its target.
func tempLike(rel string) bool {
	b := path.Base(rel)
	return strings.HasPrefix(b, ".agentbox-") && strings.HasSuffix(b, ".tmp")
}

// Bind is the write's binder (§5.2): in quote mode nothing, as a quote reads no /srv or CAS file, so its price is never
// exact and a creation's CLI-only ask is its worst case. Else, in order: the content's cap (ADMISSION_REJECTED
// {file_too_large}); binding admission of kind file before any read (own_cas_pending, BUSY); the file the path names
// below the app's store, which the resolver found (#746), opened as a write opens it (wsfs.OpenTarget): a link, FIFO,
// dir, file of more than one link, missing dir or temp name is INVALID_ARGS at /path, and so are bytes that are not
// UTF-8, a file over the cap ADMISSION_REJECTED{file_too_large}, one that the app changed meanwhile STALE{cas_changed};
// its bytes charged and put in CAS as cas/files/<sha>, which P binds as previousSha256 (absent for a creation, which
// keeps nothing); then the line diff of the file to the content.
func (fileWrite) Bind(s *server, c *bindCtx, args map[string]any) (binding, reply) {
	const op = "file.write"
	b := binding{args: maps.Clone(args)}
	if c.skipped("refuse") {
		c.skipped("raise")
		return b, nil
	}
	p, content := str(args, "path"), str(args, "content")
	_, rel, err := wsfs.SplitWritePath(p)
	if err == nil && tempLike(rel) {
		err = errors.New("a write's temp name")
	}
	if err != nil {
		return b, invalidPath(err)
	}
	if len(content) > cas.FileMax {
		return b, tooLarge("the content", len(content))
	}
	t, rep := s.admitCAS(c, op, cas.File, 0)
	if rep != nil {
		return b, rep
	}
	prev, absent, rep := s.readReplaced(c.res.app, rel)
	if rep != nil {
		return b, rep
	}
	digest := wsfs.Absent
	if !absent {
		if digest, rep = keepPrev(t, prev); rep != nil {
			return b, rep
		}
	}
	b.bound = map[string]any{"path": p, "app": c.res.app.Name, "appId": int64(c.res.app.M), "contentSha256": sha(content),
		"contentLen": int64(len(content)), "previousSha256": digest, "previousLen": int64(len(prev)), "diff": linediff.Diff(string(prev), content)}
	return b, nil
}

// readTarget is wsfs.ReadTarget; tests swap in one whose file the app changes meanwhile.
var readTarget = wsfs.ReadTarget

// readReplaced reads the file a write of rel replaces in app a's store, as the bind reads it: absent when there is none.
// A file the app changed during the read, or whose name no longer holds the file read (wsfs.ErrChanged), is
// STALE{cas_changed}, as one changed after the bind is: the path is a good one, and the same request can run next time.
// Nothing of it is kept.
func (s *server) readReplaced(a accounts.App, rel string) (prev []byte, absent bool, rep reply) {
	prev, err := readTarget(s.srv(a), rel)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return nil, true, nil
	case errors.Is(err, wsfs.ErrNoDir) || errors.Is(err, wsfs.ErrNotRegular) || errors.Is(err, wsfs.ErrLinked):
		return nil, false, invalidPath(err)
	case errors.Is(err, wsfs.ErrChanged):
		return nil, false, denyBecause(ops.Deny(ops.Stale, "cas_changed", ops.Slots{Op: "file.write", By: "floor"}), "floor.file_changed", escaped(err.Error()))
	case errors.Is(err, wsfs.ErrTooLarge):
		return nil, false, tooLarge("the file it replaces", cas.FileMax+1)
	case err != nil:
		log.Printf("file.write: %s's store: %v", a.User(), err)
		return nil, false, denyBecause(floor(ops.EffectFailed, "", "file.write"), "floor.file_store", escaped(err.Error()))
	}
	if !utf8.Valid(prev) {
		return nil, false, invalidPath(errors.New("the file it replaces is not UTF-8 text"))
	}
	return prev, false, nil
}

// keepPrev charges the ticket for the replaced bytes and puts them in CAS as kind file, their digest the key (§5.2).
func keepPrev(t *cas.Ticket, prev []byte) (string, reply) {
	if t == nil {
		return "", deny(floor(ops.EffectFailed, "", "file.write"), "floor.cas")
	}
	if err := t.Add(int64(len(prev))); err != nil {
		return "", casRefusal("file.write", err)
	}
	stage, err := t.Stage()
	var digest string
	if err == nil {
		f := filepath.Join(stage, "prev")
		if err = os.WriteFile(f, prev, 0o600); err == nil {
			digest, err = t.Put(f)
		}
	}
	if err == nil {
		err = t.Settle()
	}
	if err == nil && digest != sha(string(prev)) {
		err = fmt.Errorf("the store keyed the replaced file %s", digest)
	}
	if err != nil {
		log.Printf("file.write: the replaced file into CAS: %v", err)
		return "", deny(floor(ops.EffectFailed, "", "file.write"), "floor.cas")
	}
	return digest, nil
}

// fileP is a write's P as its executor reads it: the path, rel below the app's store, the app's name and M, the
// content and its digest, and the digest of the file it replaces, or absent.
type fileP struct {
	path, rel, app, content, sum, prev string
	m                                  int
}

// readFileP reads p as a write's P: its path in the path grammar, of the app it binds, and the content its digest's.
func readFileP(p pendingP) (fileP, error) {
	f := fileP{path: str(p.bound, "path"), app: str(p.bound, "app"), content: str(p.args, "content"), sum: str(p.bound, "contentSha256"),
		prev: str(p.bound, "previousSha256"), m: int(num(p.bound, "appId"))}
	app, rel, err := wsfs.SplitWritePath(f.path)
	if err != nil || app != f.app || str(p.args, "path") != f.path || f.m < 1 || sha(f.content) != f.sum || f.prev == "" {
		return f, errors.New("the stored P is not a file.write's")
	}
	f.rel = rel
	return f, nil
}

// writeApp is app m of agent, live and named name, as a write's execution finds it: sql.ErrNoRows once it is retired.
func (s *server) writeApp(m int, name, agent string) (accounts.App, error) {
	a := accounts.App{M: m}
	err := s.db.QueryRow(`SELECT owner, owner_n, name, state FROM apps WHERE m=? AND name=? AND owner=? AND state!='retired'`, m, name, agent).
		Scan(&a.Owner, &a.OwnerN, &a.Name, &a.State)
	return a, err
}

// Recheck is the write's re-check, before its INTENT (§5.2): the app is the agent's, live, and the one P names
// (NOT_FOUND_OR_NOT_OWNED); the replaced copy is in CAS, and the file the path names hashes to previousSha256, absent
// for a creation (STALE{cas_changed}).
func (fileWrite) Recheck(s *server, id string, p pendingP, _ json.RawMessage) reply {
	f, err := readFileP(p)
	if err != nil {
		return s.refusal(id, floor(ops.EffectFailed, "", p.Name), err.Error())
	}
	a, err := s.writeApp(f.m, f.app, p.Agent)
	if errors.Is(err, sql.ErrNoRows) {
		return s.refusal(id, floor(ops.NotFoundOrNotOwned, "", p.Name), "app "+f.app+" of "+p.Agent+" is gone")
	}
	if err != nil {
		return s.refusal(id, floor(ops.EffectFailed, "", p.Name), "the apps table: "+err.Error())
	}
	stale := func(why string) reply {
		return s.refusal(id, ops.Deny(ops.Stale, "cas_changed", ops.Slots{Op: p.Name, By: "floor"}), why)
	}
	if f.prev != wsfs.Absent {
		if s.cas == nil {
			return stale("rootd has no content store")
		}
		if _, err := s.cas.Open(cas.File, f.prev); err != nil {
			return stale("the replaced file's copy is not in CAS: " + err.Error())
		}
	}
	sum, err := wsfs.TargetSum(s.srv(a), f.rel)
	if err != nil {
		return stale("the file: " + escaped(err.Error()))
	}
	if sum != f.prev {
		return stale("the file changed since the write was bound")
	}
	return nil
}

// Effect writes the file once its INTENT is ACKed (§5.2), under the app's write lock: wsfs.WriteFile, which re-reads
// it against previousSha256, records the temp's inode number before writing it (madeTemp), and renames it over.
// writeFailed says how its error ends the write. A write that landed keeps its replaced copy (keepCopy).
func (fileWrite) Effect(s *server, id string, p pendingP, _ json.RawMessage) effectOut {
	f, err := readFileP(p)
	if err != nil {
		return effectOf(p.Name, nil, err)
	}
	a, err := s.writeApp(f.m, f.app, p.Agent)
	if errors.Is(err, sql.ErrNoRows) {
		return effectOut{d: floor(ops.NotFoundOrNotOwned, "", p.Name), detail: "the app is gone", err: err}
	}
	if err != nil {
		return effectOf(p.Name, nil, err)
	}
	defer s.appLocks.lock("file:" + strconv.Itoa(a.M))()
	uid, gid := writeOwner(a)
	err = wsfs.WriteFile(s.srv(a), f.rel, id, []byte(f.content), f.prev, uid, gid, wsfs.Hooks{
		Made:    func(ino uint64) error { return s.madeTemp(id, f, ino) },
		Written: func() { s.crash("file.write.temp") },
	})
	if err != nil {
		out := writeFailed(err)
		if !out.unknown {
			s.dropWrite(id)
		}
		return out
	}
	if err := s.keepCopy(id, f); err != nil {
		log.Printf("pending %s: the write landed, but its replaced copy is not kept: %v", id, err)
	}
	log.Printf("pending %s: %s wrote %s (%d bytes, replaced %s)", id, a.User(), f.rel, len(f.content), f.prev)
	return effectOut{}
}

// writeFailed is how wsfs.WriteFile's error ends a write. A target that changed, or that a link, FIFO, dir or second name
// took, is STALE{cas_changed}, and any other failure up to the rename, such as a taken temp name, a full disk or a temp the
// app took away, EFFECT_FAILED: nothing changed either way. So, short of a crash, no app can leave its agent's approved
// write indeterminate, a row that holds the agent's one CAS slot until a human's op resolve. Only a rename whose dir isn't
// synced is unknown, since a power cut may undo it: the file's hash settles it, and it never runs again.
func writeFailed(err error) effectOut {
	const op = "file.write"
	switch {
	case errors.Is(err, wsfs.ErrUnsynced):
		return effectOut{unknown: true, err: err}
	case errors.Is(err, wsfs.ErrChanged) || errors.Is(err, wsfs.ErrLinked) || errors.Is(err, wsfs.ErrNotRegular) || errors.Is(err, wsfs.ErrNoDir) ||
		errors.Is(err, fs.ErrExist): // a new file's name taken before its rename (RENAME_NOREPLACE)
		return effectOut{d: ops.Deny(ops.Stale, "cas_changed", ops.Slots{Op: op, By: "floor"}), detail: escaped(err.Error()), err: err}
	}
	return effectOut{d: floor(ops.EffectFailed, "", op), detail: escaped(err.Error()), err: err}
}

// madeTemp records write id's temp, by its inode number, before any byte goes into it: recovery unlinks a leftover
// temp only when it is this file, never one planted under its name.
func (s *server) madeTemp(id string, f fileP, ino uint64) error {
	_, err := s.db.Exec(`INSERT INTO file_writes(id, m, path, prev, ino, kept, at) VALUES(?,?,?,?,?,0,?)
		ON CONFLICT(id) DO UPDATE SET ino=excluded.ino`, id, f.m, f.path, f.prev, int64(ino), s.clock().UnixMilli())
	return err
}

// dropWrite removes write id's row: it kept nothing.
func (s *server) dropWrite(id string) {
	if _, err := s.db.Exec(`DELETE FROM file_writes WHERE id=? AND kept=0`, id); err != nil {
		log.Printf("pending %s: its file_writes row stays: %v", id, err)
	}
}

// keepCopy is a landed write's keep (#28), in one transaction: a creation's row goes, it keeps nothing, and so does the
// row of an app that agent.remove retired while the write ran, whose copies its transaction dropped (dropKept); else the
// row is kept and its replaced copy held by file:<M>:<sha256 of path>, then the app's kept copies past keptMax go,
// oldest first, each copy's hold with the last row that names it. The pending row's own hold ends at its final move, so
// the copy stays in CAS only through this one.
func (s *server) keepCopy(id string, f fileP) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.Exec(`INSERT INTO file_writes(id, m, path, prev, kept, at) VALUES(?,?,?,?,0,?) ON CONFLICT(id) DO NOTHING`,
		id, f.m, f.path, f.prev, s.clock().UnixMilli()); err != nil {
		return err
	}
	var live int
	if err := tx.QueryRow(`SELECT count(*) FROM apps WHERE m=? AND state!='retired'`, f.m).Scan(&live); err != nil {
		return err
	}
	if f.prev == wsfs.Absent || live == 0 {
		if _, err := tx.Exec(`DELETE FROM file_writes WHERE id=?`, id); err != nil {
			return err
		}
		return tx.Commit()
	}
	if err := cas.Ref(tx, cas.File, f.prev, keptHolder(f.m, f.path)); err != nil {
		return err
	}
	if _, err := tx.Exec(`UPDATE file_writes SET kept=1, ino=NULL WHERE id=?`, id); err != nil {
		return err
	}
	if err := trimKept(tx, f.m); err != nil {
		return err
	}
	return tx.Commit()
}

// trimKept drops app m's kept copies past keptMax, oldest first: each row, and its copy's hold once no kept row of the
// same path names the copy.
func trimKept(tx *sql.Tx, m int) error {
	rows, err := tx.Query(`SELECT id, path, prev FROM file_writes WHERE m=? AND kept=1 ORDER BY at DESC, id DESC LIMIT -1 OFFSET ?`, m, keptMax)
	if err != nil {
		return err
	}
	type old struct{ id, path, prev string }
	var drop []old
	for rows.Next() {
		var o old
		if err := rows.Scan(&o.id, &o.path, &o.prev); err != nil {
			rows.Close()
			return err
		}
		drop = append(drop, o)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	for _, o := range drop {
		if _, err := tx.Exec(`DELETE FROM file_writes WHERE id=?`, o.id); err != nil {
			return err
		}
		var n int
		if err := tx.QueryRow(`SELECT count(*) FROM file_writes WHERE m=? AND path=? AND prev=? AND kept=1`, m, o.path, o.prev).Scan(&n); err != nil {
			return err
		}
		if n == 0 {
			if err := cas.Unref(tx, cas.File, o.prev, keptHolder(m, o.path)); err != nil {
				return err
			}
		}
	}
	return nil
}

// Reconcile settles a write whose INTENT has no RESULT by the file's hash (§5.2 recovery), under the app's write lock:
// first a leftover temp goes, but only the file the write recorded (madeTemp), never one planted under its name; then
// the content's hash is executed, and the write's replaced copy kept; the bound previous file's (or none, for a
// creation), failed, the rename never ran; any other, indeterminate, for op resolve. It never writes the file again.
func (fileWrite) Reconcile(s *server, row pendingRow, p pendingP) reply {
	f, err := readFileP(p)
	if err != nil {
		return s.result(row.ID, p, "indeterminate", floor(ops.Indeterminate, "", p.Name), nil, err.Error())
	}
	a, err := s.writeApp(f.m, f.app, p.Agent)
	if errors.Is(err, sql.ErrNoRows) {
		s.dropWrite(row.ID)
		return s.result(row.ID, p, "indeterminate", floor(ops.Indeterminate, "", p.Name), nil, "the app is gone, so its file can't be read")
	}
	if err != nil {
		return reply{"ok": false, "id": row.ID, "state": "executing", "retry": true, "error": "the apps table: " + err.Error()}
	}
	defer s.appLocks.lock("file:" + strconv.Itoa(a.M))()
	root := s.srv(a)
	var ino sql.NullInt64
	if err := s.db.QueryRow(`SELECT ino FROM file_writes WHERE id=?`, row.ID).Scan(&ino); err != nil && !errors.Is(err, sql.ErrNoRows) {
		return reply{"ok": false, "id": row.ID, "state": "executing", "retry": true, "error": "the file_writes table: " + err.Error()}
	}
	if ino.Valid {
		removed, err := wsfs.RemoveTemp(root, f.rel, row.ID, uint64(ino.Int64))
		if err != nil {
			return reply{"ok": false, "id": row.ID, "state": "executing", "retry": true, "error": "the leftover temp: " + escaped(err.Error())}
		}
		if removed {
			log.Printf("pending %s: removed the temp %s an earlier rootd left", row.ID, wsfs.TempName(row.ID))
		}
	}
	sum, err := wsfs.TargetSum(root, f.rel)
	switch {
	case err == nil && sum == f.sum:
		if err := s.keepCopy(row.ID, f); err != nil {
			return reply{"ok": false, "id": row.ID, "state": "executing", "retry": true, "error": "the replaced copy: " + err.Error()}
		}
		return s.result(row.ID, p, "executed", ops.Denial{}, nil, "")
	case err == nil && sum == f.prev:
		s.dropWrite(row.ID)
		return s.result(row.ID, p, "failed", floor(ops.EffectFailed, "", p.Name), nil, "the file is the one the write was bound to: the rename never ran")
	}
	s.dropWrite(row.ID)
	why := "the file is neither the content nor the one the write was bound to"
	if err != nil {
		why = "the file can't be read: " + escaped(err.Error())
	}
	return s.result(row.ID, p, "indeterminate", floor(ops.Indeterminate, "", p.Name), nil, why)
}

// fileRevert is file.revert{id} on rootd-admin.sock from user (§5.3 CAS-revert, #28): the human-started file.write P
// that writes back the copy write id kept of the file it replaced, {ok, pending, h}. It binds as an agent's write
// binds, with a human's admission, which counts in neither cap (§5.2): the file the path names now, kept in CAS as the
// revert's own replaced copy, and the line diff from it to the copy. An approver signs it on the laptop: a
// human-started P is no phone's (phoneEligible). A creation, or a write whose copy keptMax newer ones pushed out,
// keeps nothing to revert to.
func (s *server) fileRevert(id, user string) reply {
	if !ids.Is(ids.Pending, id) {
		return fail("bad_id")
	}
	if s.cas == nil {
		return reply{"ok": false, "error": "rootd has no content store, so no write kept a copy"}
	}
	var m int
	var p, prev string
	err := s.db.QueryRow(`SELECT m, path, prev FROM file_writes WHERE id=? AND kept=1`, id).Scan(&m, &p, &prev)
	if errors.Is(err, sql.ErrNoRows) {
		return reply{"ok": false, "error": fmt.Sprintf("write %s keeps no copy: it created its file, it did not land, or %d newer writes of its app replaced its copy", id, keptMax)}
	}
	if err != nil {
		return reply{"ok": false, "error": err.Error()}
	}
	name, rel, err := wsfs.SplitWritePath(p)
	if err != nil {
		return reply{"ok": false, "error": "the write's path: " + err.Error()}
	}
	var a accounts.App
	if err := s.db.QueryRow(`SELECT m, owner, owner_n, name FROM apps WHERE m=? AND name=? AND state!='retired'`, m, name).Scan(&a.M, &a.Owner, &a.OwnerN, &a.Name); err != nil {
		return reply{"ok": false, "error": fmt.Sprintf("app %s of write %s is gone", name, id)}
	}
	kept, err := s.cas.Open(cas.File, prev)
	var content []byte
	if err == nil {
		content, err = wsfs.ReadFile(filepath.Dir(kept), filepath.Base(kept), cas.FileMax)
	}
	if err != nil {
		return reply{"ok": false, "error": "the kept copy: " + err.Error()}
	}
	// refused is the binder's refusal: its DENY record, which no task op writes for a human's binder (casRefusal), and the
	// admin's answer
	refused := func(rep reply) reply {
		d, _ := rep["denial"].(ops.Denial)
		if n, ok := rep["limit"].(int64); ok {
			d.Limit = &n
		}
		s.denyRecord(d, "", a.Owner, str(rep, "detail"))
		return reply{"ok": false, "error": "file revert: " + d.Code + ": " + cmp.Or(str(rep, "detail"), "rootd's journal says why")}
	}
	pid := ids.New(ids.Pending)
	t, err := s.cas.Admit(pid, "", cas.File, 0)
	if err != nil {
		return refused(casRefusal("file.write", err))
	}
	defer t.Close()
	cur, absent, rep := s.readReplaced(a, rel)
	digest := wsfs.Absent
	if rep == nil && !absent {
		digest, rep = keepPrev(t, cur)
	}
	if rep != nil {
		return refused(rep)
	}
	o, _ := ops.Lookup("file.write")
	bound := map[string]any{"path": p, "app": a.Name, "appId": int64(a.M), "contentSha256": prev, "contentLen": int64(len(content)),
		"previousSha256": digest, "previousLen": int64(len(cur)), "diff": linediff.Diff(string(cur), string(content))}
	return s.humanPRow(pid, t, o, user, a.Owner, map[string]any{"path": p, "content": string(content)}, bound, nil, 0)
}

// dropKept drops, in agent.remove's retire transaction, what the agent's apps' writes kept: each copy's hold and each
// row. The next collect deletes a copy no other holder keeps.
func dropKept(tx *sql.Tx, agent string) error {
	rows, err := tx.Query(`SELECT DISTINCT m, path FROM file_writes WHERE m IN (SELECT m FROM apps WHERE owner=?)`, agent)
	if err != nil {
		return err
	}
	var holders []string
	for rows.Next() {
		var m int
		var p string
		if err := rows.Scan(&m, &p); err != nil {
			rows.Close()
			return err
		}
		holders = append(holders, keptHolder(m, p))
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	for _, h := range holders {
		if _, err := tx.Exec(`DELETE FROM cas_refs WHERE kind='file' AND holder=?`, h); err != nil {
			return err
		}
	}
	_, err = tx.Exec(`DELETE FROM file_writes WHERE m IN (SELECT m FROM apps WHERE owner=?)`, agent)
	return err
}
