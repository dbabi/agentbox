// Package cas is rootd's content store (ARCHITECTURE.md §3.2, §5.2, §5.3, App. E): the objects that bindings write
// before any human sees an op, keyed by kind and digest, the holders that keep each one, and binding admission, which
// bounds what agents' asks may store. cas/ is a subvolume under qgroup 2/0 with its own limit, cas.max_bytes; only
// rootd writes it.
//
// An object is a tree (kinds ctx and debs) of regular files and directories, or one regular file (kind file), stored
// at cas/<dir>/<digest> with the canonical modes: files 0444 (0555 if executable), dirs 0555, owner root. A file
// object is always 0444: its key is its bytes alone, and it is kept data, never run. A holder keeps an object while
// a cas_refs row names it: a pending row by its id (pnd_…), from its binding until its final move, and later owners,
// such as an app's image, by names of their own. An object no holder keeps goes at the next Collect.
package cas

import (
	"crypto/sha256"
	"database/sql"
	"database/sql/driver"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"syscall"
	"time"
	"unicode/utf8"

	"agentbox/internal/budgets"
	"agentbox/internal/jcs"
	"agentbox/internal/rootd/gens"
	"agentbox/internal/rootd/rmtree"
)

// Kind is an object's kind, the first half of its key: a 64 KiB file can hold the JCS listing of a known tree, and a
// shared key would let it block another agent's deploy.
type Kind string

const (
	Ctx  Kind = "ctx"  // an app.deploy context (#747): a tree
	Debs Kind = "debs" // a plan's .debs (#739, #758): a tree
	File Kind = "file" // a file.write's replaced bytes (#28): one file
)

// dir is the kind's directory under cas/.
func (k Kind) dir() string {
	if k == File {
		return "files"
	}
	return string(k)
}

func (k Kind) valid() bool { return k == Ctx || k == Debs || k == File }

// Value is the kind as rootd.db stores it.
func (k Kind) Value() (driver.Value, error) { return string(k), nil }

// stageDir is where writers stage an object before Put renames it into place (§3.2): on the same subvolume, under the
// same limit.
const stageDir = ".stage"

// Schema is the store's tables in rootd.db. cas_reservations holds one row per live ticket and per pending row that
// took one (Ticket.Bind): the agent whose slot it is (rootd names it <name>#<N>; empty for a human or maint, who count
// against neither cap) and the bytes it will still write. rootd.db's pending_cas trigger drops a row's refs and reservation on its final move.
const Schema = `CREATE TABLE IF NOT EXISTS cas(kind TEXT NOT NULL CHECK(kind IN ('ctx','debs','file')),
  digest TEXT NOT NULL CHECK(length(digest) = 64 AND digest NOT GLOB '*[^0-9a-f]*'),
  size INTEGER NOT NULL CHECK(size >= 0), created_at INTEGER NOT NULL, PRIMARY KEY(kind, digest)) STRICT;
CREATE TABLE IF NOT EXISTS cas_refs(kind TEXT NOT NULL, digest TEXT NOT NULL, holder TEXT NOT NULL,
  PRIMARY KEY(kind, digest, holder)) STRICT;
CREATE INDEX IF NOT EXISTS cas_refs_holder ON cas_refs(holder);
CREATE TABLE IF NOT EXISTS cas_reservations(holder TEXT PRIMARY KEY, kind TEXT NOT NULL CHECK(kind IN ('ctx','debs','file')),
  agent TEXT NOT NULL, bytes INTEGER NOT NULL CHECK(bytes >= 0), created_at INTEGER NOT NULL) STRICT;
CREATE INDEX IF NOT EXISTS cas_reservations_agent ON cas_reservations(agent);`

// Store is cas/ and its tables.
type Store struct {
	DB      *sql.DB // rootd.db: one writer, every transaction BEGIN IMMEDIATE
	Dir     string  // cas/; "" is gens.CASDir
	Budgets func() (budgets.Budgets, error)
	Space   func() (size, free uint64, err error) // the pool's size and its free space
	Fenced  func() bool                           // the quota fence is up (§4.1)
	Full    func()                                // a binding was refused at the store's limit: rootd's cas_full alert
	Now     func() time.Time                      // nil: time.Now

	mu   sync.Mutex
	live map[string]int // each live ticket's holder, and each live ticket's and pin's staging dir: the sweep spares them
	// putMu orders Put's row and rename against Collect's and the sweep's deletes: neither sees the other half done
	putMu sync.Mutex
}

func (s *Store) dir() string {
	if s.Dir != "" {
		return s.Dir
	}
	return gens.CASDir
}

func (s *Store) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

// Path is where kind's object digest is stored.
func (s *Store) Path(kind Kind, digest string) string {
	return filepath.Join(s.dir(), kind.dir(), digest)
}

// Init makes cas/ root-only, 0700, with its staging and kind dirs. cas/ itself must exist: agentbox-reconcile makes it
// a subvolume under 2/0 (quota.Ensure), and a plain directory made here would escape the cap.
func (s *Store) Init() error {
	st, err := os.Lstat(s.dir())
	if err != nil {
		return err
	}
	if !st.IsDir() {
		return fmt.Errorf("cas: %s is not a directory", s.dir())
	}
	// only what differs: a full 2/0 refuses a chown that changes nothing too, and rootd then takes no binding until its next
	// start, also once there is room again (#741)
	if own := st.Sys().(*syscall.Stat_t); os.Geteuid() == 0 && own.Uid|own.Gid != 0 {
		if err := os.Lchown(s.dir(), 0, 0); err != nil {
			return err
		}
	}
	if st.Mode() != fs.ModeDir|0o700 {
		if err := os.Chmod(s.dir(), 0o700); err != nil {
			return err
		}
	}
	for _, d := range []string{stageDir, Ctx.dir(), Debs.dir(), File.dir()} {
		if err := os.Mkdir(filepath.Join(s.dir(), d), 0o700); err != nil && !errors.Is(err, fs.ErrExist) {
			return err
		}
	}
	return nil
}

var reDigest = regexp.MustCompile(`^[0-9a-f]{64}$`)

// reHolder is a holder's name: a pending id, or a later owner's name of its own; printable, with no space.
var reHolder = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9:_.#/-]{0,254}$`)

func checkKey(kind Kind, digest string) error {
	if !kind.valid() || !reDigest.MatchString(digest) {
		return fmt.Errorf("cas: no such object key %q %q", kind, digest)
	}
	return nil
}

// ErrNoObject is a Ref or Open of an object the store doesn't hold.
var ErrNoObject = errors.New("cas: no such object")

// Open is the path of kind's object digest, which the store holds: its row and its file or tree, of the kind's type.
func (s *Store) Open(kind Kind, digest string) (string, error) {
	if err := checkKey(kind, digest); err != nil {
		return "", err
	}
	var n int
	if err := s.DB.QueryRow(`SELECT count(*) FROM cas WHERE kind=? AND digest=?`, kind, digest).Scan(&n); err != nil {
		return "", err
	}
	p := s.Path(kind, digest)
	st, err := os.Lstat(p)
	if n == 0 || err != nil || st.IsDir() != (kind != File) || !st.IsDir() && !st.Mode().IsRegular() {
		return "", ErrNoObject
	}
	return p, nil
}

// Ref makes holder keep kind's object digest, in the caller's transaction q. It refuses an object the store doesn't
// hold.
func Ref(q Querier, kind Kind, digest, holder string) error {
	if err := checkKey(kind, digest); err != nil {
		return err
	}
	if !reHolder.MatchString(holder) {
		return fmt.Errorf("cas: bad holder %q", holder)
	}
	var n int
	if err := q.QueryRow(`SELECT count(*) FROM cas WHERE kind=? AND digest=?`, kind, digest).Scan(&n); err != nil {
		return err
	}
	if n == 0 {
		return ErrNoObject
	}
	_, err := q.Exec(`INSERT OR IGNORE INTO cas_refs(kind, digest, holder) VALUES(?,?,?)`, kind, digest, holder)
	return err
}

// Unref ends holder's keep of kind's object digest, in the caller's transaction q. The next Collect deletes an
// object no holder keeps.
func Unref(q Querier, kind Kind, digest, holder string) error {
	if err := checkKey(kind, digest); err != nil {
		return err
	}
	_, err := q.Exec(`DELETE FROM cas_refs WHERE kind=? AND digest=? AND holder=?`, kind, digest, holder)
	return err
}

// Querier is a *sql.Tx or a *sql.DB.
type Querier interface {
	Exec(query string, args ...any) (sql.Result, error)
	QueryRow(query string, args ...any) *sql.Row
}

// ErrNotRegular is an entry Put and TreeDigest refuse: anything but a regular file or a directory.
var ErrNotRegular = errors.New("cas: not a regular file or directory")

// canonical is a stored entry's mode: dirs 0555, files 0444, or 0555 if any execute bit is set.
func canonical(m fs.FileMode) fs.FileMode {
	if m.IsDir() || m&0o111 != 0 {
		return 0o555
	}
	return 0o444
}

// TreeDigest is the digest of the tree at root, a directory of regular files and directories only (§5.3): a
// streamed SHA-256 over each entry's JCS, {mode, path} for a directory and {mode, path, sha256, size} for a file, in
// walk order (depth first, names in byte order, the root no entry), with the canonical modes. So a staged copy, its
// stored object and a re-hash of it agree, and no listing is held in memory. size is its files' bytes.
func TreeDigest(root string) (digest string, size int64, err error) {
	return walkTree(root, nil)
}

// walkTree is TreeDigest, calling each on every entry (its path and mode) after hashing it when each is not nil.
func walkTree(root string, each func(p string, m fs.FileMode) error) (string, int64, error) {
	st, err := os.Lstat(root)
	if err != nil {
		return "", 0, err
	}
	if !st.IsDir() {
		return "", 0, fmt.Errorf("%w: %s", ErrNotRegular, root)
	}
	h := sha256.New()
	var size int64
	err = filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if p == root {
			return nil
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		m := info.Mode()
		if !m.IsDir() && !m.IsRegular() || linked(info) {
			return fmt.Errorf("%w: %s", ErrNotRegular, p)
		}
		rel, err := filepath.Rel(root, p)
		if err != nil {
			return err
		}
		if !utf8.ValidString(rel) { // json.Marshal would write U+FFFD, so two names would hash as one
			return fmt.Errorf("cas: %q: a name that is not UTF-8", rel)
		}
		e := map[string]any{"mode": int(canonical(m)), "path": filepath.ToSlash(rel)}
		if m.IsRegular() {
			sum, n, err := hashFile(p)
			if err != nil {
				return err
			}
			e["sha256"], e["size"] = sum, n
			size += n
		}
		b, err := json.Marshal(e)
		if err == nil {
			b, err = jcs.Canonical(b)
		}
		if err != nil {
			return fmt.Errorf("cas: %s: %v", p, err)
		}
		h.Write(b)
		if each != nil {
			return each(p, m)
		}
		return nil
	})
	if err != nil {
		return "", 0, err
	}
	return hex.EncodeToString(h.Sum(nil)), size, nil
}

// linked reports a file with a second name: a stored object must be the only name of its bytes, so no other path can
// change them after they are hashed.
func linked(info fs.FileInfo) bool {
	st, ok := info.Sys().(*syscall.Stat_t)
	return ok && !info.IsDir() && st.Nlink > 1
}

// hashFile is the SHA-256 and length of regular file p, which it also fsyncs.
func hashFile(p string) (string, int64, error) {
	f, err := os.Open(p)
	if err != nil {
		return "", 0, err
	}
	defer f.Close()
	h := sha256.New()
	n, err := io.Copy(h, f)
	if err == nil {
		err = f.Sync()
	}
	if err != nil {
		return "", 0, err
	}
	return hex.EncodeToString(h.Sum(nil)), n, nil
}

// seal gives the staged object at src its canonical modes and owner, fsyncs it, and returns its key's digest and its
// bytes: TreeDigest for a tree, the file's SHA-256 for a file.
func seal(kind Kind, src string) (string, int64, error) {
	st, err := os.Lstat(src)
	if err != nil {
		return "", 0, err
	}
	own := func(p string) error {
		if os.Geteuid() != 0 {
			return nil // a test's store: its user owns what it writes
		}
		return os.Lchown(p, 0, 0)
	}
	if kind == File {
		if !st.Mode().IsRegular() || linked(st) {
			return "", 0, fmt.Errorf("%w: %s", ErrNotRegular, src)
		}
		sum, n, err := hashFile(src)
		if err == nil {
			err = own(src)
		}
		if err == nil {
			err = os.Chmod(src, 0o444)
		}
		return sum, n, err
	}
	var dirs []string
	digest, size, err := walkTree(src, func(p string, m fs.FileMode) error {
		if err := own(p); err != nil {
			return err
		}
		if m.IsDir() {
			dirs = append(dirs, p)
			return nil
		}
		return os.Chmod(p, canonical(m))
	})
	if err != nil {
		return "", 0, err
	}
	// each dir synced and read-only once its entries are, deepest first; the root last, and read-only only once put
	// has renamed it (sealRoot): a dir moves to a new parent only while its own .. entry may be written
	for _, p := range append(dirs, src) {
		if err := own(p); err != nil {
			return "", 0, err
		}
	}
	for i := len(dirs) - 1; i >= 0; i-- {
		if err := gens.SyncDir(dirs[i]); err != nil {
			return "", 0, err
		}
		if err := os.Chmod(dirs[i], 0o555); err != nil {
			return "", 0, err
		}
	}
	return digest, size, gens.SyncDir(src)
}

// sealRoot gives a stored tree's root its canonical mode, once it is in place.
func sealRoot(kind Kind, p string) error {
	if kind == File {
		return nil
	}
	if err := os.Chmod(p, 0o555); err != nil {
		return err
	}
	return gens.SyncDir(p)
}

// testCrash stops Put at a named point as a power cut would, with nothing undone: tests only.
var testCrash func(point string) bool

// put stores the staged object src as kind's object, kept by holder, and takes its bytes off holder's reservation
// (they are stored now, not still to write). Its row commits before the rename, so a crash leaves a row whose object
// is missing, which the sweep drops, and never an object no row counts. An object stored already gets the new holder,
// and src goes.
func (s *Store) put(kind Kind, holder, src string) (string, error) {
	if !kind.valid() {
		return "", fmt.Errorf("cas: no kind %q", kind)
	}
	digest, size, err := seal(kind, src)
	if err != nil {
		return "", err
	}
	s.putMu.Lock()
	defer s.putMu.Unlock()
	dst := s.Path(kind, digest)
	tx, err := s.DB.Begin()
	if err != nil {
		return "", err
	}
	defer tx.Rollback()
	var n int
	if err := tx.QueryRow(`SELECT count(*) FROM cas WHERE kind=? AND digest=?`, kind, digest).Scan(&n); err != nil {
		return "", err
	}
	stored := false
	if n == 1 {
		_, err := os.Lstat(dst)
		stored = err == nil
	} else if _, err := tx.Exec(`INSERT INTO cas(kind, digest, size, created_at) VALUES(?,?,?,?)`, kind, digest, size, s.now().UnixMilli()); err != nil {
		return "", err
	}
	if _, err := tx.Exec(`INSERT OR IGNORE INTO cas_refs(kind, digest, holder) VALUES(?,?,?)`, kind, digest, holder); err != nil {
		return "", err
	}
	if _, err := tx.Exec(`UPDATE cas_reservations SET bytes = max(bytes - ?, 0) WHERE holder=?`, size, holder); err != nil {
		return "", err
	}
	if err := tx.Commit(); err != nil {
		return "", err
	}
	if stored {
		return digest, removeTree(src)
	}
	if testCrash != nil && testCrash("put.row") {
		return "", errors.New("cas: test crash after the row")
	}
	// no object at dst but a row (a crash after an earlier row) or none: anything there is an orphan
	if err := removeTree(dst); err != nil {
		return "", err
	}
	if err := os.Rename(src, dst); err != nil {
		return "", s.unput(kind, digest, holder, n == 0, err)
	}
	if err := sealRoot(kind, dst); err != nil {
		return "", err
	}
	return digest, gens.SyncDir(filepath.Dir(dst))
}

// unput undoes a put whose rename failed: holder's ref, and the row it inserted when no other holder came since.
func (s *Store) unput(kind Kind, digest, holder string, inserted bool, cause error) error {
	tx, err := s.DB.Begin()
	if err == nil {
		defer tx.Rollback()
		if _, err = tx.Exec(`DELETE FROM cas_refs WHERE kind=? AND digest=? AND holder=?`, kind, digest, holder); err == nil && inserted {
			_, err = tx.Exec(`DELETE FROM cas WHERE kind=? AND digest=? AND NOT EXISTS (SELECT 1 FROM cas_refs WHERE kind=? AND digest=?)`,
				kind, digest, kind, digest)
		}
		if err == nil {
			err = tx.Commit()
		}
	}
	return errors.Join(cause, err)
}

// removeTree deletes p, a file or a tree with read-only dirs, and nothing if p is missing. A download unit can have made
// the tree, of any depth.
func removeTree(p string) error {
	if os.Geteuid() != 0 { // a test's store: only root deletes from a 0555 dir
		filepath.WalkDir(p, func(q string, d fs.DirEntry, err error) error {
			if err == nil && d.IsDir() {
				os.Chmod(q, 0o700)
			}
			return nil
		})
	}
	return rmtree.Remove(p)
}

// inStage reports whether src is strictly inside staging dir stage.
func inStage(stage, src string) bool {
	rel, err := filepath.Rel(stage, src)
	return err == nil && rel != "." && !strings.HasPrefix(rel, "..")
}
