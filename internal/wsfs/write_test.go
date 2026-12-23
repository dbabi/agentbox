package wsfs

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"agentbox/internal/ops"
)

func hexsum(b string) string { h := sha256.Sum256([]byte(b)); return hex.EncodeToString(h[:]) }

// writePathSeeds are FuzzWritePath's seeds (#28), held as a table until #745's pull request 2 makes it a target:
// f.Add each, then f.Fuzz(func(t *testing.T, p string) { checkWritePath(t, p) }).
var writePathSeeds = []string{
	"/srv/web/index.html", "/srv/web/a/b/c.txt", "/srv/a0/x", "/srv/web/...", "/srv/web/.agentbox-x.tmp", "/srv/web/~!$%&'()*+,-.:;<=>?@[]^_`{|}",
	"/srv/web/../x", "/srv/web/./x", "/srv/web/x/..", "/srv/web/x/.", "/srv/web//x", "/srv/web/x/", "/srv/web", "/srv/web/", "/srv//x",
	"/srv/web/a b", "/srv/web/a\nb", "/srv/web/a\x00b", "/srv/web/a\tb", "/srv/web/\x7f", "/srv/web/é", "/srv/Web/x", "/srv/0web/x",
	"/srv/web-1/x", "srv/web/x", "/srv/web\\x", "//srv/web/x", "/srv/" + strings.Repeat("a", 32) + "/x", "/srv/" + strings.Repeat("a", 33) + "/x",
	"/srv/web/" + strings.Repeat("x", 255), "/srv/web/" + strings.Repeat("x", 256), "/srv/web/" + strings.Repeat("x/", 507) + "x",
	"/srv/web/" + strings.Repeat("x/", 507) + "xy", "", "/", "/srv",
}

var reApp = regexp.MustCompile(`^[a-z][a-z0-9]{0,31}$`)

// checkWritePath is FuzzWritePath's body: SplitWritePath takes exactly what the registry's path kind takes, and splits
// it into an app name and a rel that join back to it, each component 1 to 255 bytes of 0x21-0x7E but '/', none "."
// or "..".
func checkWritePath(t *testing.T, p string) {
	t.Helper()
	app, rel, err := SplitWritePath(p)
	if (err == nil) != ops.KindPath.Valid(p) {
		t.Fatalf("SplitWritePath(%q) = %v, but the path kind says %v", p, err, ops.KindPath.Valid(p))
	}
	if err != nil {
		if app != "" || rel != "" {
			t.Fatalf("SplitWritePath(%q) refused it but split it to %q %q", p, app, rel)
		}
		return
	}
	if "/srv/"+app+"/"+rel != p || !reApp.MatchString(app) || len(p) > 1024 {
		t.Fatalf("SplitWritePath(%q) = %q %q", p, app, rel)
	}
	for _, c := range strings.Split(rel, "/") {
		if c == "." || c == ".." || len(c) < 1 || len(c) > 255 || strings.ContainsFunc(c, func(r rune) bool { return r < 0x21 || r > 0x7e }) {
			t.Fatalf("SplitWritePath(%q): component %q", p, c)
		}
	}
}

func TestWritePathFuzzSeeds(t *testing.T) {
	for _, s := range writePathSeeds {
		checkWritePath(t, s)
	}
}

func TestSplitWritePath(t *testing.T) {
	for p, want := range map[string]string{"/srv/web/index.html": "web index.html", "/srv/a0/x/y/z": "a0 x/y/z", "/srv/web/...": "web ..."} {
		if app, rel, err := SplitWritePath(p); err != nil || app+" "+rel != want {
			t.Errorf("SplitWritePath(%q) = %q %q %v, want %q", p, app, rel, err, want)
		}
	}
	// the gate's INVALID_ARGS: NUL, LF, .., // and a space (the floor's schema refuses them first)
	for _, p := range []string{"/srv/web/a\x00b", "/srv/web/a\nb", "/srv/web/../x", "/srv/web//x", "/srv/web/a b", "/srv/web/" + strings.Repeat("x/", 508)} {
		if _, _, err := SplitWritePath(p); !errors.Is(err, fs.ErrInvalid) {
			t.Errorf("SplitWritePath(%q) = %v, want refused", p, err)
		}
	}
}

// both opens of a write's parent: openat2 with RESOLVE_NO_XDEV (Linux), and the walk one name at a time with a st_dev
// check that Linux falls back to when a seccomp filter answers openat2 with ENOSYS.
func byBoth(t *testing.T, f func(t *testing.T)) {
	t.Run("openat2", f)
	t.Run("names", func(t *testing.T) {
		old := openDirFn
		openDirFn = openDirNames
		defer func() { openDirFn = old }()
		f(t)
	})
}

// a store with a file, a dir, links out and in, a FIFO and a file of two links; out is outside it.
func store(t *testing.T) (root, out string) {
	t.Helper()
	root, out = t.TempDir(), t.TempDir()
	os.WriteFile(filepath.Join(out, "canary"), []byte("outside"), 0o600)
	os.MkdirAll(filepath.Join(root, "d/e"), 0o755)
	os.WriteFile(filepath.Join(root, "d/f"), []byte("old\n"), 0o644)
	os.WriteFile(filepath.Join(root, "top"), []byte("top"), 0o600)
	os.Symlink(out, filepath.Join(root, "lout"))
	os.Symlink(filepath.Join(out, "canary"), filepath.Join(root, "d/lfile"))
	os.Symlink("f", filepath.Join(root, "d/rel"))
	syscall.Mkfifo(filepath.Join(root, "d/fifo"), 0o644)
	os.WriteFile(filepath.Join(root, "d/two"), []byte("two"), 0o644)
	os.Link(filepath.Join(root, "d/two"), filepath.Join(root, "d/two2"))
	return root, out
}

// #28: OpenTarget opens a regular file of one link, and refuses, on the open fd, anything else a name can hold; a
// missing file is not a missing dir, and no open makes a dir or blocks on a FIFO.
func TestOpenTarget(t *testing.T) {
	byBoth(t, func(t *testing.T) {
		root, _ := store(t)
		for rel, want := range map[string]error{"d/f": nil, "top": nil, "d/none": fs.ErrNotExist, "none/x": ErrNoDir, "d/e/none/x": ErrNoDir,
			"d/lfile": ErrNotRegular, "d/rel": ErrNotRegular, "lout/canary": ErrNotRegular, "d/fifo": ErrNotRegular, "d/e": ErrNotRegular,
			"d/f/x": ErrNotRegular, "d/two": ErrLinked, "d/two2": ErrLinked} {
			done := make(chan error, 1)
			go func() {
				f, err := OpenTarget(root, rel)
				if err == nil {
					f.Close()
				}
				done <- err
			}()
			select {
			case err := <-done:
				if want == nil && err != nil || want != nil && !errors.Is(err, want) {
					t.Errorf("OpenTarget(%s) = %v, want %v", rel, err, want)
				}
			case <-time.After(5 * time.Second):
				t.Fatalf("OpenTarget(%s) blocked", rel)
			}
		}
		if _, err := os.Lstat(filepath.Join(root, "none")); !errors.Is(err, fs.ErrNotExist) {
			t.Errorf("a missing dir was made: %v", err)
		}
		for rel, want := range map[string]string{"d/f": hexsum("old\n"), "d/none": Absent} {
			if s, err := TargetSum(root, rel); s != want || err != nil {
				t.Errorf("TargetSum(%s) = %s, %v", rel, s, err)
			}
		}
		os.WriteFile(filepath.Join(root, "big"), make([]byte, MaxWrite+1), 0o644)
		if _, err := TargetSum(root, "big"); !errors.Is(err, ErrTooLarge) {
			t.Errorf("TargetSum(big) = %v", err)
		}
	})
}

// written is what a write left: rel's bytes and mode, and the names in its dir.
func written(t *testing.T, root, rel string) (string, fs.FileMode, []string) {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(root, rel))
	fi, _ := os.Lstat(filepath.Join(root, rel))
	ents, _ := os.ReadDir(filepath.Dir(filepath.Join(root, rel)))
	var names []string
	for _, e := range ents {
		names = append(names, e.Name())
	}
	if err != nil {
		return "", 0, names
	}
	return string(b), fi.Mode(), names
}

func me() (int, int) { return os.Getuid(), os.Getgid() }

// #28: a write re-reads the target, makes its temp beside it, records the temp's inode number before writing a
// byte, sets owner and mode on the temp's fd, renames it over the target and leaves no temp: the replaced mode less
// setuid, setgid and sticky, 0640 for a new file; RENAME_NOREPLACE for a new one.
func TestWriteFile(t *testing.T) {
	byBoth(t, func(t *testing.T) {
		root, _ := store(t)
		uid, gid := me()
		syscall.Chmod(filepath.Join(root, "d/f"), 0o6755) // setuid and setgid: the write drops both
		var made, wrote int
		h := Hooks{Made: func(ino uint64) error {
			made++
			var st syscall.Stat_t
			if err := syscall.Lstat(filepath.Join(root, "d", TempName("pnd_1")), &st); err != nil || st.Ino != ino || st.Size != 0 {
				t.Errorf("Made(%d): the temp is %+v, %v", ino, st, err)
			}
			return nil
		}, Written: func() {
			wrote++
			if b, err := os.ReadFile(filepath.Join(root, "d", TempName("pnd_1"))); string(b) != "new\n" || err != nil {
				t.Errorf("Written: the temp holds %q, %v", b, err)
			}
		}}
		if err := WriteFile(root, "d/f", "pnd_1", []byte("new\n"), hexsum("old\n"), uid, gid, h); err != nil || made != 1 || wrote != 1 {
			t.Fatalf("WriteFile = %v, made %d, wrote %d", err, made, wrote)
		}
		b, mode, names := written(t, root, "d/f")
		if b != "new\n" || mode != 0o755 || strings.Contains(strings.Join(names, " "), ".agentbox-") {
			t.Errorf("after the write: %q %v %q", b, mode, names)
		}
		// a creation: 0640, and the same bytes again would need a prev of the new file
		if err := WriteFile(root, "d/e/new", "pnd_2", []byte("x"), Absent, uid, gid, Hooks{}); err != nil {
			t.Fatal(err)
		}
		if b, mode, _ := written(t, root, "d/e/new"); b != "x" || mode != 0o640 {
			t.Errorf("a creation: %q %v", b, mode)
		}
		for _, c := range []struct {
			rel, prev string
			want      error
		}{{"d/e/new", Absent, ErrChanged}, {"d/f", hexsum("old\n"), ErrChanged}, {"d/gone", hexsum("x"), ErrChanged},
			{"d/two", hexsum("two"), ErrLinked}, {"d/lfile", hexsum("outside"), ErrNotRegular}, {"d/fifo", Absent, ErrNotRegular},
			{"lout/canary", hexsum("outside"), ErrNotRegular}, {"none/x", Absent, ErrNoDir}} {
			if err := WriteFile(root, c.rel, "pnd_3", []byte("evil"), c.prev, uid, gid, Hooks{}); !errors.Is(err, c.want) {
				t.Errorf("WriteFile(%s) = %v, want %v", c.rel, err, c.want)
			}
		}
		if err := WriteFile(root, "d/f", "pnd_4", make([]byte, MaxWrite+1), hexsum("new\n"), uid, gid, Hooks{}); !errors.Is(err, ErrTooLarge) {
			t.Errorf("content over the cap: %v", err)
		}
		_, _, names = written(t, root, "d/f")
		if strings.Contains(strings.Join(names, " "), ".agentbox-") {
			t.Errorf("a refused write left a temp: %q", names)
		}
	})
}

// #28: a name planted at the temp's fails the write, which unlinks nothing; a Made that fails ends it with the temp
// gone; a temp swapped for another file before a failure stays; a target swapped for a link after the temp is written
// is replaced as a name, never written through; a new file's name taken before the rename fails RENAME_NOREPLACE. A temp
// taken away before the rename fails the write with the target as it was, never as ErrUnsynced: only a dir's failed fsync,
// after the rename, is that.
func TestWriteFileRaces(t *testing.T) {
	byBoth(t, func(t *testing.T) {
		root, out := store(t)
		uid, gid := me()
		tmp := filepath.Join(root, "d", TempName("pnd_5"))
		os.WriteFile(tmp, []byte("planted"), 0o600)
		if err := WriteFile(root, "d/f", "pnd_5", []byte("new"), hexsum("old\n"), uid, gid, Hooks{}); !errors.Is(err, ErrTempTaken) {
			t.Errorf("a planted temp: %v", err)
		}
		if b, _ := os.ReadFile(tmp); string(b) != "planted" {
			t.Errorf("the planted temp holds %q", b)
		}
		os.Remove(tmp)
		boom := errors.New("no record")
		if err := WriteFile(root, "d/f", "pnd_5", []byte("new"), hexsum("old\n"), uid, gid, Hooks{Made: func(uint64) error { return boom }}); !errors.Is(err, boom) {
			t.Errorf("Made fails: %v", err)
		}
		if _, err := os.Lstat(tmp); !errors.Is(err, fs.ErrNotExist) {
			t.Errorf("the temp stayed after Made failed: %v", err)
		}
		// the temp swapped for a file of the racer's before a failure: the racer's stays
		swap := Hooks{Made: func(uint64) error {
			// made while the temp holds its inode, then renamed over it: after a remove, tmpfs and ext4 can give a
			// new file the temp's own inode number
			os.WriteFile(tmp+".racer", []byte("racer"), 0o600)
			return errors.Join(boom, os.Rename(tmp+".racer", tmp))
		}}
		if err := WriteFile(root, "d/f", "pnd_5", []byte("new"), hexsum("old\n"), uid, gid, swap); !errors.Is(err, boom) {
			t.Errorf("a swapped temp: %v", err)
		}
		if b, _ := os.ReadFile(tmp); string(b) != "racer" {
			t.Errorf("the racer's file under the temp name holds %q", b)
		}
		os.Remove(tmp)
		// the target becomes a link to the canary once the temp is written: the rename replaces the link itself
		link := Hooks{Written: func() {
			os.Remove(filepath.Join(root, "d/f"))
			os.Symlink(filepath.Join(out, "canary"), filepath.Join(root, "d/f"))
		}}
		if err := WriteFile(root, "d/f", "pnd_6", []byte("new"), hexsum("old\n"), uid, gid, link); err != nil {
			t.Fatal(err)
		}
		if b, _ := os.ReadFile(filepath.Join(out, "canary")); string(b) != "outside" {
			t.Errorf("the canary holds %q", b)
		}
		if b, mode, _ := written(t, root, "d/f"); b != "new" || !mode.IsRegular() {
			t.Errorf("d/f is %q %v", b, mode)
		}
		// a new file's name taken once the temp is written: RENAME_NOREPLACE, the taker's file kept, no temp left
		take := Hooks{Written: func() { os.WriteFile(filepath.Join(root, "d/taken"), []byte("first"), 0o600) }}
		if err := WriteFile(root, "d/taken", "pnd_7", []byte("second"), Absent, uid, gid, take); !errors.Is(err, syscall.EEXIST) {
			t.Errorf("a taken new name: %v", err)
		}
		if b, _, names := written(t, root, "d/taken"); b != "first" || strings.Contains(strings.Join(names, " "), ".agentbox-") {
			t.Errorf("d/taken is %q, names %q", b, names)
		}
		// the temp unlinked once it is written: the rename finds none, and the target is as it was
		away := Hooks{Written: func() { os.Remove(filepath.Join(root, "d", TempName("pnd_9"))) }}
		if err := WriteFile(root, "d/f", "pnd_9", []byte("newer"), hexsum("new"), uid, gid, away); !errors.Is(err, fs.ErrNotExist) || errors.Is(err, ErrUnsynced) {
			t.Errorf("a temp taken away: %v", err)
		}
		if b, _, _ := written(t, root, "d/f"); b != "new" {
			t.Errorf("after a temp taken away, d/f is %q", b)
		}
		// the dir's fsync fails: the file is replaced, and the caller learns that a power cut may undo it
		fsyncDir = func(int) error { return syscall.EIO }
		err := WriteFile(root, "d/f", "pnd_10", []byte("renamed"), hexsum("new"), uid, gid, Hooks{})
		fsyncDir = unix.Fsync
		if b, _, names := written(t, root, "d/f"); !errors.Is(err, ErrUnsynced) || b != "renamed" || strings.Contains(strings.Join(names, " "), ".agentbox-") {
			t.Errorf("a failed fsync of the dir: %v, d/f is %q, names %q", err, b, names)
		}
		// the target swapped for a dir once the temp is written: a rename replaces no dir (EISDIR), so the file
		// changed and nothing was written, and the temp goes
		dir := Hooks{Written: func() {
			os.Remove(filepath.Join(root, "d/f"))
			os.Mkdir(filepath.Join(root, "d/f"), 0o755)
		}}
		if err := WriteFile(root, "d/f", "pnd_8", []byte("newer"), hexsum("renamed"), uid, gid, dir); !errors.Is(err, ErrChanged) {
			t.Errorf("a target swapped for a dir: %v", err)
		}
		if fi, err := os.Lstat(filepath.Join(root, "d/f")); err != nil || !fi.IsDir() {
			t.Errorf("d/f is %v, %v", fi, err)
		}
		if _, _, names := written(t, root, "d/taken"); strings.Contains(strings.Join(names, " "), ".agentbox-") {
			t.Errorf("a temp stayed: %q", names)
		}
	})
}

// #28: RemoveTemp unlinks a write's temp only while the name holds the file the write made, by its inode alone: a
// store's device number can change at the boot after a power cut. With none left it syncs the dir, whose rename a dead
// rootd may not have synced, and a failed sync is its error. A path that no longer leads to its dir, gone or a link now,
// has no temp: an error there would keep recovery from ever settling the write.
func TestRemoveTemp(t *testing.T) {
	root, _ := store(t)
	tmp := filepath.Join(root, "d", TempName("pnd_8"))
	os.WriteFile(tmp, []byte("mine"), 0o600)
	var st syscall.Stat_t
	syscall.Lstat(tmp, &st)
	if ok, err := RemoveTemp(root, "d/f", "pnd_8", st.Ino+1); ok || err != nil {
		t.Errorf("another inode: %v %v", ok, err)
	}
	if _, err := os.Lstat(tmp); err != nil {
		t.Fatalf("a temp of another inode went: %v", err)
	}
	if ok, err := RemoveTemp(root, "d/f", "pnd_8", st.Ino); !ok || err != nil {
		t.Errorf("its own: %v %v", ok, err)
	}
	if ok, err := RemoveTemp(root, "d/f", "pnd_8", st.Ino); ok || err != nil {
		t.Errorf("none left: %v %v", ok, err)
	}
	fsyncDir = func(int) error { return syscall.EIO }
	ok, err := RemoveTemp(root, "d/f", "pnd_8", st.Ino)
	fsyncDir = unix.Fsync
	if ok || !errors.Is(err, syscall.EIO) {
		t.Errorf("none left, and the dir's sync fails: %v %v", ok, err)
	}
	for _, rel := range []string{"gone/f", "lout/f", "top/f"} { // no dir, a link and a file
		if ok, err := RemoveTemp(root, rel, "pnd_8", 0); ok || err != nil {
			t.Errorf("%s: %v %v", rel, ok, err)
		}
	}
}

// #28: the walk one name at a time refuses a dir on another device, as RESOLVE_NO_XDEV does, and so does the open of
// any write's parent on its fd, which a nested subvolume would pass in openat2 (/dev stands in for one); a target on
// another device than the root's is refused on its fd.
func TestWriteOtherDevice(t *testing.T) {
	root, _ := store(t)
	fd, err := syscall.Open(root, syscall.O_RDONLY|syscall.O_DIRECTORY, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer syscall.Close(fd)
	var st syscall.Stat_t
	syscall.Fstat(fd, &st)
	if d, err := openDirNames(fd, "d/e", uint64(st.Dev)); err != nil {
		t.Fatalf("on the root's device: %v", err)
	} else {
		syscall.Close(d)
	}
	if d, err := openDirNames(fd, "d/e", uint64(st.Dev)+1); !errors.Is(err, syscall.EXDEV) {
		t.Errorf("on another device: %d, %v", d, err)
	}
	var dev syscall.Stat_t
	if err := syscall.Stat("/dev", &dev); err != nil || dev.Dev == st.Dev {
		t.Fatalf("/dev is no other device: %v", err)
	}
	old := openDirFn
	openDirFn = func(int, string, uint64) (int, error) {
		return syscall.Open("/dev", syscall.O_RDONLY|syscall.O_DIRECTORY, 0)
	}
	if p, err := openParent(root, "d/f"); !errors.Is(err, ErrNotRegular) {
		t.Errorf("a parent on another device: %v", err)
		if err == nil {
			p.close()
		}
	}
	openDirFn = old
	p, err := openParent(root, "d/f")
	if err != nil {
		t.Fatal(err)
	}
	defer p.close()
	p.dev++
	if f, err := p.target(); !errors.Is(err, ErrNotRegular) {
		t.Errorf("a target on another device: %v", err)
		if f != nil {
			f.Close()
		}
	}
}

// #28: a missing root is an error of its own, never a missing target, which a write would read as a file to create.
func TestWriteNoRoot(t *testing.T) {
	root := filepath.Join(t.TempDir(), "gone")
	if _, err := OpenTarget(root, "x"); err == nil || errors.Is(err, fs.ErrNotExist) || errors.Is(err, ErrNoDir) {
		t.Errorf("OpenTarget on a missing root: %v", err)
	}
	if s, err := TargetSum(root, "x"); err == nil || s == Absent {
		t.Errorf("TargetSum on a missing root: %q, %v", s, err)
	}
	if err := WriteFile(root, "x", "pnd_9", []byte("x"), Absent, os.Getuid(), os.Getgid(), Hooks{}); err == nil {
		t.Error("WriteFile on a missing root wrote")
	}
}

// #28: a read of the target holds only while its name holds the file read, of one link and unchanged. The canary race:
// the name is a second name of a canary at the open, then the app renames another file over it, so the open fd's file,
// the canary, has one link by its fstat. A second name added after the fstat is caught the same way, and so is one that
// is gone again by the name's check, or new bytes, by the file's ctime. Each is ErrChanged, and the canary's bytes reach
// no caller.
func TestReadTargetRaces(t *testing.T) {
	byBoth(t, func(t *testing.T) {
		root, _ := store(t)
		canary, f := filepath.Join(root, "d", ".canary"), filepath.Join(root, "d", "f")
		defer func() { raceHook = nil }()
		os.WriteFile(canary, []byte("canary"), 0o600)
		os.Remove(f)
		if err := os.Link(canary, f); err != nil {
			t.Fatal(err)
		}
		raceHook = func(step string) {
			if step == "opened" {
				os.WriteFile(f+".racer", []byte("racer"), 0o600)
				os.Rename(f+".racer", f)
			}
		}
		if b, err := ReadTarget(root, "d/f"); !errors.Is(err, ErrChanged) || b != nil {
			t.Errorf("the canary's second name renamed over at the open: %q, %v", b, err)
		}
		os.Remove(f)
		os.Link(canary, f)
		if s, err := TargetSum(root, "d/f"); !errors.Is(err, ErrChanged) || s == hexsum("canary") {
			t.Errorf("TargetSum with the canary's second name renamed over: %q, %v", s, err)
		}
		raceHook = func(step string) {
			if step == "read" {
				os.Link(f, f+".second")
			}
		}
		os.Remove(f + ".second")
		if b, err := ReadTarget(root, "d/f"); !errors.Is(err, ErrChanged) || b != nil {
			t.Errorf("a second name added after the fstat: %q, %v", b, err)
		}
		os.Remove(f + ".second")
		for name, change := range map[string]func(){
			"a second name added and removed": func() { os.Link(f, f+".second"); os.Remove(f + ".second") },
			"the same bytes written again":    func() { os.WriteFile(f, []byte("racer"), 0o600) }} {
			raceHook = func(step string) {
				if step == "read" {
					change()
				}
			}
			if b, err := ReadTarget(root, "d/f"); !errors.Is(err, ErrChanged) || b != nil {
				t.Errorf("%s after the fstat: %q, %v", name, b, err)
			}
		}
		raceHook = nil
		if b, err := ReadTarget(root, "d/f"); err != nil || string(b) != "racer" {
			t.Errorf("the file at rest: %q, %v", b, err)
		}
		if _, err := ReadTarget(root, "d/none"); !errors.Is(err, fs.ErrNotExist) {
			t.Errorf("no file: %v", err)
		}
	})
}
