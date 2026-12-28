package rootd

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime/debug"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"agentbox/internal/depdiff"
	"agentbox/internal/depreport"
	"agentbox/internal/rootd/accounts"
	"agentbox/internal/rootd/quota"
	"agentbox/internal/treediff"
	"agentbox/internal/wsfs"
)

// onBtrfs is a workspace on a real btrfs, and what takes a read-only snapshot of it. CI runs the tests that need them as root,
// with TMPDIR on an image of its own (.github/workflows/ci.yml). They skip elsewhere.
func onBtrfs(t *testing.T) (ws string, snapshot func() string) {
	t.Helper()
	dir := t.TempDir()
	var on unix.Statfs_t
	must(t, unix.Statfs(dir, &on))
	if os.Getuid() != 0 || on.Type != unix.BTRFS_SUPER_MAGIC {
		t.Skip("needs root, and a btrfs at TMPDIR")
	}
	n := 0
	subvolume := func(args ...string) string {
		t.Helper()
		n++
		p := filepath.Join(dir, strconv.Itoa(n))
		if _, err := quota.Run("btrfs", append(append([]string{"subvolume"}, args...), p)...); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { quota.Run("btrfs", "subvolume", "delete", p) })
		return p
	}
	ws = subvolume("create")
	return ws, func() string { return subvolume("snapshot", "-r", ws) }
}

// #165: the review of two real snapshots names each path that changed, and what of it did, and nothing else: beside each a there
// is a b of the same kind that nobody touched. A real snapshot keeps the inode and the ctime of both.
func TestReviewTable(t *testing.T) {
	ws, snapshot := onBtrfs(t)
	file := func(p string) error { return os.WriteFile(p, []byte("one\n"), 0o644) }
	dir := func(p string) error { return os.Mkdir(p, 0o755) }
	full := func(p string) error { return errors.Join(dir(p), file(p+"/f")) }
	node := func(kind uint32) func(string) error {
		return func(p string) error { return unix.Mknod(p, kind|0o644, int(unix.Mkdev(1, 3))) }
	}
	attr := func(p, name, value string) error { return unix.Setxattr(p, name, []byte(value), 0) }
	attrs := func(make func(string) error) func(string) error {
		return func(p string) error {
			return errors.Join(make(p), attr(p, "user.gone", "x"), attr(p, "user.was", "one"))
		}
	}
	moveAttrs := func(p string) error {
		return errors.Join(attr(p, "user.new", "y"), attr(p, "user.was", "two"), unix.Removexattr(p, "user.gone"))
	}
	const (
		wrote    = "    @@ -0,0 +1,1 @@\n    +one\n"
		rewrote  = "    @@ -1,1 +1,1 @@\n    -one\n    +two\n"
		gotAttrs = "    attribute, new: user.new\n        1 byte: y\n    attribute, changed: user.was\n        3 bytes: two\n    attribute, gone: user.gone\n"
		none     = "\xff\xff\xff\xff"
		// version 2, then each entry's kind, rights and id: the owner rw, user 1000 r, the group r, the mask r, others r
		acl      = "\x02\x00\x00\x00" + "\x01\x00\x06\x00" + none + "\x02\x00\x04\x00\xe8\x03\x00\x00" + "\x04\x00\x04\x00" + none + "\x10\x00\x04\x00" + none + "\x20\x00\x04\x00" + none
		aclShown = `44 bytes: \u{0002}\u{0000}\u{0000}\u{0000}\u{0001}\u{0000}\u{0006}\u{0000}\u{00FF}\u{00FF}\u{00FF}\u{00FF}\u{0002}\u{0000}\u{0004}\u{0000}\u{00E8}\u{0003}\u{0000}\u{0000}` +
			`\u{0004}\u{0000}\u{0004}\u{0000}\u{00FF}\u{00FF}\u{00FF}\u{00FF}\u{0010}\u{0000}\u{0004}\u{0000}\u{00FF}\u{00FF}\u{00FF}\u{00FF} \u{0000}\u{0004}\u{0000}\u{00FF}\u{00FF}\u{00FF}\u{00FF}` + "\n"
		netBind      = "\x01\x00\x00\x02\x00\x04\x00\x00" + "\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00" // cap_net_bind_service=ep
		netBindShown = `20 bytes: \u{0001}\u{0000}\u{0000}\u{0002}\u{0000}\u{0004}\u{0000}\u{0000}\u{0000}\u{0000}\u{0000}\u{0000}\u{0000}\u{0000}\u{0000}\u{0000}\u{0000}\u{0000}\u{0000}\u{0000}` + "\n"
	)
	rows := []struct {
		name   string // of the row's directory, in path order
		make   func(p string) error
		change func(in string) error // in ends in a slash
		want   string
	}{
		{"acl", file, func(in string) error { return attr(in+"a", "system.posix_acl_access", acl) },
			"change attributes, same bytes: acl/a\n    attribute, new: system.posix_acl_access\n        " + aclShown},
		{"acl-dir", dir, func(in string) error { return attr(in+"a", "system.posix_acl_default", acl) },
			"change directory, attributes: acl-dir/a/\n    attribute, new: system.posix_acl_default\n        " + aclShown},
		{"attributes", attrs(file), func(in string) error { return moveAttrs(in + "a") }, "change attributes, same bytes: attributes/a\n" + gotAttrs},
		{"attributes-dir", attrs(dir), func(in string) error { return moveAttrs(in + "a") }, "change directory, attributes: attributes-dir/a/\n" + gotAttrs},
		{"capability", file, func(in string) error { return attr(in+"a", "security.capability", netBind) },
			"change attributes, same bytes: capability/a\n    attribute, new: security.capability\n        " + netBindShown},
		{"device", node(unix.S_IFCHR), func(in string) error { return errors.Join(os.Chmod(in+"a", 0o644), node(unix.S_IFCHR)(in+"c")) },
			"change device: device/a\nadd device, mode 0644: device/c\n"},
		{"dir-to-file", full, func(in string) error { return errors.Join(os.RemoveAll(in+"a"), file(in+"a")) },
			"delete: dir-to-file/a/\ndelete: dir-to-file/a/f\nadd mode 0644, 4 bytes: dir-to-file/a\n" + wrote},
		{"empty", file, func(in string) error { return os.WriteFile(in+"c", nil, 0o644) }, "add mode 0644, 0 bytes: empty/c\n"},
		{"empty-dir", dir, func(in string) error { return dir(in + "c") }, "add directory, mode 0755: empty-dir/c/\n"},
		{"fifo", node(unix.S_IFIFO), func(in string) error { return errors.Join(os.Chmod(in+"a", 0o644), node(unix.S_IFIFO)(in+"c")) },
			"change FIFO: fifo/a\nadd FIFO, mode 0644: fifo/c\n"},
		{"file-to-dir", file, func(in string) error { return errors.Join(os.Remove(in+"a"), full(in+"a")) },
			"delete: file-to-dir/a\nadd directory, mode 0755: file-to-dir/a/\nadd mode 0644, 4 bytes: file-to-dir/a/f\n" + wrote},
		{"hard-link", file, func(in string) error { return os.Link(in+"a", in+"c") }, "add mode 0644, 4 bytes: hard-link/c\n" + wrote},
		{"link", func(p string) error { return os.Symlink("one", p) }, func(in string) error { return errors.Join(os.Remove(in+"a"), os.Symlink("two", in+"a")) },
			"change link: link/a\n    to: two\n    was to: one\n"},
		{"mode", file, func(in string) error { return os.Chmod(in+"a", 0o755) }, "change mode 0755, was 0644, same bytes: mode/a\n"},
		{"owner", file, func(in string) error { return os.Chown(in+"a", 1000, 1001) }, "change owner 1000:1001, was 0:0, same bytes: owner/a\n"},
		{"rename-over", file, func(in string) error {
			return errors.Join(os.WriteFile(in+"new", []byte("two\n"), 0o644), os.Rename(in+"new", in+"a"))
		}, "change: rename-over/a\n" + rewrote},
		{"renamed-dir", full, func(in string) error { return os.Rename(in+"a", in+"c") },
			"delete: renamed-dir/a/\ndelete: renamed-dir/a/f\nadd directory, mode 0755: renamed-dir/c/\nadd mode 0644, 4 bytes: renamed-dir/c/f\n" + wrote},
		{"rewrite", file, func(in string) error { // of the same size, and the mtime as it was
			was, err := os.Stat(in + "a")
			return errors.Join(err, os.WriteFile(in+"a", []byte("two\n"), 0o644), os.Chtimes(in+"a", was.ModTime(), was.ModTime()))
		}, "change: rewrite/a\n" + rewrote},
		{"setgid", dir, func(in string) error { return os.Chmod(in+"a", 0o755|fs.ModeSetgid) }, "change directory, mode 2755, was 0755: setgid/a/\n"},
		{"setuid", file, func(in string) error { return os.Chmod(in+"a", 0o755|fs.ModeSetuid) }, "change mode 4755, was 0644, same bytes: setuid/a\n"},
		{"socket", node(unix.S_IFSOCK), func(in string) error { return errors.Join(os.Chmod(in+"a", 0o644), node(unix.S_IFSOCK)(in+"c")) },
			"change socket: socket/a\nadd socket, mode 0644: socket/c\n"},
		{"sticky", dir, func(in string) error { return os.Chmod(in+"a", 0o755|fs.ModeSticky) }, "change directory, mode 1755, was 0755: sticky/a/\n"},
	}
	want := "== files ==\n"
	for _, r := range rows {
		in := filepath.Join(ws, r.name)
		if err := errors.Join(dir(in), r.make(in+"/a"), r.make(in+"/b")); err != nil {
			t.Fatalf("%s: %v", r.name, err)
		}
		want += r.want
	}
	base := snapshot()
	for _, r := range rows {
		if err := r.change(filepath.Join(ws, r.name) + "/"); err != nil {
			t.Fatalf("%s: %v", r.name, err)
		}
	}
	snap := snapshot()
	p, page, err := reviewOf(t, reviewLimit(t), base, snap)
	if err != nil || page != want {
		t.Errorf("the page: %v\n%s\nwant:\n%s", err, page, want)
	}
	digest, err := treeDigest(snap)
	if err != nil || p == nil || p.digest != digest || p.notShown != 0 {
		t.Errorf("%+v, want the tree digest %s, %v", p, digest, err)
	}
	if p, page, err := reviewOf(t, reviewLimit(t), snap, snapshot()); err != nil || page != "" || p.digest != digest {
		t.Errorf("a snapshot more, without a change: %v\n%s", err, page)
	}
	putIn(t, ws, "CLAUDE.md", "be brief\n")
	base = snapshot()
	must(t, os.Link(filepath.Join(ws, "CLAUDE.md"), filepath.Join(ws, "notes.md")))
	if _, page, err := reviewOf(t, reviewLimit(t), base, snapshot()); err != nil || !strings.Contains(page, "\nchange 2 hard links, was 1, same bytes: CLAUDE.md\n") {
		t.Errorf("a second name for a control path: %v\n%s", err, page)
	}
}

// measured runs read, and gives its time and the most memory that the process had meanwhile, in KiB.
func measured(t *testing.T, read func()) (took time.Duration, kib int) {
	t.Helper()
	os.WriteFile("/proc/sys/vm/drop_caches", []byte("3"), 0) // so it reads from the disk, where the test may do this
	debug.FreeOSMemory()
	must(t, os.WriteFile("/proc/self/clear_refs", []byte("5"), 0)) // the peak of the memory starts again
	start := time.Now()
	read()
	took = time.Since(start)
	status, err := os.ReadFile("/proc/self/status")
	must(t, err)
	_, peak, _ := strings.Cut(string(status), "\nVmHWM:")
	kib, err = strconv.Atoi(strings.TrimSpace(peak[:strings.Index(peak, "kB")]))
	must(t, err)
	return took, kib
}

// realSnapshots takes a review's snapshot with btrfs, in no qgroup: the test's image has none.
type realSnapshots struct{ Btrfs }

func (realSnapshots) Snapshot(src, dst, _ string, _ bool) error {
	_, err := quota.Run("btrfs", "subvolume", "snapshot", "-r", src, dst)
	return err
}

func (realSnapshots) Delete(p string) error { return btrfsCmd{}.Delete(p) }

// depcheckApart is depcheckHere in a process of its own, as on a box: so what that one takes isn't rootd's. It stays below the limits of
// its unit.
func depcheckApart(t *testing.T) func(context.Context, accounts.Agent, string, string, string) ([]byte, string) {
	empty := t.TempDir()
	return func(ctx context.Context, _ accounts.Agent, _, base, snapshot string) ([]byte, string) {
		cmd, out := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestReviewBounds$"), &capped{max: depreport.MaxReport}
		cmd.Env = append(os.Environ(), "DEPCHECK_BASE="+cmp.Or(base, empty), "DEPCHECK_SNAPSHOT="+snapshot)
		cmd.Stdout, cmd.Stderr = out, os.Stderr
		start := time.Now()
		err := cmd.Run()
		took, kib := time.Since(start), cmd.ProcessState.SysUsage().(*syscall.Rusage).Maxrss
		t.Logf("its check: %v, and %d MiB at most; %d bytes, over the limit: %v", took, kib>>10, len(out.b), out.over)
		if err != nil && !out.over || kib >= 1536<<10 || took >= depTime {
			t.Errorf("its check: %v, %v, %d KiB", err, took, kib)
		}
		if out.over {
			return nil, "size"
		}
		return out.b, ""
	}
}

// #165: a review of a million files, 100,000 of them refs, ends within its time and 512 MiB, and shows the one that changed, which
// is the last that it comes to. One of an install of 950,000 files, beside 50,000 of the project's, ends in a clear that waits for
// a signature (#955), also if depcheck's report of them is as large as rootd takes it, or larger (#35). It gets 768 MiB, because rootd
// has a list of them then. If all are the project's, it ends for their number. A hole of 8 TiB isn't read, whatever file it is. More
// than 1 MiB of attributes on one file or directory ends the review, which names it.
func TestReviewBounds(t *testing.T) {
	if snapshot := os.Getenv("DEPCHECK_SNAPSHOT"); snapshot != "" { // depcheckApart's process
		r, err := depdiff.Report(os.Getenv("DEPCHECK_BASE"), snapshot, "")
		must(t, err)
		b, err := json.Marshal(r)
		must(t, err)
		os.Stdout.Write(b)
		os.Exit(0)
	}
	ws, snapshot := onBtrfs(t)
	gitIn(t, ws, "init", "-q", "-b", "main", "app")
	var wg sync.WaitGroup
	dirs := make(chan int)
	for range 8 {
		wg.Go(func() {
			for i := range dirs {
				dir := filepath.Join(ws, fmt.Sprintf("src/%03d", i))
				if i < 100 {
					dir = filepath.Join(ws, fmt.Sprintf("app/.git/refs/heads/%03d", i))
				}
				err := os.MkdirAll(dir, 0o755)
				for f := 0; f < 1000 && err == nil; f++ {
					err = os.WriteFile(fmt.Sprintf("%s/%03d", dir, f), fmt.Appendf(nil, "%040x\n", 1000*i+f+1), 0o644)
				}
				if err != nil {
					t.Error(err)
				}
			}
		})
	}
	for i := range 1000 {
		dirs <- i
	}
	close(dirs)
	wg.Wait()
	putIn(t, ws, "zz/last.txt", "one\n")
	base := snapshot()
	putIn(t, ws, "zz/last.txt", "two\n")
	snap := snapshot()

	in := func(d time.Duration) *wsfs.Limit {
		ctx, cancel := context.WithTimeout(t.Context(), d)
		t.Cleanup(cancel)
		return &wsfs.Limit{Ctx: ctx, Entries: wsfs.MaxEntries, Lines: wsfs.MaxLines}
	}
	var page string
	var err error
	took, kib := measured(t, func() { _, page, err = reviewOf(t, in(reviewTime), base, snap) })
	t.Logf("a million files: %v, and %d MiB at most", took, kib>>10)
	if want := "== files ==\nchange: zz/last.txt\n    @@ -1,1 +1,1 @@\n    -one\n    +two\n"; err != nil || page != want || kib >= 512<<10 {
		t.Errorf("a million files: %v, %d KiB\n%s", err, kib, page)
	}

	installed(t, ws)

	ws, snapshot = onBtrfs(t)
	gitIn(t, ws, "init", "-q", "-b", "main", "app")
	putIn(t, ws, "app/.git/packed-refs", "# pack-refs with: peeled fully-peeled sorted \n"+strings.Repeat("1", 40)+" refs/heads/main\n")
	base = snapshot()
	for _, f := range []string{"CLAUDE.md", "app/.git/packed-refs", "big.bin"} {
		h, err := os.Create(filepath.Join(ws, f))
		must(t, err)
		must(t, h.Truncate(8<<40), h.Close())
	}
	p, page, err := reviewOf(t, in(time.Minute), base, snapshot())
	if err != nil {
		t.Fatal(err)
	}
	if want := `== content not shown: 3 high-risk items ==
add mode 0644, 8796093022208 bytes: CLAUDE.md
change 8796093022208 bytes, was 103 bytes: app/.git/packed-refs
add mode 0644, 8796093022208 bytes: big.bin
== changed control paths: 1 ==
add mode 0644, 8796093022208 bytes, content not shown: CLAUDE.md
digest: ` + p.controlDigest + `
== git: 1 ref moved, 0 new objects; their content is not shown here ==
git dir: app/.git/
    is over 16 MiB, so it counts as moved: packed-refs
== files ==
change 8796093022208 bytes, was 103 bytes, content not shown: app/.git/packed-refs
add mode 0644, 8796093022208 bytes, content not shown: big.bin
`; page != want || p.notShown != 3 || p.moves != 1 {
		t.Errorf("holes of 8 TiB:\n%s\nwant:\n%s", page, want)
	}

	for _, rel := range []string{"file", "dir"} {
		ws, snapshot = onBtrfs(t)
		p := filepath.Join(ws, rel)
		if rel == "dir" {
			must(t, os.Mkdir(p, 0o755))
		} else {
			putIn(t, ws, rel, "")
		}
		for i := range 65 {
			must(t, unix.Setxattr(p, fmt.Sprintf("user.%02d", i), make([]byte, 16000), 0))
		}
		if _, _, err := reviewOf(t, in(time.Minute), "", snapshot()); err != nil {
			t.Errorf("a %s with 1,040,455 bytes of attributes: %v", rel, err)
		}
		must(t, unix.Setxattr(p, "user.65", make([]byte, 16000), 0))
		var te *wsfs.TreeError
		if _, _, err := reviewOf(t, in(time.Minute), "", snapshot()); !errors.As(err, &te) || te.Path != rel {
			t.Errorf("a %s with more than 1 MiB of attributes: %v", rel, err)
		}
	}
}

// installed makes the million files at ws those of an install and of a project, and reviews them against the empty tree.
func installed(t *testing.T, ws string) {
	must(t, os.Rename(ws+"/src", ws+"/node_modules"), os.Mkdir(ws+"/src", 0o755))
	for i := range 100 { // the refs
		to := "node_modules"
		if i < 50 {
			to = "src"
		}
		must(t, os.Rename(fmt.Sprintf("%s/app/.git/refs/heads/%03d", ws, i), fmt.Sprintf("%s/%s/%03d", ws, to, i)))
	}
	must(t, os.RemoveAll(ws+"/app"), os.RemoveAll(ws+"/zz"))

	was := treediff.Stamp
	r := newReviewRig(t)
	treediff.Stamp = was // the rig's reads each file once more
	snaps := ws + ".snapshots"
	r.s.tasks.cfg.Accounts, r.s.tasks.cfg.Btrfs, r.s.depcheck = dirAccounts{ws, snaps}, realSnapshots{}, depcheckApart(t)
	t.Cleanup(func() {
		left, _ := filepath.Glob(snaps + "/*")
		for _, p := range left {
			realSnapshots{}.Delete(p)
		}
	})
	for _, c := range []struct {
		dir, page string // of the page, how the part of the packages starts
		fold      string // what the line of a package stands for beside its files
		mismatch  int64
	}{
		{"node_modules", `== dependency packages: 951, all high-risk ==\nreport \w{64}\ncheck failed: size\nanomaly \(check failed\): depcheck\n1000 added`, " and 1 directory", 1}, // the paths alone are over 16 MiB
		{"vendor", `== dependency packages: 950 high-risk; 0 routine ==\nreport \w{64}\nnew, 1000 added`, "", 0},
	} {
		if c.dir != "node_modules" {
			must(t, os.Rename(ws+"/node_modules", ws+"/"+c.dir))
			r.reader++ // the page of the same person would start with what changed since the first one
		}
		var head *ReviewHead
		var list strings.Builder // of the packages: the page is too long to keep here
		var last string
		took, kib := measured(t, func() {
			v := r.start(t, "claude")
			m := v.next()
			if head = m.Head; head == nil {
				t.Fatal(m.raw)
			}
			part := ""
			for m = v.next(); m.Part != "" || m.Text != ""; m = v.next() {
				if m.Part != "" {
					part = m.Part
				}
				if part == "dependency packages" {
					list.WriteString(m.Text)
				}
			}
			last = v.pend("")
		})
		t.Logf("950,000 files in %s/: %v, and %d MiB at most; %d files not shown", c.dir, took, kib>>10, head.NotShown)
		pendingID(t, last)
		files, folded := 0, 0
		for l := range strings.Lines(list.String()) {
			var n int
			if fmt.Sscanf(strings.TrimPrefix(l, "new, "), "%d added", &n); strings.Contains(l, ", 1000 files"+c.fold+" not shown, 41000 bytes, sha256 ") {
				folded++
			}
			files += n
		}
		if files != 950_000 || head.HighRisk != 950+c.mismatch || head.Mismatch != c.mismatch || !regexp.MustCompile("^"+c.page).MatchString(list.String()) || folded == 0 || folded == 950 || kib >= 768<<10 || took >= 10*time.Minute {
			t.Errorf("%d files in the items, %d of which have no lines of their own; %d KiB, %v; %+v\n%.2000s", files, folded, kib, took, head, list.String())
		}
	}

	must(t, os.Rename(ws+"/vendor", ws+"/lib"))
	var last string
	took, kib := measured(t, func() { last = r.refused(t, "claude") })
	t.Logf("a million files of the project's: %v, and %d MiB at most: %s", took, kib>>10, last)
	if want := `"reason":"too_many_paths"`; !strings.Contains(last, want) {
		t.Errorf("a million files of the project's: %s, want %s", last, want)
	}
}
