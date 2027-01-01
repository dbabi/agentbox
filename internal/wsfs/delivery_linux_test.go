package wsfs

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"testing/iotest"
	"time"

	"golang.org/x/sys/unix"
)

// treeOf is all that is below root: a folder's path ends with a slash, a link has where it leads, and a file what it holds.
func treeOf(t *testing.T, root string) string {
	t.Helper()
	var lines []string
	err := Walk(root, func(e Entry) error {
		line := fmt.Sprintf("%s %04o", e.Rel, e.Mode.Perm())
		switch {
		case e.Rel == ".":
			return nil
		case e.IsDir():
			line = fmt.Sprintf("%s/ %04o", e.Rel, e.Mode.Perm())
		case e.Mode.IsRegular():
			b, err := ReadFile(root, e.Rel, 1<<20)
			if err != nil {
				return err
			}
			line += " " + string(b)
		case e.Mode&fs.ModeSymlink != 0:
			to, _ := e.Readlink()
			line = e.Rel + " -> " + to
		}
		lines = append(lines, line)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return strings.Join(lines, "\n")
}

// delivery begins one into a new tree in which make has put things.
func delivery(t *testing.T, replace bool, make func(at func(string) string)) (d *Delivery, root string) {
	t.Helper()
	root = filepath.Join(t.TempDir(), "tree")
	if err := os.Mkdir(root, 0o700); err != nil {
		t.Fatal(err)
	}
	if make != nil {
		make(func(rel string) string { return filepath.Join(root, rel) })
	}
	d, err := NewDelivery(root, replace)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(d.Close)
	return d, root
}

func file(t *testing.T, d *Delivery, rel, text string) {
	t.Helper()
	if n, err := d.File(rel, false, strings.NewReader(text)); err != nil || n != int64(len(text)) {
		t.Fatalf("%s: %d bytes, %v", rel, n, err)
	}
}

// #1138: files and folders from outside get into a tree. None has a name before all have come.
func TestDelivery(t *testing.T) {
	d, root := delivery(t, false, func(at func(string) string) {
		os.Mkdir(at("old"), 0o711)
		os.WriteFile(at("old/note"), []byte("mine"), 0o640)
	})
	before := treeOf(t, root)
	file(t, d, "report.txt", "a report")
	file(t, d, "old/new", "")
	file(t, d, "data/2026/a.csv", "1,2")
	if err := errors.Join(d.Folder("data/2026"), d.Folder("data/empty"), d.Folder("old"), d.Folder("data/empty")); err != nil {
		t.Fatal(err)
	}
	if n, err := d.File("data/run", true, strings.NewReader("#!/bin/sh\n")); n != 10 || err != nil {
		t.Fatal(n, err)
	}
	for _, c := range [][2]string{{"report.txt", "a report"}, {"report.txt", "a report"}, {"old/new", ""}, {"old/note", "nothing"}, {"data/2026", "nothing"}, {"report", "nothing"}} {
		got := "nothing"
		if r := d.Sent(c[0]); r != nil {
			b, err := io.ReadAll(r)
			if err != nil {
				t.Error(err)
			}
			got = string(b)
		}
		if got != c[1] {
			t.Errorf("of %s it has %q, want %q", c[0], got, c[1])
		}
	}
	if err := d.Check(root); err != nil {
		t.Fatal(err)
	}
	if now := treeOf(t, root); now != before {
		t.Errorf("before Place the tree has\n%s\nwant\n%s", now, before)
	}
	if n, err := d.Place(); n != 4 || err != nil {
		t.Fatal(n, err)
	}
	const want = `data/ 0755
data/2026/ 0755
data/2026/a.csv 0644 1,2
data/empty/ 0755
data/run 0755 #!/bin/sh

old/ 0711
old/new 0644 
old/note 0640 mine
report.txt 0644 a report`
	if now := treeOf(t, root); now != want {
		t.Errorf("the tree has\n%s\nwant\n%s", now, want)
	}
}

// Close leaves nothing of a delivery that wasn't placed: no name, and no open file.
func TestDeliveryClosed(t *testing.T) {
	root := t.TempDir()
	d, err := NewDelivery(root, false) // not delivery's, which would close it once more
	if err != nil {
		t.Fatal(err)
	}
	for i := range 20 {
		file(t, d, fmt.Sprintf("dir/%d", i), "text")
	}
	files := slices.Clone(d.files)
	d.Close()
	if now := treeOf(t, root); now != "" {
		t.Errorf("the tree has\n%s", now)
	}
	for _, f := range files {
		if _, err := f.Stat(); !errors.Is(err, os.ErrClosed) {
			t.Errorf("%s is open: %v", f.Name(), err)
		}
	}
	var st unix.Stat_t
	if err := unix.Fstat(d.root, &st); !errors.Is(err, unix.EBADF) {
		t.Errorf("the tree's folder is open: %v", err)
	}
}

// A name that leads out of the tree, or that nobody could type, gets nothing in.
func TestDeliveryNames(t *testing.T) {
	long := strings.Repeat("x", 255)
	deep := func(n int) string { return strings.TrimSuffix(strings.Repeat("d/", n), "/") }
	for rel, want := range map[string]error{
		"": fs.ErrInvalid, ".": fs.ErrInvalid, "..": fs.ErrInvalid, "../x": fs.ErrInvalid, "a/../../x": fs.ErrInvalid, "a/..": fs.ErrInvalid,
		"/": fs.ErrInvalid, "/etc/passwd": fs.ErrInvalid, "a//b": fs.ErrInvalid, "a/": fs.ErrInvalid, "./a": fs.ErrInvalid,
		"a\nb": ErrBadName, "a\x1b[2J": ErrBadName, "a\xff": ErrBadName, "a/\u202egnp.exe": ErrBadName, "a\x00": ErrBadName,
		long: nil, long + "x": ErrBadName, "a/" + long + "x/b": ErrBadName,
		path.Join(slices.Repeat([]string{long}, 12)...): nil, path.Join(slices.Repeat([]string{long}, 13)...): ErrBadName,
		deep(MaxDepth - 1): nil, deep(MaxDepth): ErrBadName,
		"..a": nil, "a..": nil, "-rf": nil, "a b": nil, "ä": nil,
	} {
		for kind, add := range map[string]func(*Delivery) error{
			"file":   func(d *Delivery) error { _, err := d.File(rel, false, strings.NewReader("x")); return err },
			"folder": func(d *Delivery) error { return d.Folder(rel) },
		} {
			d, _ := delivery(t, false, nil)
			if err := add(d); !errors.Is(err, want) {
				t.Errorf("a %s %.40q: %v, want %v", kind, rel, err, want)
			} else if want != nil && len(d.files) > 0 {
				t.Errorf("a %s %.40q: it was made", kind, rel)
			}
		}
	}
}

// One delivery has each name once.
func TestDeliveryTwice(t *testing.T) {
	for _, c := range []struct {
		name string
		two  [2]string // a folder ends with a slash
		want error
	}{
		{"a file twice", [2]string{"a", "a"}, ErrTwice},
		{"a file, then a folder", [2]string{"a", "a/"}, ErrTwice},
		{"a folder, then a file", [2]string{"a/", "a"}, ErrTwice},
		{"a file, then one below it", [2]string{"a", "a/b"}, ErrTwice},
		{"a file, then a folder far below it", [2]string{"a/b", "a/b/c/d/"}, ErrTwice},
		{"a file, then one in the place of its folder", [2]string{"a/b", "a"}, ErrTwice},
		{"a folder twice", [2]string{"a/", "a/"}, nil},
		{"a file, then its folder", [2]string{"a/b", "a/"}, nil},
		{"two files of one folder", [2]string{"a/b", "a/c"}, nil},
	} {
		d, _ := delivery(t, true, nil)
		add := func(rel string) error {
			if dir, is := strings.CutSuffix(rel, "/"); is {
				return d.Folder(dir)
			}
			_, err := d.File(rel, false, strings.NewReader("x"))
			return err
		}
		if err := add(c.two[0]); err != nil {
			t.Fatal(err)
		}
		if err := add(c.two[1]); !errors.Is(err, c.want) {
			t.Errorf("%s: %v, want %v", c.name, err, c.want)
		}
	}
}

// What the tree has already stays, except a file under replace. Nothing leads a delivery out of the tree.
func TestDeliveryClash(t *testing.T) {
	outside := filepath.Join(t.TempDir(), "outside")
	os.MkdirAll(outside, 0o755)
	os.WriteFile(filepath.Join(outside, "x"), []byte("outside"), 0o644)
	before := treeOf(t, outside)
	link := func(to, rel string) func(at func(string) string) {
		return func(at func(string) string) { os.Symlink(to, at(rel)) }
	}
	text := func(at func(string) string) { os.WriteFile(at("x"), []byte("old"), 0o600) }
	folder := func(at func(string) string) { os.Mkdir(at("x"), 0o700) }
	for _, c := range []struct {
		name          string
		there         func(at func(string) string)
		rel           string // a folder ends with a slash
		want, replace error  // without replace, and with it
	}{
		{"a file", text, "x", ErrTaken, nil},
		{"a file with two names", func(at func(string) string) { text(at); os.Link(at("x"), at("second")) }, "x", ErrTaken, nil},
		{"a folder", folder, "x", ErrKind, ErrKind},
		{"a folder for a folder", folder, "x/", nil, nil},
		{"a file for a folder", text, "x/", ErrKind, ErrKind},
		{"a file above", text, "x/y", ErrKind, ErrKind},
		{"a link to a file", link(filepath.Join(outside, "x"), "x"), "x", ErrKind, ErrKind},
		{"a link to nothing", link("nothing", "x"), "x", ErrKind, ErrKind},
		{"a link to a folder", link(outside, "x"), "x/", ErrKind, ErrKind},
		{"a link above", link(outside, "x"), "x/new", ErrKind, ErrKind},
		{"a link far above", link(filepath.Dir(outside), "x"), "x/outside/new", ErrKind, ErrKind},
		{"a link above that stays in the tree", func(at func(string) string) { os.Mkdir(at("d"), 0o700); os.Symlink("d", at("x")) }, "x/new", ErrKind, ErrKind},
		{"a FIFO", func(at func(string) string) { syscall.Mkfifo(at("x"), 0o600) }, "x", ErrKind, ErrKind},
	} {
		for replace, want := range map[bool]error{false: c.want, true: c.replace} {
			dir, isDir := strings.CutSuffix(c.rel, "/")
			add := func(d *Delivery) error {
				if isDir {
					return d.Folder(dir)
				}
				_, err := d.File(c.rel, false, strings.NewReader("new"))
				return err
			}
			d, root := delivery(t, replace, c.there)
			was := treeOf(t, root)
			if err := add(d); !errors.Is(err, want) {
				t.Errorf("%s, replace %v: %v, want %v", c.name, replace, err, want)
			} else if want != nil && (len(d.files) > 0 || treeOf(t, root) != was) {
				t.Errorf("%s, replace %v: refused, and yet there are %d files, or the tree has changed", c.name, replace, len(d.files))
			}

			// the same once it has come: Check sees it, and Place alone leaves what is there
			d, root = delivery(t, replace, nil)
			if err := add(d); err != nil {
				t.Fatal(err)
			}
			c.there(func(rel string) string { return filepath.Join(root, rel) })
			was = treeOf(t, root)
			if err := d.Check(root); !errors.Is(err, want) {
				t.Errorf("%s, later, replace %v: Check says %v, want %v", c.name, replace, err, want)
			}
			n, err := d.Place()
			now := treeOf(t, root)
			switch {
			case want != nil && (n != 0 || err == nil || now != was):
				t.Errorf("%s, later, replace %v: Place gives %d, %v, and the tree has\n%s\nwant\n%s", c.name, replace, n, err, now, was)
			case want == nil && err != nil:
				t.Errorf("%s, later, replace %v: Place gives %v", c.name, replace, err)
			case want == nil && !isDir && !strings.Contains(now, "x 0644 new"):
				t.Errorf("%s, later, replace %v: the tree has\n%s", c.name, replace, now)
			}
		}
	}
	if now := treeOf(t, outside); now != before {
		t.Errorf("outside there is now\n%s", now)
	}
}

// A file that takes the place of another one does so in one step, and its second name keeps the old text.
func TestDeliveryReplaces(t *testing.T) {
	d, root := delivery(t, true, func(at func(string) string) {
		os.WriteFile(at("x"), []byte("old"), 0o600)
		os.Link(at("x"), at("second"))
	})
	reader, err := os.Open(filepath.Join(root, "x"))
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	file(t, d, "x", "new")
	if was := treeOf(t, root); was != "second 0600 old\nx 0600 old" {
		t.Errorf("before Place:\n%s", was)
	}
	if n, err := d.Place(); n != 1 || err != nil {
		t.Fatal(n, err)
	}
	if now := treeOf(t, root); now != "second 0600 old\nx 0644 new" {
		t.Errorf("after it:\n%s", now)
	}
	if b, err := io.ReadAll(reader); string(b) != "old" {
		t.Errorf("who had it open reads %q, %v", b, err)
	}
}

// Place says how many files have their names when one can't get its own.
func TestDeliveryPart(t *testing.T) {
	d, root := delivery(t, false, nil)
	for _, rel := range []string{"1", "2", "3"} {
		file(t, d, rel, "new")
	}
	os.WriteFile(filepath.Join(root, "2"), []byte("the agent's"), 0o600)
	n, err := d.Place()
	if n != 1 || !errors.Is(err, fs.ErrExist) || !strings.Contains(err.Error(), "2") {
		t.Errorf("%d, %v", n, err)
	}
	if now := treeOf(t, root); now != "1 0644 new\n2 0600 the agent's" {
		t.Errorf("the tree has\n%s", now)
	}
}

// A file that can't take the place of another one leaves nothing under the name that it has just before.
func TestDeliveryReplaceRace(t *testing.T) {
	root := t.TempDir()
	x, other := filepath.Join(root, "x"), filepath.Join(root, "other")
	if err := errors.Join(os.WriteFile(x, nil, 0o600), os.Mkdir(other, 0o700)); err != nil {
		t.Fatal(err)
	}
	stop, stopped := make(chan struct{}), make(chan struct{})
	go func() { // the agent: x is a file and a folder in turn
		defer close(stopped)
		for {
			select {
			case <-stop:
				return
			default:
				unix.Renameat2(unix.AT_FDCWD, x, unix.AT_FDCWD, other, unix.RENAME_EXCHANGE)
			}
		}
	}()
	met := 0
	for end := time.Now().Add(30 * time.Second); met < 5 && time.Now().Before(end); {
		d, err := NewDelivery(root, true)
		if err != nil {
			t.Fatal(err)
		}
		if _, err = d.File("x", false, strings.NewReader("new")); err == nil {
			if _, err = d.Place(); errors.Is(err, unix.EISDIR) { // x was a file until the rename
				met++
			}
		}
		d.Close()
	}
	close(stop)
	<-stopped
	if left, err := filepath.Glob(filepath.Join(root, ".agentbox-*")); len(left) > 0 || err != nil {
		t.Errorf("after %d renames that failed there is %q, %v", met, left, err)
	}
	if met == 0 {
		t.Error("no rename failed in 30 s")
	}
}

// Of two deliveries of one name, one gets it.
func TestDeliveryRace(t *testing.T) {
	root := t.TempDir()
	got := make(chan error)
	var all []*Delivery
	for i := range 8 {
		d, err := NewDelivery(root, false)
		if err != nil {
			t.Fatal(err)
		}
		defer d.Close()
		file(t, d, "dir/x", fmt.Sprint(i))
		all = append(all, d)
	}
	for _, d := range all {
		go func() { _, err := d.Place(); got <- err }()
	}
	won := 0
	for range 8 {
		if err := <-got; err == nil {
			won++
		} else if !errors.Is(err, fs.ErrExist) {
			t.Error(err)
		}
	}
	if won != 1 {
		t.Errorf("%d of them have it", won)
	}
}

// An undo puts another tree in the place of the workspace, and a removal takes it away. The files that were on their way then get nowhere.
func TestDeliveryMoved(t *testing.T) {
	for name, move := range map[string]func(root string) error{
		"replaced": func(root string) error { return errors.Join(os.Rename(root, root+".old"), os.Mkdir(root, 0o700)) },
		"gone":     os.Remove,
	} {
		d, root := delivery(t, false, nil)
		file(t, d, "x", "text")
		if err := errors.Join(d.Check(root), move(root)); err != nil {
			t.Fatal(err)
		}
		if err := d.Check(root); !errors.Is(err, ErrMoved) {
			t.Errorf("%s: %v", name, err)
		}
	}
	d, root := delivery(t, false, nil)
	if err := errors.Join(os.Rename(root, root+".old"), os.Symlink(root+".old", root)); err != nil {
		t.Fatal(err)
	}
	if err := d.Check(root); err == nil {
		t.Error("a link to the tree counts as the tree")
	}
	if _, err := NewDelivery(root, false); err == nil {
		t.Error("a delivery begins at a link")
	}
}

// What can't be read whole doesn't count, and a delivery has a bound on its entries.
func TestDeliveryEnds(t *testing.T) {
	d, root := delivery(t, false, nil)
	broken := errors.New("broken")
	if n, err := d.File("x", false, io.MultiReader(strings.NewReader("half"), iotest.ErrReader(broken))); n != 4 || err != broken {
		t.Errorf("%d, %v", n, err)
	}
	if now := treeOf(t, root); now != "" {
		t.Errorf("the tree has\n%s", now)
	}
	d, _ = delivery(t, false, nil)
	var err error
	n := 0
	for ; err == nil && n < 2*MaxDelivery; n++ {
		err = d.Folder(fmt.Sprintf("a/%d", n))
	}
	var full *CapError
	if !errors.As(err, &full) || full.Limit != MaxDelivery || n != MaxDelivery { // a counts too
		t.Errorf("%v after %d", err, n)
	}
}
