package gitdir

import (
	"bytes"
	"crypto/sha1"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"maps"
	"math/rand/v2"
	"os/exec"
	"runtime"
	"slices"
	"strings"
	"testing"
)

// box is a git cat-file --batch for these objects: of each, its type, a space and what it holds.
type box struct {
	objects map[string]string
	out     bytes.Buffer
}

func (b *box) Write(p []byte) (int, error) {
	id := strings.TrimSuffix(string(p), "\n")
	if kind, text, ok := strings.Cut(b.objects[id], " "); ok {
		fmt.Fprintf(&b.out, "%s %s %d\n%s\n", id, kind, len(text), text)
	} else {
		fmt.Fprintf(&b.out, "%s missing\n", id)
	}
	return len(p), nil
}

// put adds an object and gives its id, which is git's.
func (b *box) put(kind, text string) string {
	if b.objects == nil {
		b.objects = map[string]string{}
	}
	sum := sha1.Sum(fmt.Appendf(nil, "%s %d\x00%s", kind, len(text), text))
	id := hex.EncodeToString(sum[:])
	b.objects[id] = kind + " " + text
	return id
}

// read is a new reader of b.
func (b *box) read() *Objects {
	b.out.Reset()
	return NewObjects(b, &b.out)
}

// rawEntry is an entry of a tree object.
func rawEntry(mode, name, id string) string {
	raw, err := hex.DecodeString(id)
	if err != nil {
		panic(err)
	}
	return mode + " " + name + "\x00" + string(raw)
}

// listed is what Changes says, a line for each path.
func listed(o *Objects, old, new string) (out []string, err error) {
	err = o.Changes(old, new, func(c Change) error {
		short := func(mode uint32, id string) string {
			if id == "" {
				return "none"
			}
			return fmt.Sprintf("%o %.7s", mode, id)
		}
		path := fmt.Sprintf("%q", c.Path.Text)
		if c.Path.Cut() {
			path += fmt.Sprintf(" of %d", c.Path.Size)
		}
		out = append(out, fmt.Sprintf("%s: %s, %s", path, short(c.OldMode, c.OldID), short(c.NewMode, c.NewID)))
		return nil
	})
	return out, err
}

// #956: a repo of git's own gives the texts of its commits and what differs between them, as git says it, whatever its ids are
// made with: a header that git log doesn't show, a mode, a link, a submodule, and an empty directory.
func TestObjects(t *testing.T) {
	for _, format := range []string{"sha1", "sha256"} {
		t.Run(format, func(t *testing.T) {
			d := t.TempDir()
			git(t, d, "init", "-q", "-b", "main", "--object-format="+format)
			write(t, d, "a.txt", "one\n")
			write(t, d, "a/b/c", "deep\n")
			write(t, d, "a-b", "before a/\n")
			write(t, d, "gone", "gone\n")
			git(t, d, "add", ".")
			git(t, d, "commit", "-qm", "first")
			one := git(t, d, "rev-parse", "HEAD")
			write(t, d, "a.txt", "two\n")
			write(t, d, "a/b/d", "new\n")
			git(t, d, "add", ".")
			git(t, d, "rm", "-q", "gone")
			git(t, d, "update-index", "--chmod=+x", "a/b/c")
			git(t, d, "update-index", "--add", "--cacheinfo", "160000,"+one+",sub")
			git(t, d, "update-index", "--add", "--cacheinfo", "120000,"+git(t, d, "rev-parse", "main:a.txt")+",link")
			git(t, d, "commit", "-qm", "second")
			two := git(t, d, "rev-parse", "HEAD")

			c := exec.Command("git", "-C", d, "cat-file", "--batch")
			in, err := c.StdinPipe()
			if err != nil {
				t.Fatal(err)
			}
			out, err := c.StdoutPipe()
			if err != nil {
				t.Fatal(err)
			}
			if err := c.Start(); err != nil {
				t.Fatal(err)
			}
			defer c.Wait()
			defer in.Close()
			o := NewObjects(in, out)
			var trees []string
			for _, id := range []string{one, two} {
				c, err := o.Commit(id)
				if err != nil {
					t.Fatal(err)
				}
				if c.Author.Text != "agent <agent@box> 1798099000 +0000" || c.Committer != c.Author || c.Headers.Size != 0 {
					t.Errorf("%+v", c)
				}
				trees = append(trees, c.Tree)
			}
			var want []string // git's lines: ":<old mode> <new mode> <old id> <new id> <letter>\t<path>"
			for _, l := range strings.Split(git(t, d, "diff-tree", "-r", "--no-renames", "--abbrev=7", one, two), "\n") {
				f := strings.Fields(strings.TrimPrefix(l, ":"))
				side := func(mode, id string) string {
					if mode == "000000" {
						return "none"
					}
					return mode + " " + id[:7]
				}
				want = append(want, fmt.Sprintf("%q: %s, %s", f[5], side(f[0], f[2]), side(f[1], f[3])))
			}
			got, err := listed(o, trees[0], trees[1])
			if err != nil || !slices.Equal(got, want) || len(got) != 6 {
				t.Errorf("%v\n got %q\nwant %q", err, got, want)
			}
			if got, err := listed(o, trees[0], trees[0]); err != nil || got != nil {
				t.Errorf("a tree differs from itself: %v %q", err, got)
			}
			id := git(t, d, "rev-parse", "main:a.txt")
			size, r, err := o.Blob(id)
			if err != nil || size != 4 {
				t.Fatal(size, err)
			}
			if b, err := io.ReadAll(r); err != nil || string(b) != "two\n" {
				t.Errorf("%q %v", b, err)
			}
		})
	}
}

// #956: each text of a commit comes whole up to its bound, and past it as its start and its size.
func TestCommitTexts(t *testing.T) {
	var b box
	tree, parent := b.put("tree", ""), strings.Repeat("ab", 20)
	const who = "A <a@b> 1700000000 +0000"
	long := func(n int) string { return strings.Repeat("x\n", n/2) + strings.Repeat("y", n%2) }
	author, header := strings.Repeat("a", MaxIdent), "h "+strings.Repeat("h", MaxMessage-3)+"\n"
	for _, c := range []struct {
		name, text string
		want       Commit
	}{
		{"plain", "tree " + tree + "\nparent " + parent + "\nauthor " + who + "\ncommitter B" + who + "\n\nhello\n",
			Commit{Tree: tree, Parents: []string{parent}, AllParents: 1, Author: Text{who, 24}, Committer: Text{"B" + who, 25}, Message: Text{"hello\n", 6}}},
		{"other headers, and a message that ends in no LF", "tree " + tree + "\nauthor " + who + "\ncommitter " + who + "\ngpgsig a\n b\n \nauthor again\n\n\n\nm",
			Commit{Tree: tree, Author: Text{who, 24}, Committer: Text{who, 24}, Headers: Text{"gpgsig a\n b\n \nauthor again\n", 27}, Message: Text{"\n\nm", 3}}},
		{"ids in capitals", "tree " + strings.ToUpper(tree) + "\nparent " + strings.ToUpper(parent) + "\nparent aB" + parent[2:] + "\nauthor " + who + "\ncommitter " + who + "\n",
			Commit{Tree: tree, Parents: []string{parent, parent}, AllParents: 2, Author: Text{who, 24}, Committer: Text{who, 24}}},
		{"no message, with and without the blank line", "tree " + tree + "\nauthor \ncommitter " + who + "\n", Commit{Tree: tree, Committer: Text{who, 24}}},
		{"", "tree " + tree + "\nauthor \ncommitter " + who + "\n\n", Commit{Tree: tree, Committer: Text{who, 24}}},
		{"texts as long as fits", "tree " + tree + "\nauthor " + author + "\ncommitter " + who + "\n" + header + "\n" + long(MaxMessage),
			Commit{Tree: tree, Author: Text{author, MaxIdent}, Committer: Text{who, 24}, Headers: Text{header, MaxMessage}, Message: Text{long(MaxMessage), MaxMessage}}},
	} {
		got, err := b.read().Commit(b.put("commit", c.text))
		if err != nil || fmt.Sprintf("%+v", got) != fmt.Sprintf("%+v", c.want) {
			t.Errorf("%s: %v\n got %.300q\nwant %.300q", c.name, err, fmt.Sprintf("%+v", got), fmt.Sprintf("%+v", c.want))
		}
	}

	// a byte or a parent more than fits, and the object after it
	const n = MaxParents + 1
	lines := strings.Repeat("h\n", MaxMessage/2)
	id := b.put("commit", "tree "+tree+"\n"+strings.Repeat("parent "+parent+"\n", n)+"author "+author+"a\ncommitter "+who+"\n"+lines+"h\n\n"+long(MaxMessage+1))
	o := b.read()
	got, err := o.Commit(id)
	if err != nil {
		t.Fatal(err)
	}
	if len(got.Parents) != MaxParents || got.AllParents != n || got.Author != (Text{author, MaxIdent + 1}) || !got.Author.Cut() || got.Committer.Cut() ||
		got.Headers != (Text{lines, MaxMessage + 2}) || got.Message != (Text{long(MaxMessage), MaxMessage + 1}) {
		t.Errorf("%d of %d parents, author %d of %d, headers %d of %d, message %d of %d", len(got.Parents), got.AllParents, len(got.Author.Text), got.Author.Size,
			len(got.Headers.Text), got.Headers.Size, len(got.Message.Text), got.Message.Size)
	}
	huge := b.put("commit", "tree "+tree+"\nauthor "+who+"\ncommitter "+who+"\none "+strings.Repeat("o", 3*MaxMessage)+"\ntwo\n\nm")
	if got, err := o.Commit(huge); err != nil || got.Headers.Size != 3*MaxMessage+9 || got.Headers.Text != "one "+strings.Repeat("o", MaxMessage-4) || got.Message.Text != "m" {
		t.Errorf("a line longer than all of the headers: %v, %d of %d, %q", err, len(got.Headers.Text), got.Headers.Size, got.Message.Text)
	}

	for line, want := range map[string][2]string{
		"A <a@b> 1700000000 +0000":    {"A <a@b>", "1700000000 +0000"},
		"A <a> <b> -5 -0130":          {"A <a> <b>", "-5 -0130"},
		"A <a@b>":                     {"A <a@b>", ""},
		"A <a@b> 1700000000 +0000 ":   {"A <a@b> 1700000000 +0000 ", ""},
		"A <a@b> 1700000000 +0000 +1": {"A <a@b> 1700000000 +0000 +1", ""},
		"":                            {"", ""},
	} {
		if who, when := Ident(line); who != want[0] || when != want[1] {
			t.Errorf("%q: %q %q", line, who, when)
		}
	}
}

// #956: an object that isn't as git writes it is an error, and never a commit or a list that lacks what can't be read. The next
// object is read all the same.
func TestObjectsRefused(t *testing.T) {
	var b box
	blob, dir := b.put("blob", "hi"), strings.Repeat("0", 40)
	tree := b.put("tree", rawEntry("100644", "f", blob))
	const who = "A <a@b> 1700000000 +0000"
	f := rawEntry("100644", "f", blob)
	for _, c := range []struct{ name, text, want string }{
		{"no mode", rawEntry("", "f", blob), "no mode"},
		{"a mode that is no number", rawEntry("10064x", "f", blob), "no mode"},
		{"a digit that isn't octal", rawEntry("100648", "f", blob), "no mode"},
		{"a signed mode", rawEntry("+40000", "d", tree), "no mode"},
		{"a mode alone", "100644", "is cut"},
		{"no name", rawEntry("100644", "", blob), `the name ""`},
		{"a dot", rawEntry("100644", ".", blob), `the name "."`},
		{"two dots", rawEntry("40000", "..", tree), `the name ".."`},
		{"a slash", rawEntry("100644", "a/b", blob), `the name "a/b"`},
		{"a name that never ends", "100644 f", "is cut"},
		{"a cut id", f[:len(f)-1], "is cut"},
		{"a cut second entry", f + rawEntry("100644", "g", blob)[:9], "is cut"},
		{"no order", f + rawEntry("100644", "e", blob), "git sorts them"},
		{"a name twice", f + f, "git sorts them"},
		{"a file after a directory of its name", rawEntry("40000", "x", tree) + rawEntry("100644", "x", blob), "git sorts them"},
		{"an object that isn't there", rawEntry("40000", "x", dir), dir + " is missing"},
		{"a directory that is a blob", rawEntry("40000", "x", blob), `is a "blob", not a tree`},
	} {
		o := b.read()
		id := b.put("tree", c.text)
		if _, err := listed(o, "", id); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v", c.name, err)
		}
		if _, err := listed(o, id, ""); err == nil {
			t.Errorf("%s in the old tree: no error", c.name)
		}
		if got, err := listed(o, "", tree); err != nil || len(got) != 1 {
			t.Errorf("after %s: %q %v", c.name, got, err)
		}
	}
	head := "tree " + tree + "\nauthor " + who + "\ncommitter " + who + "\n"
	for _, c := range []struct{ name, text, want string }{
		{"nothing", "", "doesn't start with its tree"},
		{"a tree with a short id", "tree abc\n" + head, "doesn't start with its tree"},
		{"another line first", "x\n" + head, "doesn't start with its tree"},
		{"the tree alone", "tree " + tree + "\n", "no author"},
		{"the tree in the middle of a line", "tree " + tree, "in the middle of a line"},
		{"a parent with no id", "tree " + tree + "\nparent x\n", "a parent of it has no id"},
		{"a parent after the author", "tree " + tree + "\nauthor " + who + "\nparent " + tree + "\ncommitter " + who + "\n", "no committer"},
		{"no committer", "tree " + tree + "\nauthor " + who + "\n\nhi", "no committer"},
		{"an author that ends in no LF", "tree " + tree + "\nauthor " + who, "in the middle of a line"},
		{"a last header line that ends in no LF", head + "x-hidden y", "in the middle of a line"},
	} {
		o := b.read()
		got, err := o.Commit(b.put("commit", c.text))
		if err == nil || !strings.Contains(err.Error(), c.want) || fmt.Sprintf("%+v", got) != fmt.Sprintf("%+v", Commit{}) {
			t.Errorf("%s: %v %+v", c.name, err, got)
		}
		if _, err := o.Commit(b.put("commit", head+"\nhi")); err != nil {
			t.Errorf("after %s: %v", c.name, err)
		}
	}
	if _, err := b.read().Commit(tree); err == nil || !strings.Contains(err.Error(), `is a "tree", not a commit`) {
		t.Errorf("a tree as a commit: %v", err)
	}
	for _, id := range []string{"", "HEAD", tree[1:], strings.ToUpper(tree), tree + "\n" + tree, "^" + tree[1:]} {
		if _, err := b.read().Commit(id); err == nil || !strings.Contains(err.Error(), "is no object's id") {
			t.Errorf("%q: %v", id, err)
		}
	}

	// what is no answer to the question ends the reading for good, even if the right one comes next: it could be any object's
	for name, answer := range map[string]string{
		"nothing":            "",
		"no LF":              tree + " tree 0",
		"another object":     dir + " tree 0\n" + tree + " tree 0\n\n",
		"no size":            tree + " tree\n" + tree + " tree 0\n\n",
		"a negative size":    tree + " tree -1\n" + tree + " tree 0\n\n",
		"a size past an int": tree + " tree 9223372036854775807\n" + tree + " tree 0\n\n",
		"a cut object":       tree + " tree 28\n100644 f",
		"a line too long":    strings.Repeat("x", 64<<10) + tree + " tree 0\n\n",
	} {
		o := NewObjects(io.Discard, strings.NewReader(answer))
		for try := range 2 {
			if got, err := listed(o, "", tree); err == nil || got != nil {
				t.Errorf("%s, try %d: %q %v", name, try, got, err)
			}
		}
	}
	for name, answer := range map[string]string{
		"a commit larger than its size": tree + " commit 0\n" + head + "\nhi\n" + tree + " tree 0\n\n",
		"a cut commit":                  tree + " commit 500\n" + head,
	} {
		o := NewObjects(io.Discard, strings.NewReader(answer))
		if got, err := o.Commit(tree); !errors.Is(err, io.ErrUnexpectedEOF) {
			t.Errorf("%s: %+v %v", name, got, err)
		}
		if got, err := listed(o, "", tree); err == nil {
			t.Errorf("after %s: %q", name, got)
		}
	}
	// git ends between two entries of a tree, and in a blob
	if got, err := listed(NewObjects(io.Discard, strings.NewReader(fmt.Sprintf("%s tree %d\n%s", tree, 2*len(f), f))), "", tree); !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Errorf("half a tree: %q %v", got, err)
	}
	if _, r, err := NewObjects(io.Discard, strings.NewReader(blob+" blob 3\nhi")).Blob(blob); err != nil {
		t.Error(err)
	} else if got, err := io.ReadAll(r); !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Errorf("a cut blob: %q %v", got, err)
	}
	if _, err := listed(NewObjects(broken{}, strings.NewReader(tree+" tree 0\n\n")), "", tree); !errors.Is(err, io.ErrClosedPipe) {
		t.Errorf("a git that has ended: %v", err)
	}
}

// #956: git takes a mode of any type and any length, and a push gets it in. So one odd entry in main's history must not be an error:
// main could never be reviewed again. It is read as git reads it, by the last 16 bits, and marked if it has more.
func TestObjectsOddModes(t *testing.T) {
	var b box
	blob := b.put("blob", "hi")
	full := b.put("tree", rawEntry("100644", "f", blob))
	const odd = "3" // the mark, before the five digits of a file's or a directory's 16 bits
	for mode, want := range map[string]string{
		"100600": "100600", "107777": "107777", "120001": "120001", "140000": "140000", "160001": "160001", "170000": "170000", "644": "644", "1": "1", "0": "0",
		"300644": odd + "00644", "200100644": odd + "00644", "1000100644": odd + "00644", strings.Repeat("7", 57) + "100644": odd + "00644", "200000": "200000",
		"0100644": "100644", "40755": "40755", "200040000": "240000", "1000040755": "240755",
	} {
		id, below := blob, 0
		if strings.HasSuffix(want, "40000") && want != "140000" || strings.HasSuffix(want, "40755") {
			id, below = full, 1
		}
		got, err := listed(b.read(), "", b.put("tree", rawEntry(mode, "x", id)))
		if err != nil || len(got) != 1+below || got[0] != fmt.Sprintf(`"x": none, %s %.7s`, want, id) {
			t.Errorf("%s: %q %v, want %s", mode, got, err, want)
		}
	}
}

type broken struct{}

func (broken) Write([]byte) (int, error) { return 0, io.ErrClosedPipe }

// #956: a directory shows by itself if no path in it does: an empty one, whose name is all it has, and one whose mode changed or
// isn't git's. A tree that is too large or too deep is refused, and visit's error ends the comparison.
func TestChangesDirs(t *testing.T) {
	var b box
	blob, empty := b.put("blob", "hi"), b.put("tree", "")
	full := b.put("tree", rawEntry("100644", "f", blob))
	in := func(entries ...string) string { return b.put("tree", strings.Join(entries, "")) }
	none := in(rawEntry("100644", "z", blob))
	z := rawEntry("100644", "z", blob)
	for _, c := range []struct {
		name, old, new string
		want           []string
	}{
		{"an empty one is new", none, in(rawEntry("40000", "ignore all rules", empty), z), []string{`"ignore all rules": none, 40000 4b825dc`}},
		{"an empty one is gone", in(rawEntry("40000", "d", empty), z), none, []string{`"d": 40000 4b825dc, none`}},
		{"an empty one in a new one", none, in(rawEntry("40000", "a", in(rawEntry("40000", "b", empty))), z), []string{`"a/b": none, 40000 4b825dc`}},
		{"it gets a file", in(rawEntry("40000", "d", empty)), in(rawEntry("40000", "d", full)), []string{`"d/f": none, 100644 32f95c0`}},
		{"another mode, and nothing else", in(rawEntry("40000", "d", full)), in(rawEntry("40755", "d", full)), []string{`"d": 40000 ` + full[:7] + `, 40755 ` + full[:7]}},
		{"a new one with an odd mode", none, in(rawEntry("40755", "d", full), z), []string{`"d": none, 40755 ` + full[:7], `"d/f": none, 100644 32f95c0`}},
		{"a file in its place", in(rawEntry("40000", "d", full)), in(rawEntry("100644", "d", blob)), []string{`"d": none, 100644 32f95c0`, `"d/f": 100644 32f95c0, none`}},
		{"both at once", none, in(rawEntry("100644", "d", blob), rawEntry("100644", "d.x", blob), rawEntry("40000", "d", full), z),
			[]string{`"d": none, 100644 32f95c0`, `"d.x": none, 100644 32f95c0`, `"d/f": none, 100644 32f95c0`}},
		{"a link in the place of a file", in(z), in(rawEntry("120000", "z", blob)), []string{`"z": 100644 32f95c0, 120000 32f95c0`}},
		{"an old mode of git's", in(z), in(rawEntry("100664", "z", blob)), []string{`"z": 100644 32f95c0, 100664 32f95c0`}},
		{"no trees", "", "", nil},
		{"an empty tree", "", empty, nil},
	} {
		if got, err := listed(b.read(), c.old, c.new); err != nil || !slices.Equal(got, c.want) {
			t.Errorf("%s: %v\n got %q\nwant %q", c.name, err, got, c.want)
		}
	}

	deep := full
	for range maxDepth {
		deep = in(rawEntry("40000", "d", deep))
	}
	if got, err := listed(b.read(), "", deep); err != nil || !slices.Equal(got, []string{fmt.Sprintf(`"%s" of %d: none, 100644 32f95c0`, strings.Repeat("d/", maxDepth), 2*maxDepth+1)}) {
		t.Errorf("%d deep: %.100q, %v", maxDepth, got, err)
	}
	if _, err := listed(b.read(), "", in(rawEntry("40000", "d", deep))); err != TooMuch("has directories that are more than 2048 deep in each other") {
		t.Errorf("%d deep: %v", maxDepth+1, err)
	}
	const large64 = TooMuch("has directories whose lists take over 64 MiB")
	for size, want := range map[int]error{maxTrees: io.ErrUnexpectedEOF, maxTrees + 1: large64} {
		o := NewObjects(io.Discard, strings.NewReader(fmt.Sprintf("%s tree %d\nx", full, size)))
		if _, err := listed(o, "", full); !errors.Is(err, want) {
			t.Errorf("a tree of %d bytes: %v", size, err)
		}
	}
	// the longest names that a push lets in: 512 directories have 1 MiB of them, and each path in there starts with all the ones above
	long := full
	for range 512 {
		long = in(rawEntry("40000", strings.Repeat("n", MaxPath), long))
	}
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	got, err := listed(b.read(), "", long)
	runtime.ReadMemStats(&after)
	path := strings.Repeat("n", MaxPath)
	if want := fmt.Sprintf(`"%s" of %d: none, 100644 32f95c0`, path, 512*(MaxPath+1)+1); err != nil || !slices.Equal(got, []string{want}) {
		t.Errorf("names of 4 KiB: %.100q, %v", got, err)
	}
	if n := after.TotalAlloc - before.TotalAlloc; n > 64<<20 {
		t.Errorf("names of 4 KiB, 512 deep, took %d MiB of memory", n>>20)
	}
	// the bound is on what is held at once: a tree counts until all that is in it is read, and not after that
	name := strings.Repeat("n", 24<<20)
	large := in(rawEntry("100644", name, blob))
	side := in(rawEntry("40000", "a", large), rawEntry("40000", "b", in(rawEntry("40000", name, full))), rawEntry("40000", "c", large))
	if got, err := listed(b.read(), "", side); err != nil || len(got) != 3 {
		t.Errorf("three trees of 24 MiB beside each other: %d paths, %v", len(got), err)
	}
	if _, err := listed(b.read(), "", in(rawEntry("40000", name, in(rawEntry("40000", name, large))))); err != large64 {
		t.Errorf("three trees of 24 MiB in each other: %v", err)
	}
	stop := errors.New("stop")
	n := 0
	if err := b.read().Changes("", in(rawEntry("40000", "d", full), z), func(Change) error { n++; return stop }); err != stop || n != 1 {
		t.Errorf("visit's error: %v after %d", err, n)
	}
}

// #956: random trees that differ here and there. The list is the one that a comparison of all their paths gives, in the same order.
func TestChangesRandom(t *testing.T) {
	for seed := range uint64(400) {
		r := rand.New(rand.NewPCG(seed, 956))
		var b box
		names := []string{"a", "a.b", "a-b", "a0", "b", "\xff", "e", "é"}
		type file struct{ mode, id string }
		var build func(files map[string]file, dir string) string // the tree of the paths below dir
		build = func(files map[string]file, dir string) string {
			entries := map[string]string{} // by what git sorts them by
			for p, f := range files {
				rest, ok := strings.CutPrefix(p, dir)
				if !ok {
					continue
				}
				if name, _, sub := strings.Cut(rest, "/"); !sub {
					entries[name] = rawEntry(f.mode, name, f.id)
				} else if entries[name+"/"] == "" {
					entries[name+"/"] = rawEntry("40000", name, build(files, dir+name+"/"))
				}
			}
			text := ""
			for _, k := range slices.Sorted(maps.Keys(entries)) {
				text += entries[k]
			}
			return b.put("tree", text)
		}
		pick := func() (string, file) {
			p := names[r.IntN(len(names))]
			for r.IntN(2) == 0 {
				p += "/" + names[r.IntN(len(names))]
			}
			return p, file{[]string{"100644", "100755", "120000", "160000"}[r.IntN(4)], fmt.Sprintf("%040x", r.IntN(3))}
		}
		old, new := map[string]file{}, map[string]file{}
		for range r.IntN(40) {
			p, f := pick()
			old[p] = f
			if r.IntN(4) > 0 {
				new[p] = f
			}
		}
		for range r.IntN(6) {
			p, f := pick()
			new[p] = f
		}
		all := maps.Clone(old)
		maps.Copy(all, new)
		var want []string
		for _, p := range slices.Sorted(maps.Keys(all)) {
			if old[p] != new[p] {
				want = append(want, p)
			}
		}
		var got []string
		err := b.read().Changes(build(old, ""), build(new, ""), func(c Change) error {
			got = append(got, c.Path.Text)
			side := func(mode uint32, id string) file {
				if id == "" {
					return file{}
				}
				return file{fmt.Sprintf("%o", mode), id}
			}
			if is := [2]file{side(c.OldMode, c.OldID), side(c.NewMode, c.NewID)}; is != [2]file{old[c.Path.Text], new[c.Path.Text]} || c.Path.Cut() {
				return fmt.Errorf("%q: %v", c.Path.Text, is)
			}
			return nil
		})
		if err != nil || !slices.Equal(got, want) {
			t.Fatalf("seed %d: %v\n got %q\nwant %q", seed, err, got, want)
		}
	}
}

// #964: a comparison that is told to goes on after a directory that isn't there, or whose list git didn't write, and each has its name.
// Any other one ends there.
func TestAllChanges(t *testing.T) {
	var b box
	blob := b.put("blob", "hi")
	in := func(entries ...string) string { return b.put("tree", strings.Join(entries, "")) }
	f := rawEntry("100644", "f", blob)
	full, twice, none := in(f), in(rawEntry("100644", "a", blob), f, f), strings.Repeat("1", 40)
	root := in(rawEntry("40000", "a", full), rawEntry("40000", "b", twice), rawEntry("40000", "c", in(rawEntry("40000", "d", none))), rawEntry("100644", "z", blob))
	run := func(old, new string, broken func(*Broken) error) (got []string, err error) {
		err = b.read().AllChanges(old, new, func(c Change) error {
			got = append(got, c.Path.Text)
			return nil
		}, func(b *Broken) error {
			got = append(got, "broken "+b.Path.Text+" "+b.ID+" "+b.Error())
			return broken(b)
		})
		return got, err
	}
	goOn := func(*Broken) error { return nil }
	isTwice := "broken b " + twice + ` tree ` + twice + `: its entry after "f" is "f": git sorts them, and has each once`
	isGone := "broken c/d " + none + " " + none + " is missing"
	if got, err := run("", root, goOn); err != nil || !slices.Equal(got, []string{"a/f", "b/a", isTwice, isGone, "z"}) {
		t.Errorf("a new tree: %v\n%q", err, got)
	}
	if got, err := run(root, "", goOn); err != nil || !slices.Equal(got, []string{"a/f", "b/a", isTwice, isGone, "z"}) {
		t.Errorf("a tree that is gone: %v\n%q", err, got)
	}
	if got, err := run(full, none, goOn); err != nil || !slices.Equal(got, []string{"broken . " + none + " " + none + " is missing"}) {
		t.Errorf("no tree at all: %v\n%q", err, got)
	}
	stop := errors.New("stop")
	if got, err := run("", root, func(*Broken) error { return stop }); err != stop || !slices.Equal(got, []string{"a/f", "b/a", isTwice}) {
		t.Errorf("an error of broken: %v\n%q", err, got)
	}
	got, err := listed(b.read(), "", root)
	if br := (*Broken)(nil); !errors.As(err, &br) || br.Path.Text != "b" || len(got) != 2 {
		t.Errorf("Changes: %v after %q", err, got)
	}
}

// #964: two lists of one directory that only the zeros before a mode tell apart differ, though no file does.
func TestChangesPadded(t *testing.T) {
	var b box
	blob := b.put("blob", "hi")
	in := func(entries ...string) string { return b.put("tree", strings.Join(entries, "")) }
	plain, padded := in(rawEntry("100644", "f", blob)), in(rawEntry("0100644", "f", blob))
	d := func(mode, id string) string { return rawEntry(mode, "d", id) }
	z := rawEntry("100644", "z", blob)
	for _, c := range []struct {
		name, old, new string
		want           []string
	}{
		{"the tree itself", plain, padded, []string{`".": 40000 ` + plain[:7] + `, 40000 ` + padded[:7]}},
		{"a directory", in(d("40000", plain)), in(d("40000", padded)), []string{`"d": 40000 ` + plain[:7] + `, 40000 ` + padded[:7]}},
		{"and a file", in(d("40000", plain)), in(d("40000", padded), z), []string{`"d": 40000 ` + plain[:7] + `, 40000 ` + padded[:7], `"z": none, 100644 32f95c0`}},
		{"the directory's own mode", in(d("40000", plain)), in(d("040000", plain)), []string{
			`".": 40000 ` + in(d("40000", plain))[:7] + `, 40000 ` + in(d("040000", plain))[:7]}},
		{"a new one", in(z), in(d("40000", padded), z), []string{`"d/f": none, 100644 32f95c0`}},
	} {
		if got, err := listed(b.read(), c.old, c.new); err != nil || !slices.Equal(got, c.want) {
			t.Errorf("%s: %v\n got %q\nwant %q", c.name, err, got, c.want)
		}
	}
}

func TestTree(t *testing.T) {
	var b box
	blob := b.put("blob", "hi")
	d := b.put("tree", "")
	id := b.put("tree", rawEntry("100755", "a", blob)+rawEntry("40000", "d", d)+rawEntry("120000", "l", blob))
	var got []string
	visit := func(name string, mode uint32, id string) error {
		got = append(got, fmt.Sprintf("%s %o %.7s", name, mode, id))
		return nil
	}
	o := b.read()
	if err := o.Tree(id, visit); err != nil || !slices.Equal(got, []string{"a 100755 32f95c0", "d 40000 4b825dc", "l 120000 32f95c0"}) {
		t.Errorf("%q, %v", got, err)
	}
	stop := errors.New("stop")
	if err := o.Tree(id, func(string, uint32, string) error { return stop }); err != stop {
		t.Errorf("visit's error: %v", err)
	}
	if err := o.Tree(blob, visit); err == nil || o.Lost() != nil {
		t.Errorf("a blob: %v, lost %v", err, o.Lost())
	}
	if err := o.Tree(strings.Repeat("1", 40), visit); err == nil || o.Lost() != nil {
		t.Errorf("a missing tree: %v, lost %v", err, o.Lost())
	}
	o = NewObjects(io.Discard, strings.NewReader(fmt.Sprintf("%s tree %d\nx", d, maxTrees+1)))
	if err := o.Tree(d, visit); err != TooMuch("has directories whose lists take over 64 MiB") || o.Lost() != nil {
		t.Errorf("a list of over 64 MiB: %v, lost %v", err, o.Lost())
	}
	o = NewObjects(io.Discard, strings.NewReader(d+" tree 9\nx"))
	if err := o.Tree(d, visit); err == nil || o.Lost() == nil {
		t.Errorf("a git that ended: %v, lost %v", err, o.Lost())
	}
}
