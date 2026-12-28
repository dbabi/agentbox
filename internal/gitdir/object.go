package gitdir

import (
	"bufio"
	"bytes"
	"cmp"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strconv"
	"strings"
)

// Objects reads the commits, trees and blobs of a repo for a review, from a `git cat-file --batch` that its caller started: an
// id goes in, and what the object holds comes out (#956). A task wrote those objects. What isn't as git writes it has a mark, and what can't be
// read at all is an error, never a shorter list, so a review can't leave it out.
type Objects struct {
	in   io.Writer
	out  *bufio.Reader
	left int64 // what the last answer still has to come, with the LF after the object
	lost error // what git sent that is no answer: whatever follows could be any object's
}

// NewObjects reads from the git that reads ids from in and answers on out.
func NewObjects(in io.Writer, out io.Reader) *Objects {
	return &Objects{in: in, out: bufio.NewReaderSize(out, 64<<10)}
}

// open asks for the object id, which has to be of that kind, and is its size. The object itself is next on o.out.
func (o *Objects) open(id, kind string) (int64, error) {
	if !isID(id) {
		return 0, fmt.Errorf("%q is no object's id", id)
	}
	if o.lost != nil {
		return 0, o.lost
	}
	lose := func(err error) (int64, error) {
		o.lost = fmt.Errorf("asked for %s: %w", id, err)
		return 0, o.lost
	}
	if _, err := io.CopyN(io.Discard, o.out, o.left); err != nil {
		return lose(err)
	}
	o.left = 0
	if _, err := io.WriteString(o.in, id+"\n"); err != nil {
		return lose(err)
	}
	line, err := o.out.ReadSlice('\n')
	if err != nil {
		return lose(err)
	}
	f := strings.Split(strings.TrimSuffix(string(line), "\n"), " ")
	if len(f) == 2 && f[0] == id && f[1] == "missing" {
		return 0, fmt.Errorf("%s is missing", id)
	}
	size := int64(-1)
	if len(f) == 3 && f[0] == id {
		if n, err := strconv.ParseInt(f[2], 10, 62); err == nil {
			size = n
		}
	}
	if size < 0 {
		return lose(fmt.Errorf("git answered %q", line))
	}
	if o.left = size + 1; f[1] != kind {
		return 0, fmt.Errorf("%s is a %q, not a %s", id, f[1], kind)
	}
	return size, nil
}

// body reads the object that was asked for last.
type body struct{ o *Objects }

func (b body) Read(p []byte) (int, error) {
	if b.o.left <= 1 { // the LF
		return 0, io.EOF
	}
	n, err := b.o.out.Read(p[:min(int64(len(p)), b.o.left-1)])
	b.o.left -= int64(n)
	if err == io.EOF {
		err = io.ErrUnexpectedEOF
	}
	return n, err
}

// Lost is why no object can be read any more, nil if one can.
func (o *Objects) Lost() error { return o.lost }

// Tree gives visit each entry of the tree id, in the order of git.
func (o *Objects) Tree(id string, visit func(name string, mode uint32, id string) error) error {
	t, err := o.tree(id, maxTrees)
	for err == nil {
		var e treeEntry
		if e, err = t.next(); err != nil || e.name == "" {
			break
		}
		err = visit(e.name, e.mode, e.id)
	}
	return err
}

// tree is the tree id, of which room holds all.
func (o *Objects) tree(id string, room int64) (t tree, err error) {
	size, err := o.open(id, "tree")
	if err != nil {
		return t, err
	}
	if size > room {
		return t, TooMuch(fmt.Sprintf("has directories whose lists take over %d MiB", maxTrees>>20))
	}
	t = tree{b: make([]byte, size), n: len(id) / 2}
	if _, err := io.ReadFull(body{o}, t.b); err != nil {
		o.lost = fmt.Errorf("tree %s: %w", id, err)
		return t, o.lost
	}
	return t, nil
}

// Blob is the size of the blob id, and what reads it until the next object is asked for.
func (o *Objects) Blob(id string) (int64, io.Reader, error) {
	size, err := o.open(id, "blob")
	return size, body{o}, err
}

// Tag is Blob for the object of a tag.
func (o *Objects) Tag(id string) (int64, io.Reader, error) {
	size, err := o.open(id, "tag")
	return size, body{o}, err
}

// The most that a Commit holds of its texts, and of its parents. What is more is only counted.
const (
	MaxIdent   = 4 << 10
	MaxMessage = 64 << 10
	MaxParents = 1000
)

// Text is a text of a commit, or the start of one that is too long. Size is how many bytes all of it has.
type Text struct {
	Text string
	Size int64
}

// Cut reports whether t lacks its end.
func (t Text) Cut() bool { return t.Size > int64(len(t.Text)) }

// Commit is what a commit object holds. Author and Committer are the whole lines after these words, with the time. Headers is
// every other line above the message, each with its LF. git log shows next to none of them, but it reads the whole commit in the
// encoding that one can name.
type Commit struct {
	Tree              string
	Parents           []string // MaxParents of them at most
	AllParents        int      // how many it has
	Author, Committer Text
	Headers, Message  Text
}

// Who is the author without the time, and the time (Ident). There is none in a line that is cut.
func (c *Commit) Who() (who Text, when string) {
	if c.Author.Cut() {
		return c.Author, ""
	}
	name, when := Ident(c.Author.Text)
	return Text{name, int64(len(name))}, when
}

// Commit reads the commit id.
func (o *Objects) Commit(id string) (Commit, error) {
	var c Commit
	if _, err := o.open(id, "commit"); err != nil {
		return c, err
	}
	if err := o.commit(&c); err != nil {
		return Commit{}, fmt.Errorf("commit %s: %w", id, err)
	}
	return c, nil
}

// header is the next line above a commit's message: its start, and the size of all of it. It is empty for the blank line that
// ends the header, and at the end of an object that has no message.
func (o *Objects) header() (string, int64, error) {
	var line []byte
	for size := int64(0); ; {
		b, err := o.out.ReadSlice('\n')
		if o.left -= int64(len(b)); o.left < 0 || err != nil && err != bufio.ErrBufferFull { // git's answer has another size than it says
			o.lost = io.ErrUnexpectedEOF
			return "", 0, o.lost
		}
		if err == nil {
			b = b[:len(b)-1]
		}
		size += int64(len(b))
		line = append(line, b[:min(len(b), MaxMessage-len(line))]...)
		if err == nil {
			if o.left == 0 && size > 0 { // its LF was the one after the object
				return "", 0, errors.New("its header ends in the middle of a line")
			}
			return string(line), size, nil
		}
	}
}

func (o *Objects) commit(c *Commit) error {
	line, _, err := o.header()
	if err != nil {
		return err
	}
	id, ok := strings.CutPrefix(line, "tree ")
	if c.Tree = strings.ToLower(id); !ok || !isID(c.Tree) { // git takes capitals too, and so does a push
		return errors.New("it doesn't start with its tree")
	}
	var size int64
	for ; ; c.AllParents++ {
		if line, size, err = o.header(); err != nil {
			return err
		}
		if id, ok = strings.CutPrefix(line, "parent "); !ok {
			break
		}
		if id = strings.ToLower(id); !isID(id) {
			return errors.New("a parent of it has no id")
		}
		if c.AllParents < MaxParents {
			c.Parents = append(c.Parents, id)
		}
	}
	for _, who := range []struct {
		word string
		to   *Text
	}{{"author ", &c.Author}, {"committer ", &c.Committer}} {
		text, ok := strings.CutPrefix(line, who.word)
		if !ok {
			return fmt.Errorf("it has no %swhere git puts one", who.word)
		}
		*who.to = Text{text[:min(len(text), MaxIdent)], size - int64(len(who.word))}
		if line, size, err = o.header(); err != nil {
			return err
		}
	}
	var more []byte
	for size > 0 {
		c.Headers.Size += size + 1
		more = append(more, line...)
		more = append(more, '\n')
		more = more[:min(len(more), MaxMessage)]
		if line, size, err = o.header(); err != nil {
			return err
		}
	}
	c.Headers.Text = string(more)
	if o.left == 0 { // the header is all of it
		return nil
	}
	c.Message.Size = o.left - 1
	b := make([]byte, min(c.Message.Size, MaxMessage))
	if _, err := io.ReadFull(body{o}, b); err != nil {
		return err
	}
	c.Message.Text = string(b)
	return nil
}

var identTime = regexp.MustCompile(`^(.*>) (-?[0-9]{1,20} [+-][0-9]{4})$`)

// Ident splits an author's or a committer's line into who it was and when, in seconds since 1970 and with the time zone. when is
// empty for a line that git doesn't write so.
func Ident(line string) (who, when string) {
	if m := identTime.FindStringSubmatch(line); m != nil {
		return m[1], m[2]
	}
	return line, ""
}

// The types of a tree's entries. git takes any other one for a submodule, and a push gets that in.
const (
	ModeType = 0o170000
	ModeDir  = 0o040000
	ModeFile = 0o100000
	ModeLink = 0o120000
	ModeRepo = 0o160000 // a submodule: the id is a commit's in another repo
)

// ModeOdd marks a mode that the tree has with more digits than git writes. git reads the last 16 bits of one of any length, which are
// the rest of it here.
const ModeOdd = 1 << 16

// treeEntry is an entry of a tree. The zero one stands for none.
type treeEntry struct {
	mode     uint32
	name, id string
}

func (e treeEntry) isDir() bool { return e.mode&ModeType == ModeDir }

// key is what git sorts the entries of a tree by.
func (e treeEntry) key() string {
	if e.isDir() {
		return e.name + "/"
	}
	return e.name
}

// tree is a tree object that is read entry by entry.
type tree struct {
	b    []byte // what is left of it
	n    int    // an id's length in it
	last string // the key of the entry before
}

// next is the next entry, or the zero one at the end.
func (t *tree) next() (e treeEntry, err error) {
	if len(t.b) == 0 {
		return e, nil
	}
	bad := func(why string) (treeEntry, error) {
		return treeEntry{}, fmt.Errorf("its entry after %q %s", t.last, why)
	}
	mode, rest, _ := bytes.Cut(t.b, []byte{' '})
	if len(mode) == 0 {
		return bad("has no mode")
	}
	var odd uint32
	for _, c := range mode {
		if c < '0' || c > '7' {
			return bad("has no mode")
		}
		if e.mode = e.mode<<3 | uint32(c-'0'); e.mode >= ModeOdd {
			e.mode, odd = e.mode%ModeOdd, ModeOdd
		}
	}
	e.mode |= odd
	name, rest, nul := bytes.Cut(rest, []byte{0})
	if !nul || len(rest) < t.n {
		return bad("is cut")
	}
	e.name, e.id, t.b = string(name), hex.EncodeToString(rest[:t.n]), rest[t.n:]
	if e.name == "" || e.name == "." || e.name == ".." || strings.Contains(e.name, "/") {
		return bad(fmt.Sprintf("has the name %q", e.name))
	}
	k := e.key()
	if k <= t.last {
		return bad(fmt.Sprintf("is %q: git sorts them, and has each once", k))
	}
	t.last = k
	return e, nil
}

// Change is a path that two trees don't have alike: a file, a link or a submodule, or a directory whose name no other path
// shows. A tree that lacks it has the mode 0 and no id.
type Change struct {
	Path             Text // MaxPath of it at most
	OldMode, NewMode uint32
	OldID, NewID     string
}

// Side is what the old tree, 0, or the new one, 1, has of c.
func (c Change) Side(t int) (mode uint32, id string) {
	if t == 0 {
		return c.OldMode, c.OldID
	}
	return c.NewMode, c.NewID
}

// Broken is the error of a directory that isn't there, or that is only readable up to one of its entries.
type Broken struct {
	Path Text // as a Change has it
	ID   string
	Err  error // it can have a name that a task chose
}

func (b *Broken) Error() string { return b.Err.Error() }
func (b *Broken) Unwrap() error { return b.Err }

const (
	MaxPath  = 4 << 10
	maxTrees = 64 << 20 // what a comparison holds of trees at once
	maxDepth = 2048     // git's own bound on directories in each other (core.maxTreeDepth)
)

// TooMuch is the error of what has more than a review reads: what a branch has, in words that follow its name.
type TooMuch string

func (e TooMuch) Error() string { return string(e) }

// Changes gives visit each path that the trees old and new don't have alike, sorted by path. An empty id is no tree, so all of
// the other one's paths are new or gone. It reads a directory only if it differs, and a renamed file is one gone and one new. Two
// directories with the same entries can differ too, in zeros before a mode: then the path is the directory's, "." for the trees
// themselves. An error of visit's ends it, and so does a directory that can't be read (Broken).
func (o *Objects) Changes(old, new string, visit func(Change) error) error {
	return o.AllChanges(old, new, visit, func(b *Broken) error { return b })
}

// AllChanges is Changes, but broken gets each directory that can't be read. If that gives no error, it goes on after the directory.
func (o *Objects) AllChanges(old, new string, visit func(Change) error, broken func(*Broken) error) error {
	c := comparison{o: o, visit: visit, broken: broken}
	return c.dir(nil, [2]treeEntry{{mode: ModeDir, id: old}, {mode: ModeDir, id: new}}, 0, maxTrees)
}

// comparison is one run of AllChanges.
type comparison struct {
	o      *Objects
	visit  func(Change) error
	broken func(*Broken) error
	told   int // how often it called one of them
}

// pathOf is the path of what the comparison has at p, the start of it if it is long.
func pathOf(p []byte) Text {
	if len(p) == 0 {
		return Text{".", 1} // no entry has that name
	}
	return Text{string(p[:min(len(p), MaxPath)]), int64(len(p))}
}

// dir compares one directory. dir is its path with a "/" after it, and depth is how many it is in. All that are open share one
// array for their paths: 2048 names of 4 KiB in each other would take 8 GiB if each had its own.
func (c *comparison) dir(dir []byte, dirs [2]treeEntry, depth int, room int64) error {
	o, old, new, before := c.o, dirs[0], dirs[1], c.told
	self := bytes.TrimSuffix(dir, []byte{'/'})
	broken := func(id string, err error) error {
		c.told++
		return c.broken(&Broken{pathOf(self), id, err})
	}
	if depth > maxDepth {
		return TooMuch(fmt.Sprintf("has directories that are more than %d deep in each other", maxDepth))
	}
	var trees [2]tree
	if old.id != new.id {
		for i, d := range dirs {
			if d.id == "" {
				continue
			}
			var err error
			if trees[i], err = o.tree(d.id, room); err != nil {
				if _, much := err.(TooMuch); much || o.lost != nil {
					return err
				}
				return broken(d.id, err)
			}
			room -= int64(len(trees[i].b))
		}
	}
	own := old.mode != new.mode
	if one := old.id == "" || new.id == ""; one { // the paths in it have its name, if there are any
		own = old.mode|new.mode != ModeDir || len(trees[0].b)+len(trees[1].b) == 0
	}
	tell := func(path []byte, old, new treeEntry) error {
		c.told++
		return c.visit(Change{pathOf(path), old.mode, new.mode, old.id, new.id})
	}
	if own && depth > 0 {
		if err := tell(self, old, new); err != nil {
			return err
		}
	}
	var at [2]treeEntry
	step := func(i int) (err error) {
		if at[i], err = trees[i].next(); err != nil {
			err = fmt.Errorf("tree %s: %w", dirs[i].id, err)
		}
		return err
	}
	for i := range at {
		if err := step(i); err != nil {
			return broken(dirs[i].id, err)
		}
	}
	for at[0].name != "" || at[1].name != "" {
		pair := at // the entries of one name and kind
		switch k := [2]string{at[0].key(), at[1].key()}; {
		case at[1].name == "" || at[0].name != "" && k[0] < k[1]:
			pair[1] = treeEntry{}
		case at[0].name == "" || k[1] < k[0]:
			pair[0] = treeEntry{}
		}
		for i, e := range pair {
			if e.name != "" {
				if err := step(i); err != nil {
					return broken(dirs[i].id, err)
				}
			}
		}
		if pair[0] == pair[1] {
			continue
		}
		p := append(dir, cmp.Or(pair[0].name, pair[1].name)...)
		var err error
		if pair[0].isDir() || pair[1].isDir() {
			err = c.dir(append(p, '/'), pair, depth+1, room)
		} else {
			err = tell(p, pair[0], pair[1])
		}
		if err != nil {
			return err
		}
	}
	if c.told == before && old.id != new.id && old.id != "" && new.id != "" {
		return tell(self, old, new)
	}
	return nil
}
