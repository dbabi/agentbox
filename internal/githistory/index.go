package githistory

import (
	"bufio"
	"bytes"
	"cmp"
	"crypto/sha1"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"agentbox/internal/depreport"
	"agentbox/internal/gitdir"
	"agentbox/internal/wsfs"
)

// An index is the list of the staged files. It also has the ids of whole directories, and the next git commit takes these as they are. So
// each one has to be the directory that the staged files make. git itself says which files these are, and the reader here only says where
// the ids stand. The id of a directory anywhere else in the file makes the git dir unread. So does what could lead a git with other settings
// to other files: with index.threads it doesn't read on from one entry to the next.

const idSize = len(oid{})

// maxIndex is the most bytes of an index, with the file that has the rest of a split one, and of the names in each (a var: tests lower it).
var maxIndex int64 = 256 << 20

// entry is a staged file, link or submodule, or a whole directory in a sparse index.
type entry struct {
	name  string // with a "/" at the end for a directory
	mode  uint32
	id    oid
	stage int  // 0, or 1 to 3 in a conflict
	at    int  // where the id is in the index
	later bool // git add -N made it: it only announces the file, and no commit takes it
}

func (e entry) compare(o entry) int {
	return cmp.Or(strings.Compare(e.name, o.name), cmp.Compare(e.stage, o.stage))
}

func (e entry) isDir() bool { return e.mode == gitdir.ModeDir }

// checkIndex reads what is staged in p.
func (r *run) checkIndex(t *tree, p *repo) {
	why, err := r.readIndex(t, p)
	if err == nil {
		return
	}
	at := "index"
	if why == depreport.GitFailed {
		at = ""
	}
	p.fail(why, at)
	r.tell("%q: its index: %v", filepath.Join(t.root, p.dir), err)
}

func (r *run) readIndex(t *tree, p *repo) (why string, err error) {
	if !p.index {
		return "", nil
	}
	at := filepath.Join(p.dir, "index")
	b, err := wsfs.ReadFile(t.root, at, maxIndex)
	if err != nil {
		return depreport.BadIndex, err
	}
	x, err := parseIndex(b)
	if err != nil {
		return depreport.BadIndex, err
	}
	files, later := [][]byte{b}, x.later
	if name := "sharedindex." + x.shared.String(); x.shared != (oid{}) { // git looks for it in our own git dir, and then beside the index
		rest, err := wsfs.ReadFile(t.root, filepath.Join(p.dir, name), maxIndex-int64(len(b)))
		var more *parsed
		if err == nil {
			more, err = parseIndex(rest)
		}
		if err != nil {
			return depreport.BadIndex, fmt.Errorf("%s: %w", name, err)
		}
		files, later = append(files, rest), later || more.later
	}
	switch {
	case later && x.split:
		return depreport.BadIndex, errors.New("a split index with a file of git add -N, whose name can be in the other file")
	case p.sparse && later: // git can make a sparse index of such a one, and git 2.53 loses other files as it does
		return depreport.BadIndex, errors.New("a file of git add -N in a sparse checkout")
	case p.sparse && x.split: // one file changes entries of the other by their number, and git first takes whole directories there as one entry
		return depreport.BadIndex, errors.New("a split index in a sparse checkout")
	}
	var listed []entry
	if why, err := r.git(depreport.BadIndex, r.objects(p.store()), []string{"GIT_INDEX_FILE=" + filepath.Join(t.root, at)}, func(out io.Reader) (err error) {
		listed, err = staged(out)
		return err
	}, "ls-files", "--stage", "-z"); err != nil {
		return why, err
	}
	if p.staged, err = x.dirs(listed); err != nil {
		return depreport.BadIndex, err
	}
	places, err := r.checkDirs(p, x, b)
	if err == nil {
		err = p.store().noOther(files, places)
	}
	var bad *failure
	if errors.As(err, &bad) {
		return depreport.GitFailed, err
	}
	return depreport.BadIndex, err
}

// staged reads what git ls-files --stage -z prints.
func staged(out io.Reader) (l []entry, err error) {
	in := bufio.NewReader(out)
	for {
		line, err := in.ReadString(0)
		if err == io.EOF && line == "" {
			return l, nil
		}
		what, name, tab := strings.Cut(strings.TrimSuffix(line, "\x00"), "\t")
		f := strings.Split(what, " ")
		if err != nil || !tab || len(f) != 3 {
			return nil, fmt.Errorf("git lists %q", line)
		}
		mode, err1 := strconv.ParseUint(f[0], 8, 32)
		id, ok := parse(f[1])
		stage, err2 := strconv.ParseUint(f[2], 10, 2)
		if err1 != nil || !ok || err2 != nil {
			return nil, fmt.Errorf("git lists %q", line)
		}
		l = append(l, entry{name: name, mode: uint32(mode), id: id, stage: int(stage)})
	}
}

// parsed is what the file of an index has.
type parsed struct {
	entries []entry
	later   bool // git add -N made one of them
	split   bool
	shared  oid    // of the file with the rest of a split one
	table   []byte // the ids of directories, and
	tableAt int    // where that is in the file
}

// parseIndex finds the entries and the ids of directories in an index (gitformat-index). git refuses more than it does, and reads each index
// too.
func parseIndex(b []byte) (*parsed, error) {
	bad := func(format string, args ...any) (*parsed, error) {
		return nil, fmt.Errorf("its file: "+format, args...)
	}
	if len(b) < 12+idSize || string(b[:4]) != "DIRC" {
		return bad("no index of git's")
	}
	version, n, end, at := binary.BigEndian.Uint32(b[4:]), int(binary.BigEndian.Uint32(b[8:])), len(b)-idSize, 12
	if version < 2 || version > 4 || n > (end-at)/62 {
		return bad("version %d with %d entries", version, n)
	}
	x := &parsed{entries: make([]entry, 0, n)}
	starts, whole := make([]int, 0, n+1), make([]bool, 0, n) // of each entry, and whether it has all of its name
	last, names := "", int64(0)
	for i := range n {
		from := at
		if end-at < 64 {
			return bad("entry %d is cut", i)
		}
		e := entry{mode: binary.BigEndian.Uint32(b[at+24:]), id: oid(b[at+40 : at+60]), at: at + 40}
		flags := binary.BigEndian.Uint16(b[at+60:])
		e.stage = int(flags >> 12 & 3)
		if at += 62; flags&0x4000 != 0 { // with more of them
			e.later = b[at]&0x20 != 0
			x.later = x.later || e.later
			at += 2
		}
		kept := ""
		if version == 4 {
			strip, size := varint(b[at:end])
			if size == 0 || strip > uint64(len(last)) {
				return bad("entry %d has no right name", i)
			}
			kept, at = last[:len(last)-int(strip)], at+size
		}
		nul := bytes.IndexByte(b[at:end], 0)
		if nul < 0 {
			return bad("the name of entry %d has no end", i)
		}
		if names += int64(len(kept) + nul); names > maxIndex {
			return bad("its names take over %d bytes", maxIndex)
		}
		e.name = kept + string(b[at:at+nul])
		if int(flags&0xfff) != min(len(e.name), 0xfff) {
			return bad("entry %d has a name of another length than it says", i)
		}
		if at += nul + 1; version < 4 {
			at += (8 - (at-from)%8) % 8
		}
		last = e.name
		x.entries, starts, whole = append(x.entries, e), append(starts, from), append(whole, version < 4 || kept == "")
	}
	starts = append(starts, at)
	// With threads git looks for EOIE at this one place, whatever the bytes there are part of. It says where the extensions start, and one
	// of them can say where entries start.
	tail := max(0, end-12-idSize)
	ends := string(b[tail:tail+4]) == "EOIE"
	for end-at >= 8 {
		name, size := string(b[at:at+4]), int(binary.BigEndian.Uint32(b[at+4:]))
		if at += 8; size > end-at {
			return bad("the extension %q is cut", name)
		}
		data := b[at : at+size]
		switch name {
		case "TREE": // of two, git takes the last one
			x.table, x.tableAt = data, at
		case "link":
			if size < idSize {
				return bad("it doesn't say which file has the rest")
			}
			x.split, x.shared = true, oid(data[:idSize])
		case "EOIE":
			if at-8 != tail || size != 4+idSize || int(binary.BigEndian.Uint32(data)) != starts[n] {
				return bad("its entries end somewhere else than it says")
			}
			ends = false
		case "IEOT":
			i := 0
			for t := data[min(4, size):]; len(t) >= 8; t = t[8:] {
				if i >= n || int(binary.BigEndian.Uint32(t)) != starts[i] || !whole[i] {
					return bad("its table of entries is wrong")
				}
				i += int(binary.BigEndian.Uint32(t[4:]))
			}
			if i != n {
				return bad("its table of entries has another number of them")
			}
		}
		at += size
	}
	if ends {
		return bad("something in it says where its entries end")
	}
	return x, nil
}

// varint is a number as git packs one, and how many bytes that takes: 0 if there is none.
func varint(b []byte) (n uint64, size int) {
	for i, c := range b[:min(len(b), 5)] {
		if n = n<<7 + uint64(c&127); c&128 == 0 {
			return n, i + 1
		}
		n++
	}
	return 0, 0
}

// dir is a directory of what is staged.
type dir struct {
	items []item // sorted as git sorts a tree
	count int    // of the entries of the index below it: a directory in a sparse one is one
	part  bool   // a path below it is in conflict or only announced, so a commit takes no such directory
	id    oid    // of the tree that git makes of it now
	was   oid    // another tree that is the same but for old modes, once one is known
}

type item struct {
	name  string
	mode  uint32
	id    oid
	clash bool // it is in conflict, so it has no single mode and id
	later bool // as in entry
	dir   *dir
}

func (i item) key() string {
	if i.dir != nil {
		return i.name + "/"
	}
	return i.name
}

// emptyTree is the id of a directory with nothing in it. git knows it without having it.
var emptyTree = oid(must(parse("4b825dc642cb6eb9a060e54bf8d69288fbee4904")))

func must(o oid, _ bool) oid { return o }

// dirs makes the directories of what git lists, which has to be what the file has.
func (x *parsed) dirs(listed []entry) (*dir, error) {
	sparse := map[string]bool{}
	i := 0
	for _, e := range x.entries {
		as := entry{name: e.name, mode: e.mode, id: e.id, stage: e.stage}
		switch {
		case x.split && !e.isDir(): // git puts the two files together, and leaves out a name that ourConfig refuses
			if n, ok := slices.BinarySearchFunc(listed, e, entry.compare); e.name != "" && (!ok || listed[n] != as) {
				return nil, fmt.Errorf("git doesn't read %q", e.name)
			}
		case e.isDir() && !x.split && strings.HasSuffix(e.name, "/"):
			for i < len(listed) && strings.HasPrefix(listed[i].name, e.name) {
				i++
			}
			sparse[e.name] = true
		case i == len(listed) || listed[i] != as:
			return nil, fmt.Errorf("git reads another file than %q", e.name)
		default:
			listed[i].later = e.later // which git doesn't list
			i++
		}
	}
	if !x.split && i != len(listed) {
		return nil, fmt.Errorf("git reads one more file, %q", listed[i].name)
	}
	for i, e := range listed {
		switch e.mode {
		case gitdir.ModeFile | 0o644, gitdir.ModeFile | 0o755, gitdir.ModeLink, gitdir.ModeRepo:
		default:
			return nil, fmt.Errorf("%q has the mode %o", e.name, e.mode)
		}
		if i > 0 && listed[i-1].compare(e) >= 0 {
			return nil, fmt.Errorf("%q isn't in git's order", e.name)
		}
		if i > 0 && listed[i-1].name == e.name && listed[i-1].stage == 0 {
			return nil, fmt.Errorf("%q is there twice", e.name)
		}
	}
	return makeDir(listed, 0, sparse)
}

// makeDir makes the directory of l, whose names have it as their first n bytes.
func makeDir(l []entry, n int, sparse map[string]bool) (*dir, error) {
	d := &dir{}
	for len(l) > 0 {
		e, i := l[0], 1
		name, _, below := strings.Cut(e.name[n:], "/")
		if name == "" || name == "." || name == ".." {
			return nil, fmt.Errorf("%q is no path", e.name)
		}
		it := item{name: name, mode: e.mode, id: e.id, later: !below && e.later}
		if below {
			prefix := e.name[:n+len(name)+1]
			for i < len(l) && strings.HasPrefix(l[i].name, prefix) {
				i++
			}
			sub, err := makeDir(l[:i], len(prefix), sparse)
			if err != nil {
				return nil, err
			}
			if sparse[prefix] {
				sub.count = 1
			}
			it.dir, it.mode, it.id = sub, gitdir.ModeDir, sub.id
			d.count += sub.count
			d.part = d.part || sub.part
			if _, both := slices.BinarySearchFunc(d.items, name, func(i item, name string) int { return strings.Compare(i.key(), name) }); both {
				return nil, fmt.Errorf("%q is a file and a directory", prefix)
			}
		} else {
			for i < len(l) && l[i].name == e.name {
				i++
			}
			d.count += i
			it.clash = e.stage != 0
			d.part = d.part || it.clash || it.later
		}
		d.items, l = append(d.items, it), l[i:]
	}
	var tree bytes.Buffer
	for _, i := range d.items {
		fmt.Fprintf(&tree, "%o %s\x00%s", i.mode, i.name, i.id[:])
	}
	h := sha1.New()
	fmt.Fprintf(h, "tree %d\x00", tree.Len())
	h.Write(tree.Bytes())
	d.id = oid(h.Sum(nil))
	return d, nil
}

// checkDirs compares each id of a directory in the index of p with what is staged there. places is where these ids are.
func (r *run) checkDirs(p *repo, x *parsed, b []byte) (places map[int]bool, err error) {
	places = map[int]bool{}
	for _, e := range x.entries {
		if !e.isDir() {
			continue
		}
		d := p.staged
		for _, name := range strings.Split(strings.TrimSuffix(e.name, "/"), "/") {
			d = d.sub(name)
		}
		if ok, err := r.is(p, e.id, d); err != nil || !ok {
			return nil, cmp.Or(err, fmt.Errorf("it has another directory for %q", e.name))
		}
		places[e.at] = true
	}
	if x.table == nil {
		return places, nil
	}
	t := &table{r: r, p: p, b: x.table, at: x.tableAt, places: places}
	return places, t.node(func(string) *dir { return p.staged }, 0)
}

// sub is the directory called name in d, or nil.
func (d *dir) sub(name string) *dir {
	if d == nil {
		return nil
	}
	i, ok := slices.BinarySearchFunc(d.items, name+"/", func(i item, key string) int { return strings.Compare(i.key(), key) })
	if !ok {
		return nil
	}
	return d.items[i].dir
}

// table reads the extension TREE.
type table struct {
	r      *run
	p      *repo
	b      []byte // what is left of it
	at     int    // and where that is in the index
	places map[int]bool
}

func (t *table) take(n int) []byte {
	b := t.b[:n]
	t.b, t.at = t.b[n:], t.at+n
	return b
}

// line is what comes before the next end, which it takes too.
func (t *table) line(end byte) (string, error) {
	i := bytes.IndexByte(t.b, end)
	if i < 0 {
		return "", errors.New("its table of directories is cut")
	}
	return string(t.take(i + 1)[:i]), nil
}

const maxDirs = 4096 // in each other

// node reads the next directory with all that are in it. of gives what is staged at a name, nil for nothing.
func (t *table) node(of func(name string) *dir, depth int) error {
	name, err := t.line(0)
	if err != nil {
		return err
	}
	line, err := t.line('\n')
	if err != nil {
		return err
	}
	var count, subs int // git takes 32 bits of each, so one below 0 can be another number there
	if _, err := fmt.Sscanf(line, "%d %d", &count, &subs); err != nil || line != fmt.Sprintf("%d %d", count, subs) || count < -1 || subs < 0 || depth > maxDirs {
		return fmt.Errorf("its table of directories has the line %q", line)
	}
	d := of(name)
	if count >= 0 {
		if len(t.b) < idSize {
			return errors.New("its table of directories is cut")
		}
		at := t.at
		id := oid(t.take(idSize))
		ok := d == nil && count == 0 && id == emptyTree // a tree of git's can have an empty directory, and an index can't
		if d != nil && count == d.count {
			if ok, err = t.r.is(t.p, id, d); err != nil {
				return err
			}
		}
		if !ok {
			return fmt.Errorf("its table has another directory for %q", name)
		}
		t.places[at] = true
	}
	for range subs {
		if err := t.node(d.sub, depth+1); err != nil {
			return err
		}
	}
	return nil
}

// is reports whether the tree id is the directory d. git wrote modes such as 100664 long ago, which are 100644 in an index.
func (r *run) is(p *repo, id oid, d *dir) (bool, error) {
	switch {
	case d == nil || d.part:
		return false, nil
	case id == d.id || id == d.was:
		return true, nil
	}
	x := r.reader(p.store())
	i, no := 0, errors.New("another directory")
	err := x.Tree(id.String(), func(name string, mode uint32, sub string) error {
		o, _ := parse(sub)
		if mode&gitdir.ModeType == gitdir.ModeDir && o == emptyTree {
			return nil // which no index has
		}
		if i == len(d.items) {
			return no
		}
		it := d.items[i]
		i++
		if it.name != name || it.mode != nowMode(mode) {
			return no
		}
		if it.dir != nil {
			if ok, err := r.is(p, o, it.dir); err != nil || !ok {
				return cmp.Or(err, no)
			}
			return nil
		}
		if it.id != o {
			return no
		}
		return nil
	})
	if lost := x.lost(); lost != nil {
		return false, lost
	}
	if err != nil || i != len(d.items) {
		return false, nil
	}
	d.was = id
	return true, nil
}

// nowMode is the mode that an index has for one of a tree.
func nowMode(m uint32) uint32 {
	switch m & gitdir.ModeType {
	case gitdir.ModeFile:
		if m&0o100 != 0 {
			return gitdir.ModeFile | 0o755
		}
		return gitdir.ModeFile | 0o644
	case gitdir.ModeLink:
		return gitdir.ModeLink
	case gitdir.ModeDir:
		return gitdir.ModeDir
	}
	return gitdir.ModeRepo
}

// treeSet finds the ids of trees in a file: has is a bit for each three bytes that one starts with.
type treeSet struct {
	ids []oid
	has []uint64
}

func (s *store) trees3() *treeSet {
	if s.treeSet == nil {
		t := &treeSet{append(slices.Clone(s.trees), emptyTree), make([]uint64, 1<<24/64)}
		slices.SortFunc(t.ids, oid.compare)
		for _, o := range t.ids {
			n := int(o[0])<<16 | int(o[1])<<8 | int(o[2])
			t.has[n/64] |= 1 << (n % 64)
		}
		s.treeSet = t
	}
	return s.treeSet
}

// noOther is an error if one of files, the first of which is the index, has the id of a directory of s at another place than places.
func (s *store) noOther(files [][]byte, places map[int]bool) error {
	t := s.trees3()
	for f, b := range files {
		for i := 0; i+idSize <= len(b); i++ {
			if n := int(b[i])<<16 | int(b[i+1])<<8 | int(b[i+2]); t.has[n/64]&(1<<(n%64)) == 0 || f == 0 && places[i] {
				continue
			}
			if o := oid(b[i : i+idSize]); has(t.ids, o) {
				return fmt.Errorf("it has the directory %s at byte %d of file %d, where nothing says which one that is", o, i, f+1)
			}
		}
	}
	return nil
}
