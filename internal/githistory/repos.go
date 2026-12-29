package githistory

import (
	"bufio"
	"compress/zlib"
	"context"
	"crypto/sha1"
	"errors"
	"io"
	"io/fs"
	"path"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"agentbox/internal/controlpaths"
	"agentbox/internal/depreport"
	"agentbox/internal/gitdir"
	"agentbox/internal/wsfs"
)

// tree is one of the two trees, and its git dirs in the order of a walk.
type tree struct {
	root   string
	repos  []*repo
	at     map[string]*repo
	stores []*store // that these use
	roots  controlpaths.Roots
	works  map[string][]string // of work
}

// repo is a git dir.
type repo struct {
	dir    string
	number int // its place among those of the tree
	refs   gitdir.Dir
	common *repo // the one with its branches and its objects: another one for a linked worktree, whose commondir file says so
	own    store // what is in its own objects/
	leads  bool  // it has a commondir
	index  bool  // it has one
	sparse bool  // it can have the patterns of a sparse checkout. Without them no setting makes git use a sparse index
	staged *dir  // once its index is checked

	unread, at string // why nobody reads it, as in depreport.GitDir
}

func (p *repo) store() *store { return &p.common.own }

func (p *repo) fail(why, at string) {
	if p.unread == "" {
		p.unread, p.at = why, at
	}
}

// repos finds the git dirs of the tree at root, and checks each object that has a file of its own. It reads none past end.
func repos(root string, end time.Time) (*tree, error) {
	l := &wsfs.Limit{Ctx: context.Background(), Entries: wsfs.MaxEntries}
	roots, err := controlpaths.FindRootsIn(l, root, func(string, int) error { return nil })
	if err != nil {
		return nil, err
	}
	t := &tree{root: root, at: map[string]*repo{}, roots: roots}
	var in []*repo // that the walk is in now
	z := &inflater{from: bufio.NewReader(nil), buf: make([]byte, 64<<10), end: end}
	err = l.Walk(root, func(e wsfs.Entry) error {
		for len(in) > 0 {
			if _, below := controlpaths.Under(e.Rel, in[len(in)-1].dir); below {
				break
			}
			in = in[:len(in)-1]
		}
		for _, p := range in { // all of them: a git dir that a task made in another one's objects hides none of these
			rest, _ := controlpaths.Under(e.Rel, p.dir)
			if err := p.take(e, rest, z); err != nil {
				return err
			}
		}
		if !e.IsDir() || !roots.IsGitDir(e.Rel) {
			return nil
		}
		p := &repo{dir: e.Rel, number: len(t.repos)}
		p.common, p.own = p, store{in: t, name: e.Rel, path: filepath.Join(root, e.Rel, "objects")}
		t.at[e.Rel], t.repos, in = p, append(t.repos, p), append(in, p)
		return e.Keep(len(e.Rel) + controlpaths.EntryCost)
	})
	if err != nil {
		return nil, err
	}
	for _, p := range t.repos {
		if p.refs.SHA256() { // git finds no object there, and says nothing
			p.fail(depreport.BadFormat, "")
		}
		if p.leads {
			if p.common = t.at[roots.Leads[path.Join(p.dir, "commondir")]]; p.common == nil || p.own.there {
				p.common = p
				p.fail(depreport.Elsewhere, "commondir")
				continue
			}
		}
		s := p.store()
		if s.users = append(s.users, p); len(s.users) == 1 {
			t.stores = append(t.stores, s)
		}
	}
	return t, nil
}

// take reads e, at rest below p.
func (p *repo) take(e wsfs.Entry, rest string, z *inflater) error {
	top, below, _ := strings.Cut(rest, "/")
	switch {
	case top == "objects":
		return p.own.take(e, below, z)
	case rest == "commondir":
		p.leads = true
	case rest == "index":
		p.index = true
	case rest == "info/sparse-checkout", rest == "info" && !e.IsDir(): // a link can lead to a directory with that file
		p.sparse = true
	default:
		return p.refs.Take(e, rest)
	}
	return nil
}

// store is the objects of a git dir. commits, tags and trees are the ids of what it has, sorted.
type store struct {
	in         *tree
	name, path string // of the git dir in its tree, and of the objects on the disk
	there      bool
	packs      map[string]int // by their names less the ending: 1 for the index of a pack, and 2 more for the pack
	size       int64          // of all these
	midx       bool           // there is an index of several packs, and here
	graph      string         // a table of commits
	spent      time.Duration  // on objects that have a file of their own
	users      []*repo

	commits, tags, trees []oid
	treeSet              *treeSet

	unread, at string
}

func (s *store) fail(why, at string) {
	if s.unread == "" {
		s.unread, s.at = why, at
	}
}

var (
	isFan    = regexp.MustCompile(`^[0-9a-f]{2}$`)
	isObject = regexp.MustCompile(`^([0-9a-fA-F]{38}|[0-9a-fA-F]{62})$`)
	isPack   = regexp.MustCompile(`(?s)^(.*)\.(idx|pack)$`)
	longName = regexp.MustCompile(`^pack-[0-9a-f]{64}$`)
)

// take reads e, at rest below the objects. git goes by the names here, so whatever has one that git reads must be what git writes there. It
// never reads the others.
func (s *store) take(e wsfs.Entry, rest string, z *inflater) error {
	name := path.Join("objects", rest)
	dir, file := path.Split(rest)
	dir = strings.TrimSuffix(dir, "/")
	regular := e.Mode.IsRegular()
	switch {
	case s.unread != "":
	case e.Mode&fs.ModeSymlink != 0:
		s.fail(depreport.Elsewhere, name)
	case !e.IsDir() && !regular, rest == "" && regular:
		s.fail(depreport.BadObjects, name)
	case rest == "":
		s.there = true
	case isFan.MatchString(dir) && isObject.MatchString(file):
		switch {
		case len(file) == 62:
			s.fail(depreport.BadFormat, name)
		case !regular:
			s.fail(depreport.BadObjects, name)
		default:
			return s.object(e, dir+file, name, z)
		}
	case rest == "pack/multi-pack-index.d":
		s.fail(depreport.BadTable, name) // git 2.47 and later can keep several there, which nothing here checks
	case rest == "info/alternates" && !regular:
		s.fail(depreport.BadObjects, name)
	case rest == "info/alternates":
		if e.Size > 0 {
			s.fail(depreport.Elsewhere, name)
		}
	case rest == "pack/multi-pack-index":
		s.midx = true
	case rest == "info/commit-graph", rest == "info/commit-graphs/commit-graph-chain":
		if s.graph != "" { // git checks only the first, and goes by the chain once that one is gone
			s.fail(depreport.BadTable, name)
		}
		s.graph = name
	case dir == "pack" && regular:
		m := isPack.FindStringSubmatch(file)
		if m == nil {
			return nil
		}
		if longName.MatchString(m[1]) {
			s.fail(depreport.BadFormat, name)
			return nil
		}
		if s.packs == nil {
			s.packs = map[string]int{}
		}
		bit := 1
		if m[2] == "pack" {
			bit = 2
		}
		s.packs[m[1]] |= bit
		s.size += e.Size
		return e.Keep(len(m[1]) + controlpaths.EntryCost)
	}
	return nil
}

// object checks that e holds the object id and nothing else.
func (s *store) object(e wsfs.Entry, id, name string, z *inflater) error {
	f, err := e.Open()
	if err != nil {
		return err
	}
	defer f.Close()
	begin := time.Now()
	end := begin.Add(gitTime - s.spent)
	if z.end.Before(end) {
		end = z.end
	}
	switch got, err := z.sum(f, end); {
	case errors.Is(err, errSlow):
		s.fail(depreport.GitFailed, "")
	case err != nil || got.String() != id:
		s.fail(depreport.BadObjects, name)
	}
	s.spent += time.Since(begin)
	return nil
}

// inflater reads objects that have a file of their own, one after another.
type inflater struct {
	from *bufio.Reader
	z    io.ReadCloser
	buf  []byte
	end  time.Time // it reads none past that
}

var (
	errSlow  = errors.New("the objects take too long to read")
	isHeader = regexp.MustCompile(`^(?:commit|tree|blob|tag) (0|[1-9][0-9]*)\x00`)
)

// sum is the id of the object in f. It is an error if f isn't as git writes one, or at end.
func (z *inflater) sum(f io.Reader, end time.Time) (id oid, err error) {
	if z.from.Reset(f); z.z == nil {
		z.z, err = zlib.NewReader(z.from)
	} else {
		err = z.z.(zlib.Resetter).Reset(z.from, nil)
	}
	if err != nil {
		return id, err
	}
	h := sha1.New()
	size, first := int64(0), true
	for err == nil {
		if time.Now().After(end) {
			return id, errSlow
		}
		var n int
		if first { // all of the header is in it
			n, err = io.ReadAtLeast(z.z, z.buf, 32)
			if err == io.ErrUnexpectedEOF {
				err = io.EOF
			}
			m := isHeader.FindSubmatch(z.buf[:n])
			if m == nil {
				return id, errors.New("it doesn't start as an object")
			}
			said, perr := strconv.ParseInt(string(m[1]), 10, 63)
			if perr != nil {
				return id, perr
			}
			size, first = said+int64(len(m[0])), false
		} else {
			n, err = z.z.Read(z.buf)
		}
		h.Write(z.buf[:n])
		size -= int64(n)
	}
	if err != io.EOF {
		return id, err
	}
	if _, more := z.from.ReadByte(); more != io.EOF || size != 0 {
		return id, errors.New("it has another size than it says, or something after it")
	}
	return oid(h.Sum(nil)), nil
}
