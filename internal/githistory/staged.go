package githistory

import (
	"crypto/sha1"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"path"
	"regexp"
	"slices"
	"strings"
	"syscall"

	"agentbox/internal/gitdir"
	"agentbox/internal/shown"
	"agentbox/internal/wsfs"
)

const lineRoom = 4 << 10 // with less room than that nothing is read any more, only counted

// extra makes the text of one git dir for what it holds in no commit: what is staged and in no file of a work tree, new tags, and refs
// that name no commit.
type extra struct {
	r    *run
	t    *tree
	p    *repo
	work []string // what comes before the path of a file in each work tree
	room int
	left int64 // what there was no room for
	b    strings.Builder
	piece
}

// extras makes a piece for each git dir of now, within room.
func (r *run) extras(was, now *tree, old *known, room int) ([]piece, error) {
	out, work, tags := make([]piece, len(now.repos)), now.work(), map[oid]bool{}
	for i, p := range now.repos {
		if p.unread != "" {
			continue
		}
		before := was.at[p.dir]
		if before != nil && before.store().unread != "" {
			before = nil
		}
		e := &extra{r: r, t: now, p: p, work: work[p.dir], room: room}
		if err := e.make(before, old, tags); err != nil {
			return nil, err
		}
		room, out[i] = e.room, e.piece
	}
	return out, nil
}

// work finds the work trees of each git dir: the directory of the .git that it is, and of each .git that leads to it.
func (t *tree) work() map[string][]string {
	if t.works != nil {
		return t.works
	}
	work := map[string][]string{}
	add := func(at, dir string) {
		if above, name := path.Split(at); name == ".git" {
			work[dir] = append(work[dir], above)
		}
	}
	for _, p := range t.repos {
		add(p.dir, p.dir)
	}
	for _, at := range slices.Sorted(maps.Keys(t.roots.Leads)) {
		add(at, t.roots.Leads[at])
	}
	t.works = work
	return work
}

func (e *extra) reader() *reader { return e.r.reader(e.p.store()) }

// add takes text if there is room for it. not is whether it names something and doesn't show it.
func (e *extra) add(text string, not bool) bool {
	n := cost(text)
	if n > e.room {
		return false
	}
	e.room -= n
	e.b.WriteString(text)
	if not {
		e.notShown++
	}
	return true
}

// must is add for a text that nothing shorter stands for.
func (e *extra) must(text string, not bool) {
	if !e.add(text, not) {
		e.left++
	}
}

func (e *extra) make(was *repo, old *known, tags map[oid]bool) error {
	p, top := e.p, ""
	head, ok := p.refs.Head(&p.common.refs)
	if head != "" {
		x := e.reader()
		c, err := x.Commit(head)
		if lost := x.lost(); lost != nil {
			return lost
		}
		top, ok = c.Tree, err == nil
	}
	if !ok {
		e.must("HEAD can't be read, so all that is staged counts as new\n", true)
		top = ""
	}
	if err := e.compare(top, p.staged, ""); err != nil { // for git no index is an empty one
		return err
	}
	for _, o := range p.store().tags {
		if has(old.tags, o) || tags[o] {
			continue
		}
		tags[o] = true
		if err := e.tag(o.String()); err != nil {
			return err
		}
	}
	var before *gitdir.Dir
	if was != nil {
		before = &was.refs
	}
	named := gitdir.Named(before, &p.refs)
	for _, ref := range slices.Sorted(maps.Keys(named)) {
		if of, err := e.reader().of(named[ref]); err != nil {
			return err
		} else if of != "" {
			e.must(shown.Line("ref", of+", "+shown.Not, ref, false), true)
		}
	}
	if e.left > 0 {
		fmt.Fprintf(&e.b, "not shown, because there is no room here: %d more staged files, tags or refs\n", e.left)
	}
	e.text, e.notShown = e.b.String(), e.notShown+e.left
	return nil
}

// compare shows each path below prefix that is staged as neither the tree was of HEAD nor a work tree has it. now is the same directory in the
// index, nil if nothing below it is staged.
func (e *extra) compare(was string, now *dir, prefix string) error {
	var olds, news []item
	if now != nil {
		news = now.items
	}
	if was != "" {
		x := e.reader()
		err := x.Tree(was, func(name string, mode uint32, id string) error {
			i := item{name: name, mode: nowMode(mode)}
			if i.id, _ = parse(id); i.mode == gitdir.ModeDir {
				i.dir = &dir{}
			}
			olds = append(olds, i)
			return nil
		})
		if lost := x.lost(); lost != nil {
			return lost
		}
		if err != nil {
			at := path.Clean(prefix)
			line, err := x.unreadDir(&gitdir.Broken{Path: gitdir.Text{Text: at, Size: int64(len(at))}, ID: was})
			if err != nil {
				return err
			}
			e.must(line, true)
			olds = nil
		}
	}
	for len(olds)+len(news) > 0 {
		first := 0
		switch {
		case len(news) == 0:
			first = -1
		case len(olds) == 0:
			first = 1
		default:
			first = strings.Compare(olds[0].key(), news[0].key())
		}
		var o, n item
		if first <= 0 {
			o, olds = olds[0], olds[1:]
		}
		if first >= 0 {
			n, news = news[0], news[1:]
		}
		if err := e.path(o, n, prefix); err != nil {
			return err
		}
	}
	return nil
}

// path does that for one name: HEAD has was there and the index has now. One that isn't there has no name.
func (e *extra) path(was, now item, prefix string) error {
	rel := prefix + max(was.name, now.name)
	if now.later && was.name != "" { // the next commit deletes what HEAD has there
		if err := e.path(was, item{}, prefix); err != nil {
			return err
		}
		was = item{}
	}
	switch {
	case now.clash:
		e.must(shown.Line("staged", "in conflict, "+shown.Not, rel, false), true)
		return nil
	case was.dir != nil || now.dir != nil:
		if now.dir == nil {
			if ok, err := e.there(rel, true); err != nil || !ok {
				return err
			}
		} else if was.dir != nil && was.id == now.id && !now.dir.part {
			return nil
		}
		top := ""
		if was.dir != nil {
			top = was.id.String()
		}
		return e.compare(top, now.dir, rel+"/")
	case was.mode == now.mode && was.id == now.id:
		return nil
	case now.name == "":
		if ok, err := e.there(rel, was.mode == gitdir.ModeRepo); err != nil || !ok {
			return err
		}
	default:
		if ok, err := e.inWork(now, rel, true); err != nil || ok { // the list of files shows it only in those that have it
			return err
		}
	}
	if e.room < lineRoom {
		e.left++
		return nil
	}
	g := gitdir.Change{Path: gitdir.Text{Text: rel, Size: int64(len(rel))}}
	if was.name != "" {
		g.OldMode, g.OldID = was.mode, was.id.String()
	}
	if now.name != "" {
		g.NewMode, g.NewID = now.mode, now.id.String()
	}
	c, err := shown.ChangeOf(g, e.reader().blob)
	if err != nil {
		return err
	}
	if !e.add("staged, "+c.Lines(rel), c.Hidden || c.Item != "") {
		c.Hidden, c.Text = true, ""
		e.must("staged, "+c.Lines(rel), true)
	}
	return nil
}

// notThere reports whether err says that no such file is there: only then has a work tree another state than the index.
func notThere(err error) bool {
	return slices.ContainsFunc([]error{fs.ErrNotExist, syscall.ENOTDIR, syscall.ELOOP, syscall.ENAMETOOLONG, wsfs.ErrNotRegular}, func(is error) bool {
		return errors.Is(err, is)
	})
}

// look counts one more look at a work tree. It is false once there were too many: then a list says more than it has to, and never less.
func (r *run) look() bool {
	r.looks--
	return r.looks >= 0
}

// there reports whether a work tree has a directory at rel, or if dir is false anything else.
func (e *extra) there(rel string, dir bool) (bool, error) {
	if len(e.work) == 0 {
		return e.p.index, nil // then no list of files shows what the index lacks. A bare repo has no index, and lacks nothing
	}
	for _, above := range e.work {
		if !e.r.look() {
			return true, nil
		}
		m, err := wsfs.Lstat(e.t.root, above+rel)
		if err == nil && m.IsDir() == dir {
			return true, nil
		}
		if err != nil && !notThere(err) {
			return false, err
		}
	}
	return false, nil
}

// inWork reports whether one of the work trees has at rel what is staged there, or if all is set, whether each one does.
func (e *extra) inWork(i item, rel string, all bool) (ok bool, err error) {
	for _, above := range e.work {
		if !e.r.look() {
			return false, nil
		}
		if ok, err = e.isAt(i, above+rel); err != nil || ok != all {
			return ok, err
		}
	}
	return ok, nil
}

// isAt reports whether the work tree has i at the path at.
func (e *extra) isAt(i item, at string) (bool, error) {
	switch i.mode {
	case gitdir.ModeLink:
		to, ok := e.t.roots.Links[at]
		return ok && blobID(int64(len(to)), strings.NewReader(to)) == i.id, nil
	case gitdir.ModeRepo:
		sub := e.t.at[at+"/.git"]
		if sub == nil {
			sub = e.t.at[e.t.roots.Leads[at+"/.git"]]
		}
		if sub == nil {
			return false, nil
		}
		id, _ := sub.refs.Head(&sub.common.refs)
		return id == i.id.String(), nil
	}
	return e.isFile(i, at)
}

// isFile reports whether the file at is the staged one i.
func (e *extra) isFile(i item, at string) (bool, error) {
	f, err := wsfs.Open(e.t.root, at)
	if err != nil {
		if notThere(err) {
			err = nil
		}
		return false, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil || (st.Mode()&0o100 != 0) != (i.mode&0o100 != 0) {
		return false, err
	}
	kind, size, err := e.reader().kind(i.id.String())
	if err != nil || kind == "blob" && size != f.Size || f.Size > e.r.compared {
		return false, err // past that much it counts as another file, which the text then names
	}
	e.r.compared -= f.Size
	return blobID(f.Size, f) == i.id, nil
}

// blobID is the id of the blob that from holds, all size bytes of it.
func blobID(size int64, from io.Reader) (id oid) {
	h := sha1.New()
	fmt.Fprintf(h, "blob %d\x00", size)
	if n, err := io.Copy(h, from); err == nil && n == size {
		id = oid(h.Sum(nil))
	}
	return id
}

// tag shows the object id of a tag, with all that it says.
func (e *extra) tag(id string) error {
	if e.room < lineRoom {
		e.left++
		return nil
	}
	x := e.reader()
	t, err := x.tag(id)
	if err != nil {
		return err
	}
	line := "tag " + id
	of, err := x.of(t.of)
	if err != nil {
		return err
	}
	if of != "" {
		line += " " + of + ", " + shown.Not
	}
	if t.Cut() {
		line += fmt.Sprintf(", the first %d of %d bytes", len(t.Text.Text), t.Size)
	}
	if !e.add(line+":\n"+shown.Indent(t.Text.Text), of != "") {
		e.must(fmt.Sprintf("tag %s, %d bytes, %s\n", id, t.Size, shown.Not), true)
	} else if t.Cut() {
		e.notShown++
	}
	return nil
}

// tag is what the object of a tag says.
type tag struct {
	of string // the object that it names, "" if it isn't as git writes one
	gitdir.Text
}

var isTag = regexp.MustCompile(`^object ([0-9a-f]{40})\ntype [a-z]+\ntag `)

// tag reads the object id of a tag.
func (x *reader) tag(id string) (t tag, err error) {
	size, from, err := x.Objects.Tag(id)
	if err != nil {
		return t, x.lost()
	}
	b, err := io.ReadAll(io.LimitReader(from, gitdir.MaxMessage))
	if err != nil {
		x.err = fmt.Errorf("tag %s: %w", id, err)
		return t, x.lost()
	}
	t.Size, t.Text.Text = size, string(b)
	if m := isTag.FindStringSubmatch(t.Text.Text); m != nil {
		t.of = m[1]
	}
	return t, nil
}

// of is what the object id is in the words of a line, for one that is no commit and no tag, whose content shows nowhere.
func (x *reader) of(id string) (string, error) {
	if id == "" {
		return "of nothing that git can read", nil
	}
	kind, _, err := x.kind(id)
	switch kind {
	case "commit", "tag":
		return "", err
	case "blob":
		return "of a single file", err
	case "tree":
		return "of a directory", err
	}
	return "of something that isn't here", err
}

// unreadDir is the line of a directory of git's that b says can't be read.
func (x *reader) unreadDir(b *gitdir.Broken) (string, error) {
	kind, _, err := x.kind(b.ID)
	words := "that isn't as git writes one, " + shown.Not
	if kind == "" {
		words = "that isn't here, " + shown.Not
	}
	if b.Path.Cut() {
		words += fmt.Sprintf(", the start of a path of %d bytes", b.Path.Size)
	}
	return shown.Line("directory", words, b.Path.Text, true), err
}
