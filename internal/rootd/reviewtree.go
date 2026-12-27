package rootd

import (
	"bytes"
	"cmp"
	"container/heap"
	"crypto/sha256"
	"io"
	"io/fs"
	"iter"
	"maps"
	"slices"
	"strings"
	"syscall"
	"unicode/utf8"

	"agentbox/internal/controlpaths"
	"agentbox/internal/escape"
	"agentbox/internal/gitdir"
	"agentbox/internal/linediff"
	"agentbox/internal/rootd/attach"
	"agentbox/internal/treediff"
	"agentbox/internal/wsfs"
)

// What one review reads and shows of the content of files (vars: tests lower them).
var (
	reviewText    = 64 << 20       // of all diffs, as they are escaped
	reviewContent = int64(8) << 30 // of what is compared or hashed, both sides of it. The list of the packages' changed files may take as much again
	reviewFile    = int64(1) << 20 // a side of a file whose diff shows
)

const (
	maxAttrs = 1 << 20 // bytes of one path's extended attributes, all of which show
	dirNamed = 20      // files of one directory that the first part names one by one
	lineCost = 64      // what a line counts beside its bytes
)

// job is a file to read once the walk is over: a new one, or one that was touched. A reinstall touches hundreds of thousands
// and changes none, so each takes little memory until it is known to differ.
type job struct {
	rel     string
	old     *meta // what the base has in its place, if that is no regular file
	objects int64 // of one of git's own, how many it holds
	in      [2]bool
	class   class
	big     bool   // over reviewFile on a side
	turned  turned // for a file of both trees
	inGroup        // for a dependency
}

// reading is one review while it reads the two trees. Index 0 is the base, whose root is "" if there is none, and 1 is S.
type reading struct {
	l     *wsfs.Limit
	roots [2]string
	trees [2]attach.Tree
	git   [2]map[string]*gitdir.Dir
	owner [2]uint32 // of S

	jobs    []job
	differs map[string]bool // the control paths that the walk had
	changes []*pathChange
	parts   map[string]*gitPart
	content int64 // read so far, of reviewContent
	texts   heaviest
	buf     []byte
	packages

	page  reviewed
	paths [2]folded // for the approval: the packages' come last
	readBefore
}

// readReview compares S, at the path snap, with the base, or with the empty tree if base is "". trees are their control paths, and
// commits what a human has read of the agent's branches. All that it reads is within l. check makes the report of the packages.
func readReview(l *wsfs.Limit, base, snap string, trees [2]attach.Tree, commits map[string]readCommit, check depCheck) (*reviewed, error) {
	r := &reading{l: l, roots: [2]string{base, snap}, trees: trees, git: [2]map[string]*gitdir.Dir{{}, {}}, differs: map[string]bool{}, parts: map[string]*gitPart{}, buf: make([]byte, 64<<10)}
	r.packages = packages{venvs: venvsOf(trees), groups: map[string]*group{}, lines: l.Lines}
	r.readBefore = readBefore{commits: commits, done: func() {}}
	defer func() { r.done() }()
	digest, err := r.walk(r.see)
	for _, next := range []func() error{r.inCommits, r.turnedPaths, r.readJobs, func() error { return r.finish(digest) }, func() error { return r.readPackages(check) }} {
		if err == nil {
			err = next()
		}
	}
	return &r.page, err
}

// walk gives differ each path that differs, and the digest of S. see is what gets each entry of tree t.
func (r *reading) walk(see func(t int) func(wsfs.Entry) error) (digest string, err error) {
	var old iter.Seq2[treediff.Node, error] = func(func(treediff.Node, error) bool) {}
	if r.roots[0] != "" {
		old = treediff.Nodes(r.l, r.roots[0], see(0))
	}
	digests, err := treediff.InStep(old, treediff.Nodes(r.l, r.roots[1], see(1)), r.differ)
	return digests[1], err
}

// see is what gets each entry of tree t from the walk: the refs of every git dir count, not only those that differ.
func (r *reading) see(t int) func(wsfs.Entry) error {
	roots, dirs := r.trees[t].Roots, r.git[t]
	return func(e wsfs.Entry) error {
		if e.Rel == "." {
			r.owner = [2]uint32{e.UID, e.GID} // S's comes last
		}
		if _, root := slices.BinarySearch(roots.GitDirs, e.Rel); e.IsDir() && (root || e.Name == ".git") {
			dirs[e.Rel] = &gitdir.Dir{}
			if err := e.Keep(len(e.Rel) + controlpaths.EntryCost); err != nil {
				return err
			}
		}
		if dir, rest := roots.InGit(e.Rel); dirs[dir] != nil {
			return dirs[dir].Take(e, rest)
		}
		return nil
	}
}

// named is the state that the control paths of tree t have for rel, which a directory has too.
func (r *reading) named(t int, rel string) (string, bool) {
	v, ok := r.trees[t].Paths[rel]
	if !ok {
		v, ok = r.trees[t].Dirs[rel]
	}
	return v, ok
}

// turned is whether rel, a path of both trees, is a control path in one of them alone.
func (r *reading) turned(rel string) turned {
	_, was := r.trees[0].Paths[rel]
	_, is := r.trees[1].Paths[rel]
	switch {
	case is && !was:
		return nowControl
	case was && !is:
		return noControl
	}
	return asBefore
}

// differ takes a path whose metadata differs between the two trees (treediff.InStep). In the first round a regular file of S is read
// later, and what only the packages' parts of the page show is left to the rounds after it.
func (r *reading) differ(a, b *treediff.Node) error {
	n, t := b, 1
	if b == nil {
		n, t = a, 0
	}
	link := func(n *treediff.Node) bool { return n != nil && n.E.Mode&fs.ModeSymlink != 0 }
	c := &pathChange{rel: n.Rel, class: project, dir: n.Dir, link: link(a) || link(b)}
	_, was := r.named(0, n.Rel)
	_, is := r.named(1, n.Rel)
	dir, rest := r.trees[t].Roots.InGit(n.Rel)
	size, big := toRead(a, b)
	p, _, in := r.venvs.Of(r.trees[t].Roots, n.Rel, n.Dir, c.link)
	if in && !p.Loose && !was && !is && !gitdir.IsGits(rest) {
		c.class = dependency
	}
	switch {
	case r.round == roundList:
		if !in {
			return nil
		}
		return r.list(a, b, c, p)
	case r.round != roundOwn:
		if c.class != dependency || !r.takes(c, p) {
			return nil
		}
	case c.class == dependency:
		if r.found = true; !big {
			r.small += size
		}
		return nil
	default:
		r.found = r.found || in
	}
	if was || is {
		c.class, r.differs[n.Rel] = control, true
	} else if gitdir.IsGits(rest) {
		own, objects, err := r.own(t, n, dir, rest)
		if err == nil && own && a != nil && b != nil { // else what the base had there is shown nowhere
			if own, _, err = r.own(0, a, dir, rest); !own {
				r.part(dir).objects += objects // it is a new one all the same
			}
		}
		if err != nil {
			return err
		}
		if own {
			return r.gitsOwn(a, b, dir, rest, objects)
		}
	}
	if b == nil {
		c.verb = "delete"
		return r.show(c)
	}
	var old *meta
	var err error
	switch {
	case a == nil && b.Rel == ".": // the root of the empty tree is as agentbox makes a workspace (accounts.EnsureStore)
		old = &meta{mode: fs.ModeDir | 0o700, uid: b.E.UID, gid: b.E.GID}
	case a != nil && !(a.E.Mode.IsRegular() && b.E.Mode.IsRegular()):
		if old, err = readMeta(a.E); err != nil {
			return err
		}
	}
	turned := asBefore
	if a != nil {
		turned = r.turned(b.Rel)
	}
	if b.E.Mode.IsRegular() {
		j := job{rel: b.Rel, class: c.class, old: old, turned: turned, in: [2]bool{a != nil && old == nil, true}, big: big, inGroup: c.inGroup}
		if r.round == roundOwn {
			return r.later(b, j)
		}
		if !big && !c.unsure { // as list counted it
			r.small -= size
		}
		return r.read(&j)
	}
	new, err := readMeta(b.E)
	if err != nil {
		return err
	}
	words, more, moved := said(old, new, r.owner)
	c.words, c.more, c.verb = comma(words, turned.String()), more, "change"
	switch {
	case old == nil:
		c.verb = "add"
	case !moved && turned != asBefore && new.target != "": // the link itself is as it was
		c.verb, c.more = "", linkTo(new.target)
	case !moved && (a == nil || new.target != ""):
		return nil // a root as agentbox made it, or a link that was made again, to the same target
	}
	return r.show(c)
}

// linkTo is the line below that of a link, whose target didn't change.
func linkTo(target string) string { return "    to: " + shownPath(target) + "\n" }

// later is a file to read once the walk is over.
func (r *reading) later(n *treediff.Node, j job) error {
	r.jobs = append(r.jobs, j)
	return n.E.Keep(len(j.rel) + 64)
}

// own reports whether n, at rest below dir, is one of the own files of the git dir dir in tree t, and how many objects it holds
// (gitdir.Dir.Own). A log is read for it, all of them from an eighth of reviewContent, because the control paths are read later.
// One that isn't read is no log of git's, so it shows as any other file does.
func (r *reading) own(t int, n *treediff.Node, dir, rest string) (own bool, objects int64, err error) {
	d := r.git[t][dir]
	if in, _ := r.trees[t].Roots.InGit(n.Rel); d == nil || in != dir { // another git dir can have been around it in the base
		return false, 0, nil
	}
	if n.E.Mode.IsRegular() && gitdir.IsLog(rest) {
		if n.E.Size > min(reviewFile, reviewContent/8-r.content) {
			return false, 0, nil
		}
		r.content += n.E.Size
	}
	return d.Own(n.E, rest)
}

// gitsOwn takes a difference in what is git's own on each side that has it, rest below the git dir dir.
func (r *reading) gitsOwn(a, b *treediff.Node, dir, rest string, objects int64) error {
	g, log := r.part(dir), gitdir.IsLog(rest)
	switch {
	case b == nil && !a.Dir:
		g.changed(rest, false)
	case b == nil || b.Dir && a != nil:
		g.changed(rest, b != nil)
	case b.Dir: // a new one says nothing that what is in it doesn't
	case a != nil: // git touches an object that it would write again
		j := job{rel: b.Rel, class: gitOwn, objects: objects, in: [2]bool{true, true}, big: max(a.E.Size, b.E.Size) > reviewFile}
		if log {
			j.class = gitLog
		}
		return r.later(b, j)
	case log:
		return r.later(b, job{rel: b.Rel, class: gitLog, in: [2]bool{1: true}})
	default:
		g.new(rest, objects)
	}
	return nil
}

// new counts a file of git's own that is new or has other bytes now.
func (g *gitPart) new(rest string, objects int64) {
	if g.objects += objects; objects == 0 {
		g.changed(rest, false)
	}
}

func (r *reading) part(dir string) *gitPart {
	g := r.parts[dir]
	if g == nil {
		g = &gitPart{files: map[string]bool{}}
		r.parts[dir] = g
	}
	return g
}

// turnedPaths takes the control paths that the walk had as the same: those that only one of the two manifests names, and each file
// of both, which is read all the same: a write in the clock's same tick can leave the ctime as it was.
func (r *reading) turnedPaths() error {
	if r.roots[0] == "" {
		return nil
	}
	for t := range 2 {
		for _, rel := range slices.Sorted(maps.Keys(r.trees[t].Paths)) {
			turned, state := r.turned(rel), r.trees[t].Paths[rel]
			if r.differs[rel] || turned == asBefore && t == 0 {
				continue
			}
			c := &pathChange{rel: rel, words: comma("not a file", turned.String())}
			if to, link := strings.CutPrefix(state, "link "); link {
				c.words, c.more = comma("link", turned.String()), linkTo(to)
			} else if !strings.HasPrefix(state, "special ") {
				f, err := wsfs.Open(r.roots[1], rel)
				if err != nil {
					return err
				}
				f.Close()
				r.jobs = append(r.jobs, job{rel: rel, in: [2]bool{true, true}, turned: turned, big: f.Size > reviewFile})
				continue
			}
			if turned == asBefore {
				continue
			}
			if err := r.show(c); err != nil {
				return err
			}
		}
	}
	return nil
}

// readJobs reads the files that the walk left: the control paths first, then the rest of the project, and in each those of at
// most reviewFile first. So neither one huge file nor a thousand of them can use up what the others need.
func (r *reading) readJobs() error {
	r.texts.left = reviewText
	for _, group := range [][]class{{control}, {project, gitLog}, {gitOwn}} {
		for _, big := range []bool{false, true} {
			for i := range r.jobs {
				if j := &r.jobs[i]; j.big == big && slices.Contains(group, j.class) {
					if err := cmp.Or(r.read(j), r.l.Err(r.roots[1], j.rel)); err != nil { // compare can leave a file unread
						return err
					}
				}
			}
		}
		r.texts.kept()
	}
	r.jobs = nil
	return nil
}

// blob is one side of a file: its size and its content.
type blob struct {
	size int64
	io.Reader
}

// read reads one file, and shows it if it changed.
func (r *reading) read(j *job) error {
	metas, blobs := [2]*meta{j.old}, [2]*blob{}
	for t, in := range j.in {
		if !in {
			continue
		}
		f, err := wsfs.Open(r.roots[t], j.rel)
		if err != nil {
			return err
		}
		defer f.Close()
		fi, err := f.Stat()
		if err != nil {
			return err
		}
		st := fi.Sys().(*syscall.Stat_t)
		metas[t], blobs[t] = &meta{mode: fi.Mode(), uid: st.Uid, gid: st.Gid}, &blob{f.Size, f}
		if j.class == control { // a write to any other name of the file changes this one
			metas[t].links = f.Links
		}
		if err := f.Attrs(r.roots[t], j.rel, metas[t].attr); err != nil {
			return err
		}
	}
	c := &pathChange{rel: j.rel, class: j.class, link: j.old != nil && j.old.target != "", inGroup: j.inGroup}
	show := aDiff
	switch {
	case j.class == gitLog:
		show = newLines
	case j.unsure:
		show = sizes
	case j.class == gitOwn, j.shared():
		show = nothing
	case j.turned == nowControl:
		show = allOfIt // nobody has read it as a control path
	}
	got, err := r.compare(j.rel, blobs[0], blobs[1], show)
	if err != nil {
		return err
	}
	c.text, c.hidden, c.file = got.text, got.hidden, got.sides
	words, more, moved := said(metas[0], metas[1], r.owner)
	if j.class == gitLog || j.class == gitOwn {
		dir, rest := r.trees[1].Roots.InGit(j.rel)
		if moved {
			r.part(dir).changed(rest, true)
		}
		if got.same {
			return nil
		}
		if r.part(dir).new(rest, j.objects); j.class == gitOwn || !got.hidden && got.text == "" {
			return nil // it only lost lines
		}
		got.words = "log" // a task named the dirs that it is in, so its path can't start the line
		return r.show(c)
	}
	c.verb, c.more = "change", more
	switch {
	case metas[0] == nil:
		c.verb = "add"
	case got.same && !moved && j.turned == asBefore && (metas[1].links < 2 || !r.differs[j.rel]):
		return nil // one with more names shows once it was touched: another file can have one of them now
	case got.same:
		if words = comma(words, "same bytes"); !moved && j.turned != asBefore {
			c.verb = ""
		}
		got.size[0] = -1 // the two sides are one
	case j.class == control && got.sum[1] == "" && !moved && !r.differs[j.rel]: // the walk had it as the same, and that is all that is known
		c.verb, words = "", comma(words, notCompared)
		got.size[0] = -1
	}
	got.words = comma(words, j.turned.String())
	if c.same = r.asRead(j, metas[1], got.sum[1]); c.same != nil {
		c.text, c.hidden = "", false
	}
	return r.show(c)
}

// showing is what compare gives of a file as text.
type showing uint8

const (
	aDiff    showing = iota // of the old side to the new one
	allOfIt                 // the new side whole, whatever the old one is
	newLines                // the lines that a log gained, whatever bytes are in them
	nothing                 // but the sums
	sizes                   // alone: neither side is read
)

// compared is what a review found of the two sides of a file.
type compared struct {
	*sides
	same   bool
	text   string
	hidden bool // there is no text, though it should be there
}

// compare reads the two sides of the file at rel, nil for one that isn't there. Text of at most reviewFile a side shows; of anything
// else there are the sizes and sums, and past reviewContent the sizes alone.
func (r *reading) compare(rel string, old, new *blob, show showing) (*compared, error) {
	got := &compared{sides: &sides{size: [2]int64{-1, -1}}}
	both := [2]*blob{old, new}
	read, short := [2]bool{show == aDiff || show == newLines, show != nothing}, true // whose text it takes
	total, big := int64(0), false
	for t, b := range both {
		if b != nil {
			got.size[t], total, big = b.size, total+b.size, big || b.size > reviewFile
			short = short && !(read[t] && b.size > reviewFile)
		}
	}
	if show == sizes || !r.fits(total, big) {
		got.hidden = true
		return got, nil
	}
	r.content += total
	var text [2]string
	for t, b := range both {
		if b == nil {
			continue
		}
		h := sha256.New()
		var all bytes.Buffer
		to := io.Writer(h)
		if short && read[t] {
			all.Grow(int(b.size) + bytes.MinRead)
			to = io.MultiWriter(h, &all)
		}
		if _, err := io.CopyBuffer(to, stopping{b, func() error { return r.l.Err(r.roots[t], rel) }}, r.buf); err != nil {
			return nil, err
		}
		got.sum[t], text[t] = string(h.Sum(nil)), all.String()
	}
	got.same = old != nil && new != nil && got.sum[0] == got.sum[1]
	switch {
	case got.same && show != allOfIt, show == nothing:
	case !short || show != newLines && !(utf8.ValidString(text[0]) && utf8.ValidString(text[1])):
		got.hidden = true
	default:
		got.text = indented(linediff.Diff(text[0], text[1]), show == newLines)
	}
	return got, nil
}

// fits is whether the review may still read n bytes of content. A big file of a package gets only what the small ones leave.
func (r *reading) fits(n int64, big bool) bool {
	left := reviewContent - r.content
	if big && r.round != roundOwn {
		left -= r.small
	}
	return 0 <= n && n <= left // holes can add up to more than an int64 holds
}

// stopping reads until stop gives an error.
type stopping struct {
	io.Reader
	stop func() error
}

func (s stopping) Read(b []byte) (int, error) {
	if err := s.stop(); err != nil {
		return 0, err
	}
	return s.Reader.Read(b)
}

// indented is a diff as a page shows it, or the lines that it adds alone.
func indented(diff string, added bool) string {
	var b strings.Builder
	for line := range strings.Lines(diff) {
		mark, line := line[:1], strings.TrimSuffix(line[1:], "\n")
		if added && mark != "+" {
			continue
		}
		if b.WriteString("    "); !added {
			b.WriteString(mark)
		}
		b.WriteString(escape.Text(line))
		b.WriteByte('\n')
	}
	return b.String()
}

// show takes a change into the page. The text of a file may have to go again, or make a larger one of its group go.
func (r *reading) show(c *pathChange) error {
	if c.of != nil {
		if r.tally(c); c.shared() {
			c.share()
			return r.room()
		}
	}
	r.changes = append(r.changes, c)
	r.texts.take(c, r.charge)
	r.charge(c, c.cost())
	return r.room()
}

// hide makes a file one whose content doesn't show: its line has the sizes and the sums.
func (c *pathChange) hide() {
	if c.class == gitLog {
		if c.verb = "change"; c.file.size[0] < 0 {
			c.verb = "add"
		}
	}
	c.words, c.text, c.hidden, c.file = comma(c.file.words, c.file.String(), notShown), "", true, nil
}

// cost is what lines count.
func cost(lines string) int { return len(lines) + lineCost*strings.Count(lines, "\n") }

// cost is what the lines of a change count, its text aside.
func (c *pathChange) cost() int {
	n := cost(c.line(c.words) + c.more)
	if c.of != nil {
		n += fileCost
	}
	if c.open && c.hidden { // the first part has a line for it too
		n *= 2
	}
	return n
}

// count takes n of what the lines of a review can count.
func (r *reading) count(n int) error {
	r.l.Lines -= n
	return r.room()
}

// room is an error if the lines take more than they can count, once no package has any to give up. It names what takes the most in
// S: to delete what is gone already helps nobody.
func (r *reading) room() error {
	if r.l.Lines < 0 {
		r.share()
	}
	return r.l.Line(r.roots[1], 0, func() string {
		weights := map[string]int{}
		for _, g := range r.all() {
			if g.here {
				weights["/"+g.at] += g.count
			}
		}
		for _, c := range r.changes {
			if c.verb != "delete" {
				weights["/"+c.rel] += c.cost()
			}
		}
		for dir, g := range r.parts {
			if g.gone {
				continue
			}
			for _, m := range g.moves {
				weights["/"+dir] += len(m) + lineCost
			}
		}
		return cmp.Or(strings.TrimPrefix(attach.Most(weights), "/"), ".")
	})
}

// heaviest is a heap of the changes of one group whose text shows, the longest text on top, and of two as long the later path.
type heaviest struct {
	left    int // of reviewText
	changes []*pathChange
}

// take makes room for the text of c, if it has one: the longest ones go, which can be its own. charge gets how much more the lines of
// another change count then.
func (h *heaviest) take(c *pathChange, charge func(c *pathChange, n int)) {
	switch {
	case c.file == nil:
	case c.hidden:
		c.hide()
	default:
		if c.words = c.file.words; c.verb == "add" {
			c.words = comma(c.words, many(c.file.size[1], "byte"))
		}
		for heap.Push(h, c); h.left < 0; {
			x := heap.Pop(h).(*pathChange)
			n := x.cost()
			if x.hide(); x != c {
				charge(x, x.cost()-n)
			}
		}
	}
}

// kept ends the group: its texts stay.
func (h *heaviest) kept() {
	for _, c := range h.changes {
		c.file = nil
	}
	h.changes = nil
}

func (h *heaviest) Len() int      { return len(h.changes) }
func (h *heaviest) Swap(i, j int) { h.changes[i], h.changes[j] = h.changes[j], h.changes[i] }
func (h *heaviest) Less(i, j int) bool {
	a, b := h.changes[i], h.changes[j]
	return len(a.text) > len(b.text) || len(a.text) == len(b.text) && treediff.Before(b.rel, a.rel)
}

func (h *heaviest) Push(x any) {
	h.changes = append(h.changes, x.(*pathChange))
	h.left -= len(x.(*pathChange).text)
}

func (h *heaviest) Pop() any {
	i := len(h.changes) - 1
	x := h.changes[i]
	h.changes = h.changes[:i]
	h.left += len(x.text)
	return x
}
