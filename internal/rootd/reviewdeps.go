package rootd

import (
	"cmp"
	"container/heap"
	"crypto/sha256"
	"fmt"
	"hash"
	"maps"
	"math"
	"path"
	"slices"
	"strings"

	"agentbox/internal/depreport"
	"agentbox/internal/rootd/attach"
	"agentbox/internal/treediff"
	"agentbox/internal/wsfs"
)

// The installed packages in a review of a workspace (#955; ARCHITECTURE.md §7 "Dependency report"). One npm install changes
// thousands of files, which nobody reads. So the page has one line for each package that changed, the human types how many there
// are, and what became of their files comes last. The project's own files get the lines and the text before them: a second
// walk of the two trees reads the files of the packages, and keeps none of them but for its line.

// packages is what a review knows of the installed packages.
type packages struct {
	venvs  depreport.Venvs
	groups map[string]*group // by their directories

	second bool  // the walk that reads their files
	found  bool  // the first walk left some to it
	small  int64 // of those that aren't big, the bytes still to read: a big one gets only what they leave of reviewContent
	lines  int   // what all lines of the review can count
	tight  bool  // too little of that is left for a file of a package to get one of its own any more
}

// group is one package of a review.
type group struct {
	depreport.Package
	added, changed, deleted int64 // files and links, whichever part of the page shows them

	// of what only its own part shows
	files  int64
	bytes  int64     // of the files, in S
	unread int64     // of the files, those that reviewContent had no room for: no line has a sum of them
	cost   int       // of the lines that it has there
	sum    hash.Hash // of what lines would say, once the package's own stands for all of its files; nil before
	dirs   int64     // that it stands for too
}

// What a review holds of a package beside its two names: its line, and its item in the report. And of each file with a line of its
// own beside what the line counts, until the page is sent: its text can still have to go, and then its sizes and sums show.
const (
	itemCost = 1024
	fileCost = 192
)

func (g *group) itemCost() int {
	i := g.Item(0, 0, 0)
	return itemCost + len(i.Name) + len(oneWord(i.Name)) + 2*len(i.Dir)
}

// venvsOf are the venvs of both trees.
func venvsOf(trees [2]attach.Tree) depreport.Venvs {
	v := depreport.Venvs{}
	for _, dir := range slices.Concat(trees[0].Roots.Venvs, trees[1].Roots.Venvs) {
		v[dir] = true
	}
	return v
}

// toRead is how much of the content of a file a review reads, both sides of it, and whether one of them is too large to show.
func toRead(a, b *treediff.Node) (size int64, big bool) {
	if b == nil || !b.E.Mode.IsRegular() {
		return 0, false
	}
	for _, n := range []*treediff.Node{a, b} {
		if n != nil && n.E.Mode.IsRegular() {
			size, big = size+n.E.Size, big || n.E.Size > reviewFile
		}
	}
	return size, big
}

// packageOf is the package that c is in. A directory is where a file right below it would be.
func (r *reading) packageOf(c *pathChange) (depreport.Package, bool) {
	if c.dir {
		return r.venvs.Package(c.rel+"/x", false)
	}
	return r.venvs.Package(c.rel, c.link)
}

// group is the package p of this review.
func (r *reading) group(p depreport.Package) *group {
	g := r.groups[p.Dir]
	if g == nil {
		g = &group{Package: p}
		r.groups[p.Dir] = g
	}
	return g
}

// changes is how many files and links of g changed: with none it is no item.
func (g *group) changes() int64 { return g.added + g.changed + g.deleted }

// took counts one of them, and with the first the line of the item.
func (r *reading) took(g *group, verb string) {
	if g.changes() == 0 {
		r.l.Lines -= g.itemCost()
	}
	switch verb {
	case "add":
		g.added++
	case "change":
		g.changed++
	case "delete":
		g.deleted++
	}
}

// inItem counts c in the package that it is in, unless it is a directory or has no verb: a path that is as it was, or a log, which
// gitsIn counted.
func (r *reading) inItem(c *pathChange) {
	p, in := r.packageOf(c)
	if !in || c.class != dependency && c.verb == "" {
		return
	}
	g := r.group(p)
	if !c.dir {
		r.took(g, c.verb)
	}
	if c.class != dependency {
		return
	}
	if c.of = g; !c.dir {
		if g.files++; c.file != nil {
			size := c.file.size[1]
			if g.bytes = size + min(g.bytes, math.MaxInt64-size); c.file.sum[1] == "" { // holes can add up to more than that
				g.unread++
			}
		}
		if r.tight && g.sum == nil { // the directories before its first file keep their lines: no file may ever come
			g.sum = sha256.New()
		}
	}
	r.entry(&r.paths[1], c)
}

// gitsIn counts a file of git's own in the package that the git dir dir is in: by the dir, because no branch is a package, whatever its
// name is.
func (r *reading) gitsIn(dir, verb string) error {
	p, in := r.venvs.Package(path.Join(dir, "HEAD"), false)
	if !in {
		return nil
	}
	r.took(r.group(p), verb)
	return r.room()
}

// shared is whether the line of its package stands for c.
func (r *reading) shared(c *pathChange) bool {
	p, _ := r.packageOf(c)
	g := r.groups[p.Dir]
	return g != nil && g.sum != nil
}

// charge takes n of what the lines can count, for the line of c.
func (r *reading) charge(c *pathChange, n int) {
	if r.l.Lines -= n; c.of != nil {
		c.of.cost += n
	}
}

// share lets the lines of packages stand for their files, of those with the most to give first, until a sixteenth of all lines is
// free. If they don't have as much, no file of a package gets a line from here on: a review that looks through all that it has for
// each small package would never end.
func (r *reading) share() {
	gs := slices.DeleteFunc(slices.Collect(maps.Values(r.groups)), func(g *group) bool { return g.sum != nil || g.files == 0 })
	slices.SortFunc(gs, func(a, b *group) int { return cmp.Or(cmp.Compare(b.cost, a.cost), strings.Compare(a.Dir, b.Dir)) })
	for _, g := range gs {
		if r.l.Lines >= r.lines/16 {
			break
		}
		g.sum = sha256.New()
		r.l.Lines += g.cost
	}
	r.tight = r.l.Lines < r.lines/16
	shares := func(c *pathChange) bool { return c.of != nil && c.of.sum != nil }
	r.texts.changes = slices.DeleteFunc(r.texts.changes, func(c *pathChange) bool {
		if shares(c) {
			r.texts.left += len(c.text)
		}
		return shares(c)
	})
	heap.Init(&r.texts)
	r.changes = slices.DeleteFunc(r.changes, func(c *pathChange) bool {
		if shares(c) {
			c.share()
		}
		return shares(c)
	})
}

// share adds to the sum of its package what the line of c would say without its text.
func (c *pathChange) share() {
	if c.file != nil {
		c.hide()
	}
	if c.dir {
		c.of.dirs++
	}
	fmt.Fprintf(c.of.sum, "%q %s%s", c.rel, c.line(c.words), c.more)
}

// readPackages reads the files that the first walk left, and makes the packages' parts of the page.
func (r *reading) readPackages() error {
	p, own := &r.page, len(r.changes)
	if r.found {
		r.second = true
		if _, err := r.walk(func(int) func(wsfs.Entry) error { return nil }); err != nil {
			return err
		}
	}
	gs := slices.DeleteFunc(slices.Collect(maps.Values(r.groups)), func(g *group) bool { return g.changes() == 0 })
	slices.SortFunc(gs, func(a, b *group) int { return strings.Compare(a.Dir, b.Dir) })
	p.highRisk = p.notShown + int64(len(gs))
	for _, g := range gs {
		i := g.Item(g.added, g.changed, g.deleted)
		p.items, p.packages = append(p.items, i), append(p.packages, g.line(i))
		if g.sum != nil {
			p.notShown += g.files
		}
	}
	p.inPackages = r.changes[own:]
	slices.SortStableFunc(p.inPackages, func(a, b *pathChange) int { return strings.Compare(a.of.Dir, b.of.Dir) })
	for _, c := range p.inPackages {
		if c.hidden {
			p.notShown++
		}
	}
	list, last := &r.paths[0], &r.paths[1]
	list.end()
	last.end()
	list.rest, list.diffLines.n = append(list.rest, last.rest...), list.diffLines.n+last.diffLines.n
	p.diff = list.text()
	return nil
}

// line is the package's line on the page, for i, its item. Its name comes in one word: a comma and a space in it would make it end
// as another package's line does.
func (g *group) line(i depreport.Item) string {
	var words []string
	for _, n := range []struct {
		n    int64
		word string
	}{{i.Added, "added"}, {i.Changed, "changed"}, {i.Deleted, "deleted"}} {
		if n.n > 0 {
			words = append(words, fmt.Sprintf("%d %s", n.n, n.word))
		}
	}
	if g.sum != nil {
		files := many(g.files, "file")
		if g.dirs > 0 {
			files += " and " + many(g.dirs, "directory")
		}
		words = append(words, files+" not shown", many(g.bytes, "byte"))
		if g.unread > 0 {
			words = append(words, many(g.unread, "file")+" not read")
		}
		words = append(words, fmt.Sprintf("sha256 %x", g.sum.Sum(nil)))
	}
	return comma(words...) + ": " + oneWord(i.Name) + ", " + i.Dir + "\n"
}
