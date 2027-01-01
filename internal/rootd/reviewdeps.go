package rootd

import (
	"cmp"
	"container/heap"
	"crypto/sha256"
	"fmt"
	"hash"
	"iter"
	"maps"
	"math"
	"slices"
	"strings"

	"agentbox/internal/depcheck"
	"agentbox/internal/depreport"
	"agentbox/internal/rootd/attach"
	"agentbox/internal/treediff"
	"agentbox/internal/wsfs"
)

// The installed packages in a review of a workspace (#955, #35; ARCHITECTURE.md §7 "Dependency report"). One npm install changes
// thousands of files, which nobody reads. So the page has one line for each package that changed, the human types how many there
// are, and most of their files come last. The project's own files get the lines and the text before them.
//
// So a review goes over the two trees in rounds, and keeps none of a package's files but for its line. Once the project's own files
// are read it makes a list of all that changed in the dependency trees. depcheck sorts that list (depReport), and each round after that
// shows the files of one part of the page.

// round is one walk of the two trees.
type round uint8

const (
	roundOwn  round = iota // the project's own files, the control paths and git
	roundList              // the list
	// The last three run the other way round: what comes first has the first go at the lines and the text, and is the last to give them up.
	roundRest // what no item of the report has. If that is a count, it is everything
	roundNew  // the items that are no sign of an attack
	roundOdd  // those that are
)

// packages is what a review knows of the installed packages.
type packages struct {
	venvs depreport.Venvs
	round round
	found bool  // the first round saw a change in a dependency tree
	small int64 // of the files that are still to read and aren't big, the bytes: a big one gets only what they leave of reviewContent

	changedFiles
	next   int64             // small, for the rounds after it
	groups map[string]*group // of a count: the packages, by their directories

	in     []int    // which item of depcheck's report has each of files, -1 for none; nil if the report is a count
	items  []*group // of the report's items
	others group    // what depcheck's report has in no item

	lines int  // what all lines of the review can count
	tight bool // too little of that is left for a file of a package to get one of its own any more
}

// changedFiles is rootd's own list of what changed in the dependency trees, which depcheck's report has to fit (depreport.Covers). A review
// makes one, and so does an attach (#453).
type changedFiles struct {
	files  []depreport.File // each changed file and link of the trees, by its path
	listed int              // what the list takes, of reviewListed
}

// add puts f on the list, a file of the tree at root.
func (l *changedFiles) add(root string, f depreport.File) error {
	l.files = append(l.files, f)
	if l.listed += max(len(f.Path), len(depreport.Shown(f.Path))) + listCost; l.listed <= reviewListed { // Covers has them all as a page does, up to 8 times as long
		return nil
	}
	return &wsfs.TreeError{Root: root, Path: l.most(), Why: tooManyListed}
}

// most is what to delete if they are too many: the deepest directory that has more than half of them, or "." if none has.
func (l *changedFiles) most() string {
	files := map[string]int{}
	for _, f := range l.files {
		files["/"+f.Of.Dir]++
	}
	return attach.Most(files)
}

// changeOf is what the list has for a path of a dependency tree whose entries in the two trees are a and b, and whether it changed, by the
// rule that depcheck has (treediff.Changed). fits takes the room to read both sides of it, if there is that much: the file is unsure if not.
// root is where the second tree is.
func changeOf(l *wsfs.Limit, root string, a, b *treediff.Node, fits func() bool) (f depreport.File, changed bool, err error) {
	switch {
	case a == nil:
		return depreport.File{Path: b.Rel, Verb: "add"}, true, nil
	case b == nil:
		return depreport.File{Path: a.Rel, Verb: "delete"}, true, nil
	}
	f = depreport.File{Path: b.Rel, Verb: "change"}
	if b.Dir {
		return f, true, nil
	}
	changed, unknown, err := treediff.Changed(a, b)
	if unknown {
		if f.Unsure = !fits(); f.Unsure {
			return f, true, err
		}
		changed, err = treediff.Same(l, root, a, b)
		changed = !changed
	}
	return f, changed, err
}

// group is what one line stands for once the lines of a review run out: an item of the report, or all that is in none.
type group struct {
	depreport.Package        // of a count's
	at                string // where it is, in the workspace
	here              bool   // S has something of it
	round             round  // that shows its files
	item              int    // in the report, -1 for none
	count             int    // of the lines that all count, what the item takes, whatever its line says
	fold              bool   // its line can stand for all that it has. The directories of a tree with no changed file have none

	// of what only its own part of the page shows
	files  int64
	bytes  int64     // of the files, in S
	unread int64     // of the files, those that reviewContent had no room for: no line has a sum of them
	cost   int       // of the lines that it has there
	sum    hash.Hash // of what lines would say, once the group's own stands for all of its files; nil before
	dirs   int64     // that it stands for too
	open   int64     // of the files, those that are open
}

// inGroup is where a path of a package shows.
type inGroup struct {
	of     *group
	unsure bool // rootd had no room left to compare the file, so it isn't read any more
	open   bool // nobody says that the file is as it should be: it is unsure or a list of npm's or go's own, and in no item
}

// shared is whether the line of the group stands for the path.
func (i inGroup) shared() bool { return i.of != nil && i.of.sum != nil }

// What a review holds of an item beside its texts. And of each file with a line of its own beside what the line counts, until the page is
// sent: its text can still have to go, and then its sizes and sums show. And of each file of the list beside its path as a page has it.
const (
	itemCost = 1024
	fileCost = 192
	listCost = 64
)

// reviewListed bounds the list (a var: tests lower it), so that rootd has room for all of a tree with the most files that a walk reads
// (wsfs.MaxEntries), unless their paths are long.
var reviewListed = 256 << 20

const tooManyListed = "has too many changed files in installed packages (agentbox lists at most 256 MiB of them)"

// depCheck makes the report of the packages of the trees at the directories base, "" for none, and snap, given the list of what changed. And
// it lists what only the git dirs of snap hold, which are at gits (#964).
type depCheck func(base, snap string, files []depreport.File, gits []string) (*depreport.Report, *depreport.History, error)

// counted is the report that asks no depcheck, and has nothing of the git dirs.
func counted(base, snap string, files []depreport.File, _ []string) (*depreport.Report, *depreport.History, error) {
	return depreport.Count(treeID(base), treeID(snap), files), &depreport.History{}, nil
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

// group is the package p of this review, for a count.
func (r *reading) group(p depreport.Package) *group {
	g := r.groups[p.Dir]
	if g == nil {
		g = &group{Package: p, at: p.Dir, round: roundRest, item: -1}
		r.groups[p.Dir] = g
	}
	return g
}

// all are the groups that this review can have.
func (r *reading) all() []*group {
	if r.in == nil {
		return slices.Collect(maps.Values(r.groups))
	}
	return append(slices.Clone(r.items), &r.others)
}

// countOf is what an item counts of the lines: what the review holds of it. A line shows a name in one word, which can be longer.
func countOf(i depreport.Item) int {
	return itemCost + len(i.Name) + len(oneWord(i.Name)) + 2*len(i.Dir) + len(i.From) + len(versionOf(i.From)) + len(i.Version) + len(versionOf(i.Version))
}

// list adds c, a path of the package p in a dependency tree whose entries in the two trees are a and b, to the list if it changed, by the
// rule that depcheck has (treediff.Changed). The approval gets each path from here that no earlier part of the page has.
func (r *reading) list(a, b *treediff.Node, c *pathChange, p depreport.Package) error {
	size, big := toRead(a, b)
	if c.class == dependency && !big {
		r.small -= size
	}
	f, changed, err := changeOf(r.l, r.roots[1], a, b, func() bool {
		if !r.fits(size, big) {
			return false
		}
		r.content += size
		return true
	})
	if err != nil || !changed {
		return err
	}
	if c.class == dependency {
		c.verb = f.Verb
		r.entry(&r.paths[1], c)
		if !big && !f.Unsure {
			r.next += size
		}
	}
	if c.dir {
		return nil
	}
	g := r.group(p)
	f.Of = &g.Package
	g.fold = g.fold || c.class == dependency
	if g.here = g.here || b != nil; g.count == 0 {
		g.count = countOf(g.Item(0, 0, 0))
		if err := r.count(g.count); err != nil {
			return err
		}
	}
	return r.add(r.roots[1], f)
}

// takes is whether this round shows c, a path of the package p that isn't the same in the two trees, and says in c where. A file has to be
// one of the list. A directory is in no item.
func (r *reading) takes(c *pathChange, p depreport.Package) bool {
	item := -1
	if !c.dir {
		at, changed := slices.BinarySearchFunc(r.files, c.rel, func(f depreport.File, rel string) int { return strings.Compare(f.Path, rel) })
		if !changed {
			return false
		}
		f := &r.files[at]
		if c.unsure = f.Unsure; r.in != nil {
			item = r.in[at]
			c.open = item < 0 && (f.Unsure || f.Of.IsList(f.Path))
		}
	}
	switch {
	case r.in == nil:
		c.of = r.group(p)
	case item < 0:
		c.of = &r.others
	default:
		c.of = r.items[item]
	}
	return c.of.round == r.round
}

// tally counts c in its group, in case the group's line has to stand for it.
func (r *reading) tally(c *pathChange) {
	g := c.of
	if r.tight && g.fold && g.sum == nil {
		g.sum = sha256.New()
	}
	if c.dir {
		return
	}
	if g.files++; c.file != nil {
		size := c.file.Size[1]
		if g.bytes = size + min(g.bytes, math.MaxInt64-size); c.file.Sum[1] == "" { // holes can add up to more than that
			g.unread++
		}
	}
}

// charge takes n of what the lines can count, for the line of c.
func (r *reading) charge(c *pathChange, n int) {
	if r.l.Lines -= n; c.of != nil {
		c.of.cost += n
	}
}

// share lets the lines of groups stand for their files until a sixteenth of all lines is free: first of what comes last on the page, and
// there of those with the most to give. If they don't have as much, no file of a package gets a line from here on: a review that looks
// through all that it has for each small package would never end.
func (r *reading) share() {
	gs := slices.DeleteFunc(r.all(), func(g *group) bool { return !g.fold || g.sum != nil || g.cost == 0 })
	slices.SortFunc(gs, func(a, b *group) int {
		return cmp.Or(cmp.Compare(a.round, b.round), cmp.Compare(b.cost, a.cost), strings.Compare(a.at, b.at), cmp.Compare(a.item, b.item))
	})
	for _, g := range gs {
		if r.l.Lines >= r.lines/16 {
			break
		}
		g.sum = sha256.New()
		r.l.Lines += g.cost
	}
	r.tight = r.l.Lines < r.lines/16
	r.texts.changes = slices.DeleteFunc(r.texts.changes, func(c *pathChange) bool { return c.shared() })
	heap.Init(&r.texts)
	r.changes = slices.DeleteFunc(r.changes, func(c *pathChange) bool {
		if c.shared() {
			r.texts.left += len(c.text)
			c.share()
		}
		return c.shared()
	})
}

// share adds to the sum of its group what the line of c would say without its text.
func (c *pathChange) share() {
	if c.file != nil {
		c.hide()
	}
	if c.dir {
		c.of.dirs++
	}
	if c.open {
		c.of.open++
	}
	fmt.Fprintf(c.of.sum, "%q %s%s", c.rel, c.line(c.words), c.more)
}

// inRound walks the two trees once more.
func (r *reading) inRound(n round) error {
	r.round = n
	_, err := r.walk(func(int) func(wsfs.Entry) error { return nil })
	return err
}

// readPackages makes the packages' parts of the page: their report, and what became of their files.
func (r *reading) readPackages(check depCheck) error {
	p := &r.page
	if r.found {
		content := r.content
		if err := r.inRound(roundList); err != nil {
			return err
		}
		slices.SortFunc(r.files, func(a, b depreport.File) int { return strings.Compare(a.Path, b.Path) })
		r.content, r.small = content, r.next
	}
	if err := r.takeReport(check); err != nil {
		return err
	}
	own := len(r.changes)
	for _, n := range []round{roundOdd, roundNew, roundRest} {
		if !r.found || n != roundRest && !slices.ContainsFunc(r.items, func(g *group) bool { return g.round == n && p.deps.High[g.item].Files > 0 }) {
			continue
		}
		if err := r.inRound(n); err != nil {
			return err
		}
		r.texts.changes = nil // so the next round can't take their texts. Their sizes and sums stay: the lines can still have to go
	}
	p.highRisk, p.mismatch = p.notShown+int64(len(r.items)), p.deps.Mismatch()
	for n, g := range r.items {
		p.packages = append(p.packages, itemLine(p.deps.High[n], g))
		if g.sum != nil {
			p.notShown += g.files
		}
	}
	p.inPackages = r.changes[own:]
	slices.SortStableFunc(p.inPackages, func(a, b *pathChange) int {
		if r.in == nil {
			return strings.Compare(a.of.Dir, b.of.Dir)
		}
		return cmp.Compare(a.of.item, b.of.item)
	})
	for _, c := range p.inPackages {
		if c.hidden {
			p.notShown++
		}
	}
	open, n := hiddenLines(slices.Values(slices.DeleteFunc(slices.Clone(p.inPackages), func(c *pathChange) bool { return !c.open })))
	if g := &r.others; g.sum != nil {
		p.others = comma(g.shares()...) + ": the rest of the dependency trees\n"
		if p.notShown += g.files; g.open > 0 {
			open, n = append(open, p.others), n+g.open
		}
	}
	p.hidden, p.highRisk = append(p.hidden, open...), p.highRisk+n
	list, last := &r.paths[0], &r.paths[1]
	list.end()
	last.end()
	list.rest, list.diffLines.n = append(list.rest, last.rest...), list.diffLines.n+last.diffLines.n
	p.diff = list.text()
	return nil
}

// takeReport makes the report, and the group of each of its items. The lists of the git dirs come with it.
func (r *reading) takeReport(check depCheck) (err error) {
	p := &r.page
	var h *depreport.History
	if p.deps, h, err = check(r.roots[0], r.roots[1], r.files, r.gits); err != nil {
		return err
	}
	if err := r.takeHistory(h); err != nil {
		return err
	}
	if p.report, err = p.deps.Digest(); err != nil {
		return err
	}
	if p.deps.By == "count" { // an item for each package, in the order of their directories, after that of a check that failed
		dirs := slices.Sorted(maps.Keys(r.groups))
		for n, i := range p.deps.High {
			g := &group{count: countOf(i)}
			if at := n - (len(p.deps.High) - len(dirs)); at >= 0 {
				g = r.groups[dirs[at]]
			} else if err := r.count(g.count); err != nil {
				return err
			}
			g.item, r.items = n, append(r.items, g)
		}
		return nil
	}
	if r.in, err = p.deps.Covers(r.files); err != nil {
		return err
	}
	for _, g := range r.groups { // what a count would have taken
		r.l.Lines += g.count
	}
	r.others = group{round: roundRest, item: -1, fold: true}
	for n, i := range p.deps.High {
		g := &group{at: i.Dir, here: i.Added+i.Changed > 0 || i.Files == 0, round: roundNew, item: n, count: countOf(i), fold: true}
		if i.Class == depreport.Drift || i.Class == depreport.Anomaly {
			g.round = roundOdd
		}
		r.items = append(r.items, g)
		if err := r.count(g.count); err != nil {
			return err
		}
	}
	for _, i := range slices.Concat(p.deps.Routine.Direct, p.deps.Routine.Rest) {
		line := itemLine(i, nil)
		p.routine = append(p.routine, line)
		n := cost(line)
		if i.Direct { // it is on the page twice
			n *= 2
		}
		if err := r.count(n); err != nil {
			return err
		}
	}
	return nil
}

// shares is what the line of g says of the paths that it stands for.
func (g *group) shares() []string {
	if g == nil || g.sum == nil {
		return nil
	}
	files := many(g.files, "file")
	if g.dirs > 0 {
		files += " and " + many(g.dirs, "directory")
	}
	words := []string{files + " not shown", many(g.bytes, "byte")}
	if g.unread > 0 {
		words = append(words, many(g.unread, "file")+" not read")
	}
	return append(words, fmt.Sprintf("sha256 %x", g.sum.Sum(nil)))
}

// itemLine is the line of an item or of a routine entry, whose group is g. Its name comes in one word: a comma and a space in it would make
// it end as another package's line does.
func itemLine(i depreport.Item, g *group) string {
	class := i.Class
	switch class {
	case depreport.Tree: // which says nothing: each item of a count is one
		class = ""
	case "":
		class = "routine"
	}
	words := []string{class}
	if i.Direct {
		words = append(words, "direct")
	}
	for _, n := range []struct {
		n    int64
		word string
	}{{i.Added, "added"}, {i.Changed, "changed"}, {i.Deleted, "deleted"}} {
		if n.n > 0 {
			words = append(words, fmt.Sprintf("%d %s", n.n, n.word))
		}
	}
	line := comma(append(words, g.shares()...)...)
	if class != "" {
		line += " (" + i.Why + ")"
	}
	line += ": " + oneWord(i.Name)
	switch {
	case i.From != "":
		line += " " + versionOf(i.From) + " to " + cmp.Or(versionOf(i.Version), "no version")
	case i.Version != "":
		line += " " + versionOf(i.Version)
	}
	if i.Dir != "" { // a check that failed has none
		line += ", " + i.Dir
	}
	return line + "\n"
}

// versionOf is a version of a report on the page: what a task wrote of it is in one word each, the version, the package's own name, its source and who asks for it.
func versionOf(v string) string {
	v, marked := strings.CutPrefix(v, "!") // something in it was escaped
	version, source := depcheck.Split(v)
	source, asks, asked := strings.Cut(source, " for ")
	var words []string
	if version != "" {
		words = append(words, oneWord(version))
	}
	if source != "" {
		words = append(words, "=>")
		if own, from, ok := strings.Cut(source, " from "); ok && strings.HasPrefix(own, "npm:") {
			words, source = append(words, oneWord(own), "from"), from
		}
		words = append(words, oneWord(source))
	}
	if asked {
		words = append(words, "for", oneWord(asks))
	}
	if v = strings.Join(words, " "); marked {
		v = "!" + v
	}
	return v
}

// inRoundOf are the changes that round n shows.
func (p *reviewed) inRoundOf(n round) (cs []*pathChange) {
	for _, c := range p.inPackages {
		if c.of.round == n {
			cs = append(cs, c)
		}
	}
	return cs
}

// itemFiles are the lines of the files of the items that round n shows, below the line of each one.
func (p *reviewed) itemFiles(n round) iter.Seq[string] {
	return func(yield func(string) bool) {
		at := -1
		for _, c := range p.inRoundOf(n) {
			if c.of.item != at {
				if at = c.of.item; !yield(p.packages[at]) {
					return
				}
			}
			if !yield(c.line(c.words)+c.more) || !yield(c.text) {
				return
			}
		}
	}
}

// packageParts are the parts of the page about the packages: the one that comes before the project's own files, and those after them.
func (p *reviewed) packageParts() (first part, last []part) {
	d := p.deps
	first = part{name: "dependency packages", count: ": 0"}
	head := []string{"report " + p.report + "\n"}
	if d.By == "count" {
		if len(d.High) > 0 {
			first.count = fmt.Sprintf(": %d, all high-risk", len(d.High))
			if d.Failed != "" {
				head = append(head, "check failed: "+d.Failed+"\n")
			}
			head = slices.Concat(head, p.packages, []string{"no lockfile was read, so a planted file and an upgrade look the same here\n"})
		}
		first.lines = slices.Values(head)
		return first, []part{{"files of dependency packages", "", changeLines(p.inPackages, "")}}
	}
	if high, routine := len(d.High), len(p.routine); high+routine > 0 {
		odd := ""
		if p.mismatch > 0 {
			odd = fmt.Sprintf(", %d of them don't match their lockfile", p.mismatch)
			if p.mismatch == 1 {
				odd = ", 1 of them doesn't match its lockfile"
			}
		}
		first.count = fmt.Sprintf(": %d high-risk%s; %d routine", high, odd, routine)
	}
	direct := p.routine[:len(d.Routine.Direct)]
	if n := len(d.Routine.Rest); n > 0 {
		direct = append(slices.Clone(direct), fmt.Sprintf("routine: %d more, listed at the end\n", n))
	}
	first.lines = joined(slices.Values(head), slices.Values(p.packages), p.itemFiles(roundOdd), slices.Values(direct))
	rest := slices.Clone(p.routine)
	if p.others != "" {
		rest = append(rest, p.others)
	}
	return first, []part{{"files of new and changed packages", "", p.itemFiles(roundNew)},
		{"the rest of the dependency trees", "", joined(slices.Values(rest), changeLines(p.inRoundOf(roundRest), ""))}}
}
