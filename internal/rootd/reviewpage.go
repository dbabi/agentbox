package rootd

import (
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"io/fs"
	"iter"
	"maps"
	"path"
	"slices"
	"strings"

	"agentbox/internal/depreport"
	"agentbox/internal/gitdir"
	"agentbox/internal/rootd/attach"
	"agentbox/internal/shown"
	"agentbox/internal/treediff"
	"agentbox/internal/wsfs"
)

// What a review of a workspace shows (#165; ARCHITECTURE.md §7 step 1, §5.4 steps 3 and 5): all that differs between the base,
// which is the snapshot of the last clear, and S, the reviewed one. It leaves nothing out in silence: past a limit on paths or
// time the review ends, and a file whose content doesn't show is named and counted. Whatever a task wrote ends its line or is
// indented by four spaces, so it never passes for a line of agentbox's.

// class is why a review shows a path. It is also the order in which the content of files is read, and gets its room.
type class uint8

const (
	control    class = iota // a control path
	project                 // any other file
	gitLog                  // a log of git's: its new lines
	gitOwn                  // any other file of git's own: only that it changed
	dependency              // a file of an installed package that is none of these (reviewdeps.go)
)

const (
	notShown    = shown.Not
	notCompared = "too large to compare"
)

// How a page says it is in internal/shown, which the run for the git dirs of a workspace has too (#964).
type (
	meta  = shown.Meta
	sides = shown.Sides
)

var (
	shownPath, comma, many = shown.Path, shown.Comma, shown.Many
	said, linkTo           = shown.Said, shown.LinkTo
)

// pathChange is one path that a review shows: what became of it, and what shows of that.
type pathChange struct {
	rel     string // in the workspace, as a task wrote it
	verb    string // add, change or delete; "" for a log, and for a path that only became a control path, is none any more or is notCompared
	class   class
	dir     bool
	hidden  bool       // the content doesn't show
	words   string     // what its line says before the path
	more    string     // lines below that: a link's target, attributes
	text    string     // and then the diff of its content
	file    *sides     // of a file, until all of its class are read
	same    *sameTree  // it is a file as a human has read it already, and shows as a count alone
	ref     *refChange // what git has of it, in the review of a branch
	inGroup            // for a dependency
}

func (c *pathChange) path() string {
	if c.dir {
		return shownPath(c.rel) + "/"
	}
	return shownPath(c.rel)
}

// line is the change's own line, with words before the path.
func (c *pathChange) line(words string) string { return shown.Line(c.verb, words, c.rel, c.dir) }

func readMeta(e wsfs.Entry) (*meta, error) {
	m := &meta{Mode: e.Mode, UID: e.UID, GID: e.GID}
	if e.Mode&fs.ModeSymlink != 0 {
		var err error
		if m.Target, err = e.Readlink(); err != nil {
			return nil, err
		}
	}
	return m, e.Attrs(m.Attr)
}

// turned is whether only one of the two manifests names a path that both trees have.
type turned uint8

const (
	asBefore turned = iota
	nowControl
	noControl
)

func (t turned) String() string {
	return [...]string{"", "now a control path", "no longer a control path"}[t]
}

// gitPart is what changed in one git dir.
type gitPart struct {
	fresh, gone bool // the git dir itself is new, or gone
	moves       []string
	objects     int64
	files       map[string]bool // what else changed, in agentbox's words: a line has what a task wrote at its end alone
}

// changed notes that the file of git's own at rest changed. meta is whether its mode or its owner did, which neither a moved ref
// nor a new object tells.
func (g *gitPart) changed(rest string, meta bool) {
	top, _, _ := strings.Cut(rest, "/")
	if gitdir.IsLog(rest) && top != "logs" {
		top = "*HEAD files" // a task chose the name
	}
	g.files[top] = g.files[top] || meta
}

// moved is how many refs, HEADs and stash entries of the git dir are new, moved or gone: a git dir that is gone is one.
func (g *gitPart) moved() int64 {
	if g.gone {
		return 1
	}
	return int64(len(g.moves))
}

// line is what the approval has of the git dir dir: how much moved in it.
func (g *gitPart) line(dir string) string {
	if g.gone {
		return "git dir, gone: " + shownPath(dir) + "/"
	}
	return "git dir, " + many(g.moved(), "ref") + " moved, " + many(g.objects, "new object") + ": " + shownPath(dir) + "/"
}

// lines are what a review shows of the git dir dir.
func (g *gitPart) lines(dir string) string {
	at := ": " + shownPath(dir) + "/\n"
	if g.gone {
		return "git dir, gone" + at
	}
	words, changed := "git dir", "changed "
	if g.fresh {
		words, changed = "new git dir", "new "
	}
	told := func(files ...string) {
		maps.DeleteFunc(g.files, func(f string, meta bool) bool { return !meta && slices.Contains(files, f) })
	}
	if g.objects > 0 {
		words, changed = words+", "+many(g.objects, "new object"), "also "+changed
		told("objects")
	}
	if len(g.moves) > 0 { // which have their lines
		told("refs", "HEAD")
	}
	if fs := slices.Sorted(maps.Keys(g.files)); len(fs) > 0 {
		last := len(fs) - 1
		words += ", " + changed + strings.Join(fs[:last], ", ")
		if last > 0 {
			words += " and "
		}
		words += fs[last]
	}
	var b strings.Builder
	b.WriteString(words + at)
	for _, m := range g.moves {
		b.WriteString("    " + m + "\n")
	}
	return b.String()
}

// reviewed is what a review found.
type reviewed struct {
	digest                  string // S's tree digest
	added, changed, deleted int64
	notShown                int64 // files whose content doesn't show
	highRisk                int64 // the items of the dependency report, and of notShown those that no line of an item or of a routine entry answers for
	mismatch                int64 // of these items, the signs of an attack
	moves, objects          int64
	controlDigest           string // "" if no control path changed
	diff                    string // the paths alone, for the approval
	deps                    *depreport.Report
	report                  string       // its SHA-256
	hidden, git             []string     // lines
	packages, routine       []string     // those of the report's items, and of its routine entries
	others                  string       // the one of what neither names, if it stands for more than itself
	lists                   [2][]gitText // of commits: those that no branch reaches, and the others
	commits                 [2]int64     // how many each of them has
	same                    []string     // and those of the files that a human has read already
	control, files, logs    []*pathChange
	inPackages              []*pathChange // in the order of the items, and then what is in none
	branches                []TaintedBranch
	unknown                 bool     // one of them can be missing
	noted                   string   // how many notes the clear ends, or that nobody knows (notesPart)
	notes                   []string // and their lines
	since                   *part    // what changed since the human read the last review, before all else (sinceRead); nil: nothing to say
	short                   bool     // since, the branches and the notes are the whole page
}

// finish makes the parts of the page of what the first walk found: all but the packages. digest is S's tree digest.
func (r *reading) finish(digest string) error {
	p, diff := &r.page, &r.paths[0]
	p.digest = digest
	dirs := map[string]bool{}
	for t := range r.git {
		for dir := range r.git[t] {
			dirs[dir] = true
		}
	}
	gits := slices.SortedFunc(maps.Keys(dirs), order)
	for _, dir := range gits {
		g, old, new := r.part(dir), r.git[0][dir], r.git[1][dir]
		if g.fresh, g.gone = old == nil, new == nil; !g.gone {
			g.moves, r.gits = gitdir.Moves(old, new), append(r.gits, dir)
		}
		delete(r.git[0], dir)
		delete(r.git[1], dir)
		if !g.fresh && !g.gone && len(g.moves) == 0 && g.objects == 0 && len(g.files) == 0 {
			continue
		}
		lines := g.lines(dir)
		if err := cmp.Or(r.l.Err(r.roots[1], dir), r.count(cost(lines))); err != nil {
			return err
		}
		p.git, p.moves, p.objects = append(p.git, lines), p.moves+g.moved(), p.objects+g.objects
		diff.line(false, g.line(dir))
	}
	// stable, because a path that is another thing now has two changes
	slices.SortStableFunc(r.changes, func(a, b *pathChange) int { return order(a.rel, b.rel) })
	for i := 1; i < len(r.changes); i++ { // what stands in a directory's place comes after all that was in it, as in a walk (treediff.InStep)
		c := r.changes[i]
		if was := r.changes[i-1]; !was.dir || c.dir || c.rel != was.rel {
			continue
		}
		for ; i+1 < len(r.changes) && strings.HasPrefix(r.changes[i+1].rel, c.rel+"/"); i++ {
			r.changes[i] = r.changes[i+1]
		}
		r.changes[i] = c
	}
	p.hidden, p.notShown = hiddenLines(slices.Values(r.changes))
	for _, line := range p.hidden {
		if err := r.count(cost(line)); err != nil {
			return err
		}
	}
	h := sha256.New()
	for _, c := range r.changes {
		ctl := c.class == control
		switch {
		case c.class == gitLog:
			p.logs = append(p.logs, c)
			continue
		case ctl:
			p.control = append(p.control, c)
			v, ok := r.named(1, c.rel)
			attach.WriteState(h, c.rel, v, ok)
		case c.same != nil:
			c.same.files++
		default:
			p.files = append(p.files, c)
		}
		r.entry(diff, c)
	}
	for _, t := range r.sameTrees {
		if t.files == 0 {
			continue
		}
		line := many(t.files, "file") + ", the same as at " + t.at + ": " + shownPath(t.dir) + "/\n"
		if err := r.count(cost(line)); err != nil {
			return err
		}
		p.same = append(p.same, line)
	}
	if len(p.control) > 0 {
		for _, dir := range gits {
			g := r.part(dir)
			if g.gone {
				g.moves = []string{"gone"}
			}
			for _, m := range g.moves {
				fmt.Fprintf(h, "%q\n", dir+"/: "+m)
			}
		}
		io.WriteString(h, digest)
		p.controlDigest = hex.EncodeToString(h.Sum(nil))
	}
	return nil
}

// hiddenLines are the lines of those of cs whose content doesn't show, and how many these are. One line stands for all of a directory
// with more than dirNamed of them for one reason.
func hiddenLines(cs iter.Seq[*pathChange]) (lines []string, n int64) {
	type group struct {
		dir, item string
		start     *pathChange // the start of a long path is alone: its directory isn't known
	}
	of := func(c *pathChange) group {
		g := group{dir: path.Dir(c.rel)}
		if c.ref != nil {
			if g.item = c.ref.item; c.ref.Path.Cut() {
				g.start = c
			}
		}
		return g
	}
	in := map[group]int64{} // how many of them each has
	for c := range cs {
		if c.hidden {
			in[of(c)]++
			n++
		}
	}
	for c := range cs {
		g := of(c)
		if !c.hidden || in[g] == 0 {
			continue
		}
		line := c.line(strings.TrimSuffix(c.words, ", "+notShown))
		if in[g] > dirNamed {
			line = comma(many(in[g], "file")+" of one directory", g.item) + ": " + shownPath(g.dir) + "/\n"
			in[g] = 0
		}
		lines = append(lines, line)
	}
	return lines, n
}

// entry counts c, and adds its path to diff, of the approval.
func (r *reading) entry(diff *folded, c *pathChange) {
	ctl := c.class == control
	switch c.verb {
	case "add":
		r.page.added++
		diff.one(c.verb, c.rel, c.dir, ctl)
	case "delete":
		r.page.deleted++
		diff.one(c.verb, c.rel, c.dir, ctl)
	case "change":
		r.page.changed++
		diff.line(ctl, diffLine(c.verb, c.rel, 1, 0, false))
	default:
		diff.line(ctl, diffLine(cmp.Or(r.turned(c.rel).String(), notCompared)+":", c.rel, 1, 0, false))
	}
}

// The CLI lists the changed control paths again before it asks: the part that has them, and the start of its last line, which
// names none.
const (
	ControlPart  = "changed control paths"
	ControlsLast = "digest: " // with the 64 digits it fits in 80 columns, so no pager breaks it for a script
)

// paged gives the text of each part of a page to out, whole lines at a time.
type paged func(out func(part, text string) error) error

// part is a part of a page: its name, what its heading says after that, and its lines.
type part struct {
	name, count string
	lines       iter.Seq[string]
}

// inParts gives the parts to out. One with nothing in it is left out.
func inParts(out func(part, text string) error, parts ...part) error {
	for _, p := range parts {
		heading := "== " + p.name + p.count + " ==\n"
		for s := range p.lines {
			if err := out(p.name, heading+s); err != nil {
				return err
			}
			heading = ""
		}
	}
	return nil
}

// changeLines are the lines of cs with their texts, and last after them if there are any.
func changeLines(cs []*pathChange, last string) iter.Seq[string] {
	return func(yield func(string) bool) {
		for _, c := range cs {
			if !yield(c.line(c.words)+c.more) || !yield(c.text) {
				return
			}
		}
		if len(cs) > 0 {
			yield(last)
		}
	}
}

// joined is each of seqs after the other.
func joined(seqs ...iter.Seq[string]) iter.Seq[string] {
	return func(yield func(string) bool) {
		for _, lines := range seqs {
			for l := range lines {
				if !yield(l) {
					return
				}
			}
		}
	}
}

// differences is all that p found as one list, for the part since of another page. It has none of the headings, digests and counts
// that say what a human accepts, since those are that page's own.
func (p *reviewed) differences() iter.Seq[string] {
	return func(yield func(string) bool) {
		some := false
		packages := func(yield func(string) bool) {
			for _, l := range p.packages {
				if !yield("package, " + l) {
					return
				}
			}
		}
		for l := range joined(changeLines(p.control, ""), slices.Values(p.git), packages, slices.Values(p.same), changeLines(p.files, ""), changeLines(p.logs, ""), changeLines(p.inPackages, "")) {
			if some = true; !yield(l) {
				return
			}
		}
		if !some {
			yield("nothing that a review lists: a file has another time or inode, say, or git made an empty folder\n")
		}
	}
}

func (p *reviewed) page(out func(part, text string) error) error {
	n := 0 // lines of logs
	for _, c := range p.logs {
		n += strings.Count(c.text, "\n")
	}
	packages, last := p.packageParts()
	branches := part{name: "tainted branches", count: fmt.Sprintf(": %d", len(p.branches)), lines: branchLines(p.branches, p.unknown)}
	if p.unknown {
		branches.count = ": unknown"
	}
	notes := part{NotesPart, p.noted, slices.Values(p.notes)}
	parts := []part{
		{notShown, ": " + many(p.highRisk-int64(len(p.packages)), "high-risk item"), slices.Values(p.hidden)},
		{ControlPart, fmt.Sprintf(": %d", len(p.control)), changeLines(p.control, ControlsLast+p.controlDigest+"\n")},
		{"git", ": " + many(p.moves, "ref") + " moved, " + many(p.objects, "new object") + "; their content is not shown here", slices.Values(p.git)},
		{"commits that no branch reaches", fmt.Sprintf(": %d", p.commits[0]), listLines("not listed: new objects that no commit, tag or staged file here uses\n", p.lists[0])},
		branches,
		packages,
		notes,
		{"files", "", joined(slices.Values(p.same), changeLines(p.files, ""))},
		{"other commits", fmt.Sprintf(": %d", p.commits[1]), listLines("", p.lists[1])},
		{"git logs", ": " + many(int64(n), "new line"), changeLines(p.logs, "")},
	}
	parts = append(parts, last...)
	if p.since != nil {
		parts = slices.Insert(parts, 0, *p.since)
	}
	if p.short { // a branch and a note are no files of the workspace, so the page still names them
		parts = []part{*p.since, branches, notes}
	}
	return inParts(out, parts...)
}

// order is treediff.Before as a comparison.
func order(a, b string) int {
	switch {
	case a == b:
		return 0
	case treediff.Before(a, b):
		return -1
	}
	return 1
}
