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
	"syscall"

	"agentbox/internal/depreport"
	"agentbox/internal/escape"
	"agentbox/internal/gitdir"
	"agentbox/internal/rootd/attach"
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
	notShown    = "content not shown"
	notCompared = "too large to compare"
)

// pathChange is one path that a review shows: what became of it, and what shows of that.
type pathChange struct {
	rel    string // in the workspace, as a task wrote it
	verb   string // add, change or delete; "" for a log, and for a path that only became a control path, is none any more or is notCompared
	class  class
	dir    bool
	link   bool       // in one of the two trees
	hidden bool       // the content doesn't show
	words  string     // what its line says before the path
	more   string     // lines below that: a link's target, attributes
	text   string     // and then the diff of its content
	file   *sides     // of a file, until all of its class are read
	of     *group     // the package that shows it, for a dependency
	same   *sameTree  // it is a file as a human has read it already, and shows as a count alone
	ref    *refChange // what git has of it, in the review of a branch
}

func (c *pathChange) path() string {
	if c.dir {
		return shownPath(c.rel) + "/"
	}
	return shownPath(c.rel)
}

// line is the change's own line, with words before the path.
func (c *pathChange) line(words string) string {
	return strings.Trim(c.verb+" "+words, " ") + ": " + c.path() + "\n"
}

// sides are the size and the SHA-256 of a file in the base and in S: size -1 for no file, no sum for one that wasn't read.
type sides struct {
	words string // what the file's line says beside these
	size  [2]int64
	sum   [2]string // its bytes, not in hex: a review can hold a million
}

func (s *sides) String() string {
	one := func(t int, was string) string {
		if s.size[t] < 0 {
			return ""
		}
		if size := was + many(s.size[t], "byte"); s.sum[t] == "" {
			return size
		} else {
			return fmt.Sprintf("%s, sha256 %x", size, s.sum[t])
		}
	}
	return comma(one(1, ""), one(0, "was "))
}

func comma(words ...string) string {
	return strings.Join(slices.DeleteFunc(words, func(w string) bool { return w == "" }), ", ")
}

// many is n of a thing.
func many(n int64, thing string) string {
	if n == 1 {
		return "1 " + thing
	}
	if s, y := strings.CutSuffix(thing, "y"); y && thing != "day" {
		thing = s + "ie"
	}
	return fmt.Sprintf("%d %ss", n, thing)
}

// meta is what a line shows of an entry beside its content.
type meta struct {
	mode     fs.FileMode // with the type and the setuid, setgid and sticky bits
	uid, gid uint32
	links    uint64 // how many names a control path's file has, 0 for anything else
	target   string // of a link, or the commit of a submodule
	attrs    []attribute
	held     int // bytes of attrs
}

// attribute is an extended attribute.
type attribute struct{ name, value string }

func (m *meta) attr(name string, v []byte) error {
	if m.held += len(name) + len(v); m.held > maxAttrs {
		return syscall.E2BIG
	}
	m.attrs = append(m.attrs, attribute{name, string(v)})
	return nil
}

func readMeta(e wsfs.Entry) (*meta, error) {
	m := &meta{mode: e.Mode, uid: e.UID, gid: e.GID}
	if e.Mode&fs.ModeSymlink != 0 {
		var err error
		if m.target, err = e.Readlink(); err != nil {
			return nil, err
		}
	}
	return m, e.Attrs(m.attr)
}

// said is what a review says of a path beside its content, whose metadata is old in the base, nil if it isn't there, and new in
// S: the words of its line and the lines below it. A new path's owner shows unless it is owner. moved is whether the two differ.
func said(old, new *meta, owner [2]uint32) (words, more string, moved bool) {
	var ws []string
	say := func(format string, args ...any) { ws = append(ws, fmt.Sprintf(format, args...)) }
	var b strings.Builder
	below := func(format string, args ...any) { fmt.Fprintf(&b, "    "+format+"\n", args...) }
	kind := kindOf(new.mode)
	other := old != nil && old.mode.Type() != new.mode.Type()
	switch {
	case other:
		say("now a %s", kind)
	case kind != "file":
		say("%s", kind)
	}
	moved = old == nil || other
	switch {
	case kind == "link", kind == "submodule": // whose mode means nothing
	case moved:
		say("mode %s", octal(new.mode))
	case old.mode != new.mode:
		say("mode %s, was %s", octal(new.mode), octal(old.mode))
		moved = true
	}
	switch at := [2]uint32{new.uid, new.gid}; {
	case old == nil && at != owner:
		say("owner %d:%d", new.uid, new.gid)
	case old != nil && at != [2]uint32{old.uid, old.gid}:
		say("owner %d:%d, was %d:%d", new.uid, new.gid, old.uid, old.gid)
		moved = true
	}
	if other {
		say("was a %s", kindOf(old.mode))
	}
	if old == nil {
		old = &meta{}
	}
	switch {
	case old.links > 0 && new.links > 0 && old.links != new.links:
		say("%s, was %d", many(int64(new.links), "hard link"), old.links)
		moved = true
	case new.links > 1:
		say("%d hard links", new.links)
	}
	if old.target != new.target {
		if moved = true; new.target != "" {
			below("to: %s", shownPath(new.target))
		}
		if old.target != "" {
			below("was to: %s", shownPath(old.target))
		}
	}
	had := map[string]attribute{}
	for _, a := range old.attrs {
		had[a.name] = a
	}
	n := b.Len()
	for _, a := range new.attrs {
		was, changed := had[a.name]
		delete(had, a.name)
		if changed && was == a {
			continue
		}
		if changed {
			below("attribute, changed: %s", shownPath(a.name))
		} else {
			below("attribute, new: %s", shownPath(a.name))
		}
		value, _ := escape.Exact(a.value)
		below("    %s: %s", many(int64(len(a.value)), "byte"), value)
	}
	for _, name := range slices.Sorted(maps.Keys(had)) {
		below("attribute, gone: %s", shownPath(name))
	}
	if b.Len() > n {
		if moved = true; old.mode != 0 {
			say("attributes")
		}
	}
	return strings.Join(ws, ", "), b.String(), moved
}

func kindOf(m fs.FileMode) string {
	switch m.Type() {
	case 0:
		return "file"
	case fs.ModeDir:
		return "directory"
	case fs.ModeSymlink:
		return "link"
	case fs.ModeNamedPipe:
		return "FIFO"
	case fs.ModeSocket:
		return "socket"
	case fs.ModeIrregular: // of a branch (refMode): a file system has none
		return "submodule"
	}
	return "device"
}

// octal is a mode as chmod takes it.
func octal(m fs.FileMode) string {
	n := uint32(m.Perm())
	for i, b := range []fs.FileMode{fs.ModeSticky, fs.ModeSetgid, fs.ModeSetuid} {
		if m&b != 0 {
			n |= 0o1000 << i
		}
	}
	return fmt.Sprintf("%04o", n)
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
	highRisk                int64 // the packages, and of notShown those that are in no package's part
	moves, objects          int64
	controlDigest           string           // "" if no control path changed
	diff                    string           // the paths alone, for the approval
	report                  string           // the SHA-256 of the dependency report
	items                   []depreport.Item // of it
	hidden, git, packages   []string         // lines
	same                    []string         // and those of the files that a human has read already
	control, files, logs    []*pathChange
	inPackages              []*pathChange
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
			g.moves = gitdir.Moves(old, new)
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
	for i := 1; i < len(r.changes); i++ { // what stands in a directory's place comes after all that was in it, as in a walk (inStep)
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
			if g.item = c.ref.item; c.ref.path.cut() {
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
	found, packages := ": 0", []string{"report " + p.report + "\n"}
	if len(p.packages) > 0 {
		found = fmt.Sprintf(": %d, all high-risk", len(p.packages))
		packages = slices.Concat(packages, p.packages, []string{"no lockfile was read, so a planted file and an upgrade look the same here\n"})
	}
	branches := part{name: "tainted branches", count: fmt.Sprintf(": %d", len(p.branches)), lines: branchLines(p.branches, p.unknown)}
	if p.unknown {
		branches.count = ": unknown"
	}
	notes := part{NotesPart, p.noted, slices.Values(p.notes)}
	parts := []part{
		{notShown, ": " + many(p.highRisk-int64(len(p.items)), "high-risk item"), slices.Values(p.hidden)},
		{ControlPart, fmt.Sprintf(": %d", len(p.control)), changeLines(p.control, ControlsLast+p.controlDigest+"\n")},
		{"git", ": " + many(p.moves, "ref") + " moved, " + many(p.objects, "new object") + "; their content is not shown here", slices.Values(p.git)},
		branches,
		{"dependency packages", found, slices.Values(packages)},
		notes,
		{"files", "", joined(slices.Values(p.same), changeLines(p.files, ""))},
		{"git logs", ": " + many(int64(n), "new line"), changeLines(p.logs, "")},
		{"files of dependency packages", "", changeLines(p.inPackages, "")},
	}
	if p.since != nil {
		parts = slices.Insert(parts, 0, *p.since)
	}
	if p.short { // a branch and a note are no files of the workspace, so the page still names them
		parts = []part{*p.since, branches, notes}
	}
	return inParts(out, parts...)
}

// order is before as a comparison.
func order(a, b string) int {
	switch {
	case a == b:
		return 0
	case before(a, b):
		return -1
	}
	return 1
}
