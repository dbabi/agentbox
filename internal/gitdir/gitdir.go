// Package gitdir reads the refs, HEAD and the stash of a git dir in a tree that a task can write, for a review of what changed
// there (ARCHITECTURE.md §7, #165). It runs no git: a repo's config can start programs, and rootd is root. It reads a file
// only if it is just as git writes it. Any other one counts as a ref that moved, never as one that didn't.
package gitdir

import (
	"encoding/binary"
	"errors"
	"io"
	"maps"
	"regexp"
	"slices"
	"strings"

	"agentbox/internal/escape"
	"agentbox/internal/secrets"
	"agentbox/internal/wsfs"
)

const (
	maxFile = 16 << 20 // the largest file that is read for refs: packed-refs with 250,000 of them
	maxRef  = 8 << 10  // the largest loose ref or HEAD: a path, which another ref's name is, has at most 4 KiB
	maxLog  = 1 << 20  // the largest log: of a larger file, a review shows no text anyway, so its lines aren't checked
)

// Why a file counts as moved.
const (
	notGits  = "can't be read as git writes it"
	tooLarge = "is over 16 MiB"
	reftable = "has its refs in a reftable, which agentbox can't read"
)

const stashRef, stashLog = "refs/stash", "logs/refs/stash"

// Dir is what a walk of a tree finds of one git dir, each file by its path below it. The zero Dir is an empty one.
type Dir struct {
	files map[string]string // what the files that hold refs, HEAD and the stash have in them
	bad   map[string]string // why one of them can't be read
}

// Take reads e, at rest below the git dir, if it holds a ref, HEAD or the stash. A walk gives it each entry of the git dir.
func (d *Dir) Take(e wsfs.Entry, rest string) error {
	refs := strings.HasPrefix(rest, "refs/")
	switch {
	case rest == "reftable":
		d.put(rest, "", reftable)
		return nil
	case !refs && rest != "HEAD" && rest != "packed-refs" && rest != stashLog, e.IsDir() && (refs || rest == stashLog):
		return nil // the dir of refs/stash/x has that name too
	}
	b, why := "", ""
	switch {
	case !e.Mode.IsRegular():
		why = notGits
	case e.Size > maxRef && (refs || rest == "HEAD"):
		why = notGits
	case e.Size > maxFile:
		why = tooLarge
	default:
		f, err := e.Open()
		if err != nil {
			return err
		}
		defer f.Close()
		all, err := f.ReadAll(maxFile)
		if errors.Is(err, wsfs.ErrTooLarge) {
			why = tooLarge
		} else if err != nil {
			return err
		}
		b = string(all)
	}
	d.put(rest, b, why)
	return e.Keep(len(e.Rel) + len(d.files[rest]) + 64)
}

// put records the file at rest with b in it, or why it can't be read.
func (d *Dir) put(rest, b, why string) {
	if d.files == nil {
		d.files, d.bad = map[string]string{}, map[string]string{}
	}
	ok := true
	switch rest {
	case "packed-refs":
		_, ok = packed(b)
	case stashLog:
		_, ok = stash(b)
	default:
		_, ok = value(b)
	}
	if why == "" && !ok {
		why = notGits
	}
	if why != "" {
		d.bad[rest] = why
	} else {
		d.files[rest] = b
	}
}

// Own reports whether e, at rest below the git dir, is one of git's own files or dirs, by its name and its form, and how many
// objects it holds: the review shows those as numbers and moved refs, or as the text of a log. Whatever else stands in
// their place, as a script with the name of an object does, is not. Take has had e.
func (d *Dir) Own(e wsfs.Entry, rest string) (own bool, objects int64, err error) {
	if e.Mode&wsfs.Special != 0 || !e.IsDir() && (!e.Mode.IsRegular() || e.Mode.Perm()&0o111 != 0) {
		return false, 0, nil
	}
	some := errors.New("it has an attribute")
	if err := e.Attrs(func(string, []byte) error { return some }); err != nil {
		if err == some {
			err = nil
		}
		return false, 0, err
	}
	top, _, _ := strings.Cut(rest, "/")
	switch {
	case e.IsDir():
		return top == "refs" || top == "logs" || objectDir.MatchString(rest), 0, nil
	case rest == "HEAD" || rest == "packed-refs" || top == "refs":
		_, own = d.files[rest]
		return own, 0, nil
	case IsLog(rest) && e.Size <= maxLog:
		line := headLine
		if top == "logs" {
			line = logLine
		} else if rest == "FETCH_HEAD" {
			line = fetchLine
		}
		b, err := start(e, maxLog)
		return written(b, line), 0, err
	}
	b, err := start(e, 12)
	if err != nil {
		return false, 0, err
	}
	begins := func(magic string) bool { return strings.HasPrefix(b, magic) }
	pack := packFile.FindStringSubmatch(rest)
	switch {
	case object.MatchString(rest):
		// a zlib stream's first two bytes (RFC 1950): deflate, a window that exists, no dictionary, and the check bits
		if len(b) >= 2 && b[0]&15 == 8 && b[0]>>4 <= 7 && b[1]&32 == 0 && (int(b[0])<<8|int(b[1]))%31 == 0 {
			return true, 1, nil
		}
	case pack != nil && pack[2] == "pack":
		if begins("PACK") && len(b) >= 12 {
			return true, int64(binary.BigEndian.Uint32([]byte(b[8:12]))), nil
		}
	case pack != nil:
		return begins(packMagic[pack[2]]), 0, nil
	case rest == "index":
		return begins("DIRC"), 0, nil
	case rest == "objects/pack/multi-pack-index":
		return begins("MIDX"), 0, nil
	case rest == "objects/info/commit-graph" || graph.MatchString(rest):
		return begins("CGPH"), 0, nil
	}
	return false, 0, nil
}

const oid = `([0-9a-f]{40}|[0-9a-f]{64})`

var (
	objectDir = regexp.MustCompile(`^objects(/([0-9a-f]{2}|pack|info|info/commit-graphs))?$`)
	object    = regexp.MustCompile(`^objects/[0-9a-f]{2}/([0-9a-f]{38}|[0-9a-f]{62})$`)
	packFile  = regexp.MustCompile(`^objects/pack/pack-` + oid + `\.(pack|idx|rev|bitmap|mtimes)$`)
	graph     = regexp.MustCompile(`^objects/info/commit-graphs/graph-` + oid + `\.graph$`)
	rootRef   = regexp.MustCompile(`^[A-Z_-]+$`) // HEAD, ORIG_HEAD and the like, as git calls them

	// a line of a log: the ids before and after, who did it and when, and what it was; one of FETCH_HEAD; and one of any other
	// *HEAD but HEAD
	logLine   = regexp.MustCompile(`^(?:[0-9a-f]{40} ([0-9a-f]{40})|[0-9a-f]{64} ([0-9a-f]{64})) [^<>]*<[^<>]*> [0-9]+ [+-][0-9]{4,5}(?:\t(.*))?$`)
	fetchLine = regexp.MustCompile(`^` + oid + `(?:\t(?:not-for-merge)?\t.*)?$`)
	headLine  = regexp.MustCompile(`^` + oid + `$`)

	packMagic = map[string]string{"idx": "\xfftOc", "rev": "RIDX", "bitmap": "BITM", "mtimes": "MTME"}
)

// start is the first n bytes of e, or all of it.
func start(e wsfs.Entry, n int64) (string, error) {
	f, err := e.Open()
	if err != nil {
		return "", err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, n))
	return string(b), err
}

// written reports whether each line of b is one as line has it.
func written(b string, line *regexp.Regexp) bool {
	for b != "" {
		l, rest, lf := strings.Cut(b, "\n")
		if !lf || !line.MatchString(l) {
			return false
		}
		b = rest
	}
	return true
}

// IsGits reports whether rest, a path below a git dir, is where git keeps its objects, refs, logs and index. No name says
// that what is there is git's (Own).
func IsGits(rest string) bool {
	top, _, _ := strings.Cut(rest, "/")
	return top == "objects" || top == "refs" || top == "logs" || rest == "index" || rest == "packed-refs" || rest == "HEAD" || IsLog(rest)
}

// IsLog reports whether rest, a path below a git dir, has the name of a file whose lines git reflog and the like show: the log
// of a ref or of HEAD, or a *HEAD other than HEAD.
func IsLog(rest string) bool {
	n, log := strings.CutPrefix(rest, "logs/")
	return log && isRef(n) || rootRef.MatchString(n) && (log || strings.HasSuffix(n, "HEAD") && n != "HEAD")
}

// Moves is a line for each ref, HEAD and stash entry that is new, moved or gone between two states of one git dir, and for each
// file of the new one that can't be read. A nil Dir is no git dir. Each line is printable, and ends in what a task wrote.
func Moves(old, new *Dir) []string {
	if old == nil {
		old = &Dir{}
	}
	if new == nil {
		new = &Dir{}
	}
	bad := map[string]string{}
	for f, why := range old.bad {
		bad[f] = why + " in the base"
	}
	maps.Copy(bad, new.bad)
	if len(bad) == 0 && maps.Equal(old.files, new.files) {
		return nil
	}
	var out, moved, gone []string
	for _, f := range slices.Sorted(maps.Keys(bad)) {
		out = append(out, bad[f]+", so it counts as moved: "+name(f))
	}
	was, a, told := old.refs()
	is, b, tells := new.refs()
	if told && tells { // the entries' own lines say it
		delete(was, stashRef)
		delete(is, stashRef)
	}
	for _, r := range slices.Sorted(maps.Keys(is)) {
		switch v, ok := was[r]; {
		case bad[r] != "": // it has its line
		case !ok:
			out = append(out, "new at "+shown(is[r])+": "+name(r))
		case v != is[r]:
			moved = append(moved, "moved from "+shown(v)+" to "+shown(is[r])+": "+name(r))
		}
	}
	for _, r := range slices.Sorted(maps.Keys(was)) {
		if _, ok := is[r]; !ok && bad[r] == "" && (r == "HEAD" || new.bad["packed-refs"] == "") { // else it can be a packed one now
			gone = append(gone, "gone, was at "+shown(was[r])+": "+name(r))
		}
	}
	fresh, kept := split(b, a)
	lost, before := split(a, b)
	out = slices.Concat(out, moved, gone)
	entry := func(what string, e entry) { out = append(out, what+e.id+": "+escape.Name(e.text)) }
	for _, e := range fresh {
		entry("new stash entry at ", e)
	}
	for i, e := range kept {
		if e != before[i] { // git stash pop takes the last one
			entry("moved stash entry at ", e)
		}
	}
	if new.bad[stashLog] == "" {
		for _, e := range lost {
			entry("gone stash entry, was at ", e)
		}
	}
	return out
}

// split is the entries of a that b lacks, and those that it has.
func split(a, b []entry) (lacks, has []entry) {
	n := map[entry]int{}
	for _, e := range b {
		n[e]++
	}
	for _, e := range a {
		if n[e]--; n[e] < 0 {
			lacks = append(lacks, e)
		} else {
			has = append(has, e)
		}
	}
	return lacks, has
}

// refs is each ref and HEAD with what it holds, as git finds it: a loose ref goes before a packed one. told is whether the
// entries of the stash say what refs/stash holds: it is the last of them, or there is neither.
func (d *Dir) refs() (refs map[string]string, entries []entry, told bool) {
	refs, _ = packed(d.files["packed-refs"])
	for f, b := range d.files {
		if f == "HEAD" || strings.HasPrefix(f, "refs/") {
			refs[f], _ = value(b)
		}
	}
	last := ""
	if entries, _ = stash(d.files[stashLog]); len(entries) > 0 {
		last = entries[len(entries)-1].id
	}
	return refs, entries, refs[stashRef] == last
}

// Commit is the id that HEAD stands at, on a branch or not, and "" if the files don't tell. A task wrote them, so it says nothing of the
// work tree.
func (d *Dir) Commit() string {
	refs, _, _ := d.refs()
	at := refs["HEAD"]
	for range 5 { // git follows no more of them
		n, sym := strings.CutPrefix(at, "ref: ")
		if !sym {
			break
		}
		at = refs[n]
	}
	if !isID(at) {
		return ""
	}
	return at
}

// Head is the object that HEAD names, a commit's id unless a task wrote it, and "" for a branch that has no commit yet or if there is no
// HEAD. d is the git dir with the HEAD, and common the one with its branches: another one for a linked worktree. ok is false if a file
// in between can't be read as git writes it.
func (d *Dir) Head(common *Dir) (id string, ok bool) {
	own, _, _ := d.refs()
	refs, _, _ := common.refs()
	at, from := "HEAD", d
	for range 6 { // git follows 5 of them
		v, is := refs[at]
		if from == d {
			v, is = own[at]
		}
		switch n, sym := strings.CutPrefix(v, "ref: "); {
		case from.bad[at] != "" || from.bad["reftable"] != "" || !is && at != "HEAD" && from.bad["packed-refs"] != "":
			return "", false
		case !is:
			return "", true
		case !sym:
			return v, true
		default:
			at, from = n, common
			for _, own := range []string{"refs/bisect/", "refs/worktree/", "refs/rewritten/"} { // each worktree has its own of these
				if strings.HasPrefix(n, own) {
					from = d
				}
			}
		}
	}
	return "", false
}

// Tips are the objects that the branches, the tags and the remote branches of d name.
func (d *Dir) Tips() []string {
	var ids []string
	refs, _, _ := d.refs()
	for _, r := range slices.Sorted(maps.Keys(refs)) {
		if isBranch(r) && isID(refs[r]) {
			ids = append(ids, refs[r])
		}
	}
	return ids
}

// Unread reports whether a file can't be read that can say where HEAD, a branch, a tag or a remote branch stands. Tips and Head lack that then.
func (d *Dir) Unread() bool {
	for f := range d.bad {
		if f == "HEAD" || f == "packed-refs" || f == "reftable" || isBranch(f) {
			return true
		}
	}
	return false
}

// isBranch reports whether the ref r is a branch, a tag or a remote branch.
func isBranch(r string) bool {
	return strings.HasPrefix(r, "refs/heads/") || strings.HasPrefix(r, "refs/tags/") || strings.HasPrefix(r, "refs/remotes/")
}

// Named is each ref of the state new of a git dir that isn't there in the state old, or names another object there, with the id of its
// object. A nil Dir is no git dir. HEAD is none of them, and neither is a ref that stands for another one.
func Named(old, new *Dir) map[string]string {
	was, is := map[string]string{}, map[string]string{}
	if old != nil {
		was, _, _ = old.refs()
	}
	if new != nil {
		is, _, _ = new.refs()
	}
	maps.DeleteFunc(is, func(r, v string) bool { return r == "HEAD" || !isID(v) || was[r] == v })
	return is
}

// SHA256 reports whether a ref or a stash entry of d has an id of 64 digits, as only a repo with SHA-256 has them.
func (d *Dir) SHA256() bool {
	refs, entries, _ := d.refs()
	for _, v := range refs {
		if isID(v) && len(v) == 64 {
			return true
		}
	}
	return slices.ContainsFunc(entries, func(e entry) bool { return len(e.id) == 64 })
}

// value is what a loose ref or HEAD with b in it holds: an object's id, or "ref: " and the name of another ref. ok is false for
// a file that git doesn't write so.
func value(b string) (v string, ok bool) {
	v, ok = strings.CutSuffix(b, "\n")
	if n, sym := strings.CutPrefix(v, "ref: "); sym {
		return v, ok && isRef(n)
	}
	return v, ok && isID(v)
}

func isID(s string) bool {
	return (len(s) == 40 || len(s) == 64) && strings.Trim(s, "0123456789abcdef") == ""
}

// isRef reports whether n is a ref's full name as git check-ref-format takes it.
func isRef(n string) bool {
	if !strings.HasPrefix(n, "refs/") || strings.HasSuffix(n, ".") || strings.Contains(n, "..") || strings.Contains(n, "@{") ||
		strings.ContainsFunc(n, func(r rune) bool { return r <= ' ' || r == 0x7f || strings.ContainsRune(`~^:?*[\`, r) }) {
		return false
	}
	return !slices.ContainsFunc(strings.Split(n, "/"), func(s string) bool { return s == "" || s[0] == '.' || strings.HasSuffix(s, ".lock") })
}

// packed is the refs in a packed-refs file with b in it.
func packed(b string) (refs map[string]string, ok bool) {
	refs = map[string]string{}
	sorted, last, peel := false, "", false // the header says that the refs are in order; the last one; it can have a "^" line
	for first := true; b != ""; first = false {
		line, rest, lf := strings.Cut(b, "\n")
		b = rest
		if traits, is := strings.CutPrefix(line, "# pack-refs with:"); is && first && lf {
			for _, t := range strings.Fields(traits) {
				if t != "peeled" && t != "fully-peeled" && t != "sorted" {
					return refs, false
				}
				sorted = sorted || t == "sorted"
			}
			continue
		}
		if id, is := strings.CutPrefix(line, "^"); is && peel && lf && isID(id) {
			peel = false // what the tag before it points to, which the tag's own id settles
			continue
		}
		id, n, _ := strings.Cut(line, " ")
		if _, twice := refs[n]; twice || !lf || !isID(id) || !isRef(n) || sorted && n < last {
			return refs, false
		}
		refs[n], last, peel = id, n, true
	}
	return refs, true
}

// entry is one entry of the stash: the id of its commit, and its message.
type entry struct{ id, text string }

// stash is the entries in the log of refs/stash with b in it, oldest first.
func stash(b string) (es []entry, ok bool) {
	for b != "" {
		line, rest, lf := strings.Cut(b, "\n")
		m := logLine.FindStringSubmatch(line)
		if m == nil || !lf {
			return es, false
		}
		es, b = append(es, entry{m[1] + m[2], m[3]}), rest
	}
	return es, true
}

// shown is what a ref holds as a line shows it: an id, or the name of the ref that it stands for.
func shown(v string) string {
	if n, sym := strings.CutPrefix(v, "ref: "); sym {
		return name(n)
	}
	return v
}

// name is a ref's or a file's name as a line shows it: escaped, "!" before it if anything was, and none that holds a
// credential.
func name(n string) string { return escape.Name(secrets.Clean(n)) }
