package rootd

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"io"
	"io/fs"
	"iter"
	"slices"
	"strconv"
	"strings"

	"agentbox/internal/controlpaths"
	"agentbox/internal/escape"
	"agentbox/internal/secrets"
	"agentbox/internal/wsfs"
)

// A restore's diff and its tree digests (#360), and what a review of a workspace compares (#165, review.go): one streaming
// walk of two trees in step with wsfs, which compares metadata only, so it reads no file of either tree.

// maxDiff is the most a restore's diff text holds, after escaping: its pending.get reply's JSON at most doubles each
// byte, so the line stays under the laptop's 4 MiB.
const maxDiff = 1 << 20

// node is one entry of a walk as a diff compares it and the digests take it: the path, and the metadata.
// A directory's own size and ctime move with its entries, which are compared one by one, and a swap moves the root's,
// so a directory's metadata is its type, mode and owner, and if it has any, its setuid, setgid and sticky bits and its
// extended attributes, ACLs among them. Without one it is what it was before #165, so a snapshot that was digested then
// still restores. Anything else's adds its size, its inode number, which a btrfs snapshot keeps
// and a file written anew and renamed into place doesn't, its ctime, which no session can set back and every other change
// moves, and a link's target. So a false difference adds a line, and nothing changes unseen.
type node struct {
	rel  string // slash-separated; "." for the root
	dir  bool
	meta string
	e    wsfs.Entry // good until the walk goes on
}

// stamp is what moves whenever an entry that is not a directory changes: its inode number and its ctime. A var: tests
// copy trees, which keeps neither, so they stamp a file's content.
var stamp = func(e wsfs.Entry) (string, error) {
	return strconv.FormatUint(e.Ino, 10) + " " + strconv.FormatInt(e.Ctime.UnixNano(), 10), nil
}

// nodes walks root with wsfs: every entry, depth first in lexical order, with its metadata. A link's target is read,
// never followed. An error's path shows each name in it that holds a credential as the credential scan shows it, so
// none reaches a reply or the journal (#224).
func nodes(root string) iter.Seq2[node, error] { return nodesIn(nil, root, nil) }

// nodesIn is nodes within the limit l, which passes each entry to see first, unless that is nil.
func nodesIn(l *wsfs.Limit, root string, see func(wsfs.Entry) error) iter.Seq2[node, error] {
	return func(yield func(node, error) bool) {
		stopped := errors.New("stopped")
		err := l.Walk(root, func(e wsfs.Entry) error {
			if see != nil {
				if err := see(e); err != nil {
					return err
				}
			}
			n, err := nodeOf(e)
			if err == nil && !yield(n, nil) {
				err = stopped
			}
			return err
		})
		var pe *fs.PathError
		if errors.As(err, &pe) {
			pe.Path = secrets.Clean(pe.Path)
		}
		if err != nil && err != stopped {
			yield(node{}, err)
		}
	}
}

// nodeOf is e with its metadata.
func nodeOf(e wsfs.Entry) (node, error) {
	n := node{rel: e.Rel, dir: e.IsDir(), meta: fmt.Sprintf("%x %d %d", uint32(e.Mode&^wsfs.Special), e.UID, e.GID), e: e}
	if n.dir {
		if bits := e.Mode & wsfs.Special; bits != 0 {
			n.meta += fmt.Sprintf(" special %x", uint32(bits))
		}
		return n, e.Attrs(func(name string, v []byte) error {
			n.meta += fmt.Sprintf(" attribute %q %x", name, sha256.Sum256(v))
			return nil
		})
	}
	st, err := stamp(e)
	if err != nil {
		return n, err
	}
	n.meta += fmt.Sprintf(" %d %s", e.Size, st)
	if e.Mode&fs.ModeSymlink != 0 {
		l, err := e.Readlink()
		if err != nil {
			return n, err
		}
		n.meta += "\x00" + l // a target holds no NUL
	}
	return n, nil
}

// feed adds n to a tree digest: its path and its metadata, each ended by a NUL. No path holds one, and the metadata's
// one NUL comes before a link's target, which holds none, so two different trees never feed the same bytes.
func feed(h hash.Hash, n node) {
	io.WriteString(h, n.rel)
	h.Write([]byte{0})
	io.WriteString(h, n.meta)
	h.Write([]byte{0})
}

// treeDigest is the digest of the tree at root, as diffTrees takes each side's: the execution's re-check and
// recovery read the live tree's.
func treeDigest(root string) (string, error) { return treeDigestIn(nil, root) }

// reviewedDigest is treeDigest of root, the workspace of acct or a snapshot of it, within what a review reads of a tree: its entries,
// and the time that ctx has left. The error of a tree past that has the way out, and names the workspace: nobody can delete anything
// from a snapshot.
func reviewedDigest(ctx context.Context, acct Account, root string) (string, error) {
	d, err := treeDigestIn(&wsfs.Limit{Ctx: ctx, Entries: reviewEntries}, root)
	var te *wsfs.TreeError
	if errors.As(err, &te) {
		err = errors.New(wayOut(&wsfs.TreeError{Root: acct.Workspace, Path: te.Path, Why: te.Why}, acct.Name, "run agentbox taint review "+acct.Name+" again"))
	}
	return d, err
}

// treeDigestIn is treeDigest within the limit l.
func treeDigestIn(l *wsfs.Limit, root string) (string, error) {
	h := sha256.New()
	for n, err := range nodesIn(l, root, nil) {
		if err != nil {
			return "", err
		}
		feed(h, n)
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// askAgain is what comes after the way out of a restore that a tree refused (wayOut).
const askAgain = "ask for the restore again, or run agentbox task undo again"

// diffErr is err, of a diff of acct's live workspace against one of its snapshots, as an admin sees it. Nobody can delete
// anything from a snapshot, so one that a walk doesn't take in has no way out.
func diffErr(err error, acct Account) string {
	var te *wsfs.TreeError
	if errors.As(err, &te) && te.Root != acct.Workspace {
		return fmt.Sprintf("this snapshot can't be restored: %s %s", strconv.QuoteToASCII(secrets.Clean(te.Path)), te.Why)
	}
	return wayOut(err, acct.Name, askAgain)
}

// restoreDiff is what a restore of a snapshot over the live tree changes, as P binds it: the diff text, its exact
// counts and the digests of the two trees.
type restoreDiff struct {
	text                                 string
	controlPaths, deletes, adds, changes int64
	cur, snap                            string // currentDigest and treeDigest
}

// inStep walks two trees in step, comparing metadata only (node), and gives fn each path that differs, in the order of a walk:
// its entry in the first tree and in the second, nil where that tree has none. Where one tree has a directory and the other
// something else, all of the first tree's comes first. It returns the digest of each tree.
func inStep(first, second iter.Seq2[node, error], fn func(a, b *node) error) (digests [2]string, err error) {
	type side struct {
		next func() (node, error, bool)
		h    hash.Hash
		n    node
		ok   bool
	}
	na, stopA := iter.Pull2(first)
	defer stopA()
	nb, stopB := iter.Pull2(second)
	defer stopB()
	a, b := &side{next: na, h: sha256.New()}, &side{next: nb, h: sha256.New()}
	pull := func(x *side) error {
		n, err, ok := x.next()
		if err != nil {
			return err
		}
		if x.n, x.ok = n, ok; ok {
			feed(x.h, n)
		}
		return nil
	}
	oneA := func() error { return cmp.Or(fn(&a.n, nil), pull(a)) }
	oneB := func() error { return cmp.Or(fn(nil, &b.n), pull(b)) }
	err = cmp.Or(pull(a), pull(b))
	for err == nil && (a.ok || b.ok) {
		switch same := a.ok && b.ok && a.n.rel == b.n.rel; {
		case same && a.n.dir == b.n.dir:
			if a.n.meta != b.n.meta {
				err = fn(&a.n, &b.n)
			}
			err = cmp.Or(err, pull(a), pull(b))
		case same: // a directory on one side, anything else on the other
			in := a.n.rel + "/"
			for err = oneA(); err == nil && a.ok && strings.HasPrefix(a.n.rel, in); {
				err = oneA()
			}
			err = cmp.Or(err, oneB())
		case !b.ok || a.ok && before(a.n.rel, b.n.rel):
			err = oneA()
		default:
			err = oneB()
		}
	}
	return [2]string{hex.EncodeToString(a.h.Sum(nil)), hex.EncodeToString(b.h.Sum(nil))}, err
}

// diffTrees is what a restore of the snapshot snap over the live tree cur changes: one walk of the two in step (inStep).
// Each path that differs is one line: delete (only in cur, so the restore deletes it), add (only in snap) or change
// (in both, its metadata differs), with control paths' lines first. A directory on one side only is one line with the
// count of entries it stands for, itself included, and how many of them are control paths: "delete 3 entries: x/".
// Every path goes through internal/escape, with "!" before one it escaped, and no name that holds a credential shows.
// The text stops at maxDiff bytes, at a line, with a last line that counts the lines left out; the counts are exact.
// controlPaths counts the changed entries that are control paths by name (controlpaths.Is).
func diffTrees(cur, snap iter.Seq2[node, error]) (restoreDiff, error) {
	var d restoreDiff
	var out folded
	digests, err := inStep(cur, snap, func(a, b *node) error {
		n := cmp.Or(a, b)
		ctl := n.rel != "." && controlpaths.Is(n.rel)
		if ctl {
			d.controlPaths++
		}
		switch {
		case b == nil:
			d.deletes++
			out.one("delete", n.rel, n.dir, ctl)
		case a == nil:
			d.adds++
			out.one("add", n.rel, n.dir, ctl)
		default:
			d.changes++
			out.line(ctl, diffLine("change", n.rel, 1, 0, false))
		}
		return nil
	})
	if err != nil {
		return restoreDiff{}, err
	}
	d.text, d.cur, d.snap = out.text(), digests[0], digests[1]
	return d, nil
}

// before reports whether path a comes before b in a wsfs walk: by name, one segment at a time, so a dir's entries
// come right after it, as if a "/" came before every other byte.
func before(a, b string) bool {
	for i := range min(len(a), len(b)) {
		if a[i] != b[i] {
			return b[i] != '/' && (a[i] == '/' || a[i] < b[i])
		}
	}
	return len(a) < len(b)
}

// diffLine is one line of a restore's diff: the verb and the path through internal/escape, "!" before it when it
// escaped anything, each name in it that holds a credential shown as the credential scan shows it (#224); a directory
// on one side only says how many entries it stands for, and how many of them are control paths, before its path,
// which ends with "/".
func diffLine(verb, rel string, n, ctl int64, tree bool) string {
	p := shownPath(rel)
	if !tree {
		return verb + " " + p
	}
	s := fmt.Sprintf("%s %d entries", verb, n)
	if ctl > 0 {
		s += fmt.Sprintf(", %d control paths", ctl)
	}
	return s + ": " + p + "/"
}

// shownPath is a path as a line shows it: escaped, "!" before it if anything was, and no name that holds a credential.
func shownPath(rel string) string { return escape.Name(secrets.Clean(rel)) }

// diffLines are a diff's lines as the walk finds them, control paths' apart, each list kept to maxDiff bytes; n counts
// every line, kept or not.
type diffLines struct {
	ctl, rest []string
	size      [2]int
	n         int
}

func (l *diffLines) add(control bool, line string) {
	i, list := 1, &l.rest
	if control {
		i, list = 0, &l.ctl
	}
	l.n++
	if l.size[i]+len(line)+1 <= maxDiff+1 {
		*list, l.size[i] = append(*list, line), l.size[i]+len(line)+1
	}
}

// folded are a diff's lines in which one stands for a directory on one side only and all that is in it.
type folded struct {
	diffLines
	verb, rel string // of the directory, "" for none, and how much is in it so far
	n, ctl    int64
}

// one adds an entry on one side only, in the order of a walk.
func (f *folded) one(verb, rel string, dir, ctl bool) {
	if f.verb != verb || !strings.HasPrefix(rel, f.rel+"/") {
		f.end()
		if !dir {
			f.add(ctl, diffLine(verb, rel, 1, 0, false))
			return
		}
		f.verb, f.rel = verb, rel
	}
	if f.n++; ctl {
		f.ctl++
	}
}

// line adds any other line.
func (f *folded) line(control bool, line string) {
	f.end()
	f.add(control, line)
}

func (f *folded) end() {
	if f.verb != "" {
		f.add(f.ctl > 0, diffLine(f.verb, f.rel, f.n, f.ctl, true))
	}
	f.verb, f.n, f.ctl = "", 0, 0
}

func (f *folded) text() string {
	f.end()
	return f.diffLines.text()
}

// text is the lines joined with LF, control paths' first. Past maxDiff bytes the text stops at a line, and its last
// line says how many it left out.
func (l *diffLines) text() string {
	all := slices.Concat(l.ctl, l.rest)
	if len(all) == l.n && len(strings.Join(all, "\n")) <= maxDiff {
		return strings.Join(all, "\n")
	}
	more := func(n int) string { return fmt.Sprintf("and %d more lines, not shown: the diff stops at 1 MiB", n) }
	var b strings.Builder
	shown := 0
	for _, line := range all {
		if b.Len()+1+len(line)+1+len(more(l.n)) > maxDiff {
			break
		}
		if b.Len() > 0 {
			b.WriteByte('\n')
		}
		b.WriteString(line)
		shown++
	}
	if b.Len() > 0 {
		b.WriteByte('\n')
	}
	b.WriteString(more(l.n - shown))
	return b.String()
}
