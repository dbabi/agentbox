package rootd

import (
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

// A restore's diff and its tree digests (#360): one streaming walk of the live tree and the snapshot with wsfs, which
// compares metadata only, so it reads no file of either tree.

// maxDiff is the most a restore's diff text holds, after escaping: its pending.get reply's JSON at most doubles each
// byte, so the line stays under the laptop's 4 MiB.
const maxDiff = 1 << 20

// node is one entry of a walk as a restore's diff compares it and its digests take it: the path, and the metadata.
// A directory's own size and ctime move with its entries, which are compared one by one, and a swap moves the root's,
// so a directory's metadata is its type, mode and owner. Anything else's adds its size, its inode number, which a
// btrfs snapshot keeps and a file written anew and renamed into place doesn't, its ctime, which no session can set
// back and a write in place moves, and a link's target. So a false difference adds a line, and only a directory's
// xattrs and ACLs, which move its ctime alone, can change unseen.
type node struct {
	rel  string // slash-separated; "." for the root
	dir  bool
	meta string
}

// stamp is what moves whenever an entry that is not a directory changes: its inode number and its ctime. A var: tests
// copy trees, which keeps neither, so they stamp a file's content.
var stamp = func(e wsfs.Entry) (string, error) {
	return strconv.FormatUint(e.Ino, 10) + " " + strconv.FormatInt(e.Ctime.UnixNano(), 10), nil
}

// nodes walks root with wsfs: every entry, depth first in lexical order, with its metadata. A link's target is read,
// never followed. An error's path shows each name in it that holds a credential as the credential scan shows it, so
// none reaches a reply or the journal (#224).
func nodes(root string) iter.Seq2[node, error] {
	return func(yield func(node, error) bool) {
		stopped := errors.New("stopped")
		err := wsfs.Walk(root, func(e wsfs.Entry) error {
			n := node{rel: e.Rel, dir: e.IsDir(), meta: fmt.Sprintf("%x %d %d", uint32(e.Mode), e.UID, e.GID)}
			if !n.dir {
				st, err := stamp(e)
				if err != nil {
					return err
				}
				n.meta += fmt.Sprintf(" %d %s", e.Size, st)
			}
			if e.Mode&fs.ModeSymlink != 0 {
				l, err := e.Readlink()
				if err != nil {
					return err
				}
				n.meta += "\x00" + l // a target holds no NUL
			}
			if !yield(n, nil) {
				return stopped
			}
			return nil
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
func treeDigest(root string) (string, error) {
	h := sha256.New()
	for n, err := range nodes(root) {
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

// diffTrees is one streaming walk of the live tree cur and the snapshot snap in step, comparing metadata only (node).
// Each path that differs is one line: delete (only in cur, so the restore deletes it), add (only in snap) or change
// (in both, its metadata differs), with control paths' lines first. A directory on one side only is one line with the
// count of entries it stands for, itself included, and how many of them are control paths: "delete 3 entries: x/".
// Every path goes through internal/escape, with "!" before one it escaped, and no name that holds a credential shows.
// The text stops at maxDiff bytes, at a line, with a last line that counts the lines left out; the counts are exact.
// controlPaths counts the changed entries that are control paths by name (controlpaths.Is).
func diffTrees(cur, snap iter.Seq2[node, error]) (restoreDiff, error) {
	var d restoreDiff
	var out diffLines
	type side struct {
		next func() (node, error, bool)
		h    hash.Hash
		n    node
		ok   bool
	}
	nc, stopC := iter.Pull2(cur)
	defer stopC()
	ns, stopS := iter.Pull2(snap)
	defer stopS()
	c, sn := &side{next: nc, h: sha256.New()}, &side{next: ns, h: sha256.New()}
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
	// one is x's entry, on its side only: one line, which a directory's whole tree, read past, stands for
	one := func(x *side, verb string, count *int64) error {
		rel, n, ctl := x.n.rel, int64(0), int64(0)
		for tree := x.n.dir; ; {
			n++
			if controlpaths.Is(x.n.rel) {
				ctl++
			}
			if err := pull(x); err != nil {
				return err
			}
			if !tree || !x.ok || !strings.HasPrefix(x.n.rel, rel+"/") {
				*count, d.controlPaths = *count+n, d.controlPaths+ctl
				out.add(ctl > 0, diffLine(verb, rel, n, ctl, tree))
				return nil
			}
		}
	}
	err := pull(c)
	if err == nil {
		err = pull(sn)
	}
	for err == nil && (c.ok || sn.ok) {
		switch {
		case c.ok && sn.ok && c.n.rel == sn.n.rel && c.n.dir == sn.n.dir:
			if c.n.meta != sn.n.meta {
				ctl := c.n.rel != "." && controlpaths.Is(c.n.rel)
				d.changes++
				if ctl {
					d.controlPaths++
				}
				out.add(ctl, diffLine("change", c.n.rel, 1, 0, false))
			}
			if err = pull(c); err == nil {
				err = pull(sn)
			}
		case c.ok && sn.ok && c.n.rel == sn.n.rel: // a directory on one side, anything else on the other
			if err = one(c, "delete", &d.deletes); err == nil {
				err = one(sn, "add", &d.adds)
			}
		case !sn.ok || c.ok && before(c.n.rel, sn.n.rel):
			err = one(c, "delete", &d.deletes)
		default:
			err = one(sn, "add", &d.adds)
		}
	}
	if err != nil {
		return restoreDiff{}, err
	}
	d.text, d.cur, d.snap = out.text(), hex.EncodeToString(c.h.Sum(nil)), hex.EncodeToString(sn.h.Sum(nil))
	return d, nil
}

// before reports whether path a comes before b in a wsfs walk: by name, one segment at a time, so a dir's entries
// come right after it.
func before(a, b string) bool {
	as, bs := strings.Split(a, "/"), strings.Split(b, "/")
	for i := range min(len(as), len(bs)) {
		if as[i] != bs[i] {
			return as[i] < bs[i]
		}
	}
	return len(as) < len(bs)
}

// diffLine is one line of a restore's diff: the verb and the path through internal/escape, "!" before it when it
// escaped anything, each name in it that holds a credential shown as the credential scan shows it (#224); a directory
// on one side only says how many entries it stands for, and how many of them are control paths, before its path,
// which ends with "/".
func diffLine(verb, rel string, n, ctl int64, tree bool) string {
	p, flagged := escape.String(secrets.Clean(rel))
	if flagged {
		p = "!" + p
	}
	if !tree {
		return verb + " " + p
	}
	s := fmt.Sprintf("%s %d entries", verb, n)
	if ctl > 0 {
		s += fmt.Sprintf(", %d control paths", ctl)
	}
	return s + ": " + p + "/"
}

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
