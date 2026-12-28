package rootd

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"iter"
	"slices"
	"strconv"
	"strings"

	"agentbox/internal/controlpaths"
	"agentbox/internal/escape"
	"agentbox/internal/secrets"
	"agentbox/internal/treediff"
	"agentbox/internal/wsfs"
)

// A restore's diff and its tree digests (#360), and what a review of a workspace compares (#165, review.go): one streaming
// walk of two trees in step with wsfs, which compares metadata only, so it reads no file of either tree.

// maxDiff is the most a restore's diff text holds, after escaping: its pending.get reply's JSON at most doubles each
// byte, so the line stays under the laptop's 4 MiB.
const maxDiff = 1 << 20

// treeDigest is the digest of the tree at root, as diffTrees takes each side's: the execution's re-check and
// recovery read the live tree's.
func treeDigest(root string) (string, error) { return treediff.Digest(nil, root) }

// reviewedDigest is treeDigest of root, the workspace of acct or a snapshot of it, within what a review reads of a tree: its entries,
// and the time that ctx has left. The error of a tree past that has the way out, and names the workspace: nobody can delete anything
// from a snapshot.
func reviewedDigest(ctx context.Context, acct Account, root string) (string, error) {
	d, err := treediff.Digest(&wsfs.Limit{Ctx: ctx, Entries: reviewEntries}, root)
	var te *wsfs.TreeError
	if errors.As(err, &te) {
		err = errors.New(wayOut(&wsfs.TreeError{Root: acct.Workspace, Path: te.Path, Why: te.Why}, acct.Name, "run agentbox taint review "+acct.Name+" again"))
	}
	return d, err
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

// diffTrees is what a restore of the snapshot snap over the live tree cur changes: one walk of the two in step (treediff.InStep).
// Each path that differs is one line: delete (only in cur, so the restore deletes it), add (only in snap) or change
// (in both, its metadata differs), with control paths' lines first. A directory on one side only is one line with the
// count of entries it stands for, itself included, and how many of them are control paths: "delete 3 entries: x/".
// Every path goes through internal/escape, with "!" before one it escaped, and no name that holds a credential shows.
// The text stops at maxDiff bytes, at a line, with a last line that counts the lines left out; the counts are exact.
// controlPaths counts the changed entries that are control paths by name (controlpaths.Is).
func diffTrees(cur, snap iter.Seq2[treediff.Node, error]) (restoreDiff, error) {
	var d restoreDiff
	var out folded
	digests, err := treediff.InStep(cur, snap, func(a, b *treediff.Node) error {
		n := cmp.Or(a, b)
		ctl := n.Rel != "." && controlpaths.Is(n.Rel)
		if ctl {
			d.controlPaths++
		}
		switch {
		case b == nil:
			d.deletes++
			out.one("delete", n.Rel, n.Dir, ctl)
		case a == nil:
			d.adds++
			out.one("add", n.Rel, n.Dir, ctl)
		default:
			d.changes++
			out.line(ctl, diffLine("change", n.Rel, 1, 0, false))
		}
		return nil
	})
	if err != nil {
		return restoreDiff{}, err
	}
	d.text, d.cur, d.snap = out.text(), digests[0], digests[1]
	return d, nil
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
