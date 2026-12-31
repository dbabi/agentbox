package rootd

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"iter"
	"log"
	"path"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"agentbox/internal/controlpaths"
	"agentbox/internal/depcheck"
	"agentbox/internal/depreport"
	"agentbox/internal/gitdir"
	"agentbox/internal/ops"
	"agentbox/internal/rootd/accounts"
	"agentbox/internal/rootd/attach"
	"agentbox/internal/treediff"
	"agentbox/internal/wsfs"
)

// The check before an attach (#453; ARCHITECTURE.md §4.2). A task can change a file that steers the CLI or git, and it can change an
// installed package that the admin's session then runs. So rootd compares the control paths and the packages of the workspace with the
// reviewed snapshot, which is the workspace as the admin last accepted it, at an attach or by a clear. Both checks always run, each has
// a digest of its own, and the session starts once the admin has passed the digest of each check that found something.

// attachCheck is what the two checks found.
type attachCheck struct {
	step string // what rootd was at, for an error

	named string            // the reviewed snapshot by attach_baseline, "" for none
	base  string            // named, or "" if rootd can't read it: then nothing is accepted but the list
	paths map[string]string // the control paths as they are now: the next list

	changed []string // the control paths that changed
	control string   // their digest, "" for none

	report depreport.Report // of the packages
	deps   string           // the digest of their check, "" if nothing in it is high-risk
	look   string           // how the admin sees the files of those, "" if there is no way but to read them (setLook)
}

// lostBase is the item of a check whose comparison with the reviewed snapshot ended in an error. The one without it can find less: a
// lockfile's new hash for a package that isn't installed is a routine change then. So the error is high-risk itself.
var lostBase = depreport.Item{Class: depreport.Anomaly, Name: "accepted snapshot",
	Why: "agentbox can't compare with it, so a changed lockfile may be missing here"}

// Names of the two checks in an error.
const (
	stepControl  = "control paths"
	stepPackages = "installed packages"
)

// checkAttach compares the tree at p.Workspace, a snapshot of acct's workspace or that itself, and the session-home with what the admin
// last accepted. id names the unit that looks at the packages. It waits until no other check of the agent runs: the agent picks how much one
// reads and holds (#920). Its look at the packages can take 1 GiB, so that waits for those of other agents too, and for each review. It
// ends with an error once ctx does.
//
// A reviewed snapshot that is gone or that can't be read counts as none: an error has rootd compare once more without it, and the admin has
// to accept that (lostBase). Only a workspace with more files than rootd reads refuses at once. The snapshot can have a part in all else that
// ends a comparison, whatever the error blames: in the time, in the list of changed files, and in a file's extended attributes, which rootd
// reads only to compare two files. So each comparison has a reviewTime of its own.
func (s *server) checkAttach(ctx context.Context, acct Account, p attach.Paths, id string) (*attachCheck, error) {
	f := &attachCheck{step: stepControl}
	unlock := s.checks.take(acct.Name, ctx.Done())
	if unlock == nil {
		return f, context.Cause(ctx)
	}
	defer unlock()
	list, named, err := attach.Baseline(s.db, acct.Name)
	if err != nil {
		return f, err
	}
	f.named, f.base = named, named
	now, err := attach.ControlTree(ctx, p)
	if err == nil {
		err = s.compareAttach(ctx, f, acct, p, now, id, list)
		var te *wsfs.TreeError
		alone := errors.As(err, &te) && te.Root == p.Workspace && te.Why == wsfs.TooMuch
		if err != nil && f.base != "" && ctx.Err() == nil && !alone {
			if te != nil && te.Path == "." { // its text doesn't say which tree that is
				err = fmt.Errorf("%s %s", te.Root, te.Why)
			}
			why := strings.NewReplacer(filepath.Join(acct.Snaps, f.base), "the snapshot", p.Workspace, "the workspace").Replace(escaped(masked(err.Error())))
			log.Printf("attach check of %s: %s: %s: it counts as none", acct.Name, f.base, why)
			f.base = ""
			if err = s.compareAttach(ctx, f, acct, p, now, id, list); err == nil {
				f.report.High[0].Why += ": " + why // not in the digest: the next try can end in another error
			}
		}
	}
	if err != nil && ctx.Err() != nil {
		err = context.Cause(ctx)
	}
	return f, inWorkspace(err, p.Workspace, acct.Workspace)
}

// compareAttach does both checks of the tree at p.Workspace, whose control paths are now, against f.base.
func (s *server) compareAttach(ctx context.Context, f *attachCheck, acct Account, p attach.Paths, now attach.Tree, id string, list map[string]string) error {
	f.step = stepControl
	roots, trees := [2]string{"", p.Workspace}, [2]attach.Tree{{}, now}
	if f.base != "" {
		var err error
		roots[0] = filepath.Join(acct.Snaps, f.base)
		if trees[0], err = attach.ControlTree(ctx, attach.Paths{Workspace: roots[0], SessionHome: p.SessionHome}); err != nil {
			return err
		}
	}
	f.paths, f.control = now.Paths, ""
	if f.changed = attach.ControlChanges(list, trees[0].Paths, now.Paths); len(f.changed) > 0 {
		f.control = attach.Digest(f.changed, f.paths)
	}

	f.step = stepPackages
	turn := s.reviews.turn.take("", ctx.Done()) // what is ahead can take minutes, so this look's time begins after that
	if turn == nil {
		return context.Cause(ctx)
	}
	defer turn()
	within, cancel := context.WithTimeout(ctx, reviewTime)
	defer cancel()
	l := &wsfs.Limit{Ctx: within, Entries: reviewEntries, Lines: reviewLines}
	files, sum, err := changedPackages(l, roots, trees)
	if err != nil {
		return err
	}
	if f.report, err = s.depReport(ctx, accounts.Agent{N: int(acct.UID) - accounts.UIDBase, Name: acct.Name}, id, roots[0], roots[1], files); err != nil {
		return err
	}
	if f.report.By != "count" { // whose items have no paths
		in, err := f.report.Covers(files)
		if err != nil { // no report gets here that doesn't
			return err
		}
		for n, file := range files {
			if file.Unsure && in[n] < 0 { // nobody says that it is as it was
				log.Printf("depcheck of %s: rootd had no room left to compare every file, and its report leaves one of those out", id)
				f.report = *depreport.Count(treeID(roots[0]), id, files)
				f.report.Fail("size")
				break
			}
		}
	}
	if sum, err = withIncluded(l, sum, roots[1], trees[1].Roots, f.report.High); err != nil {
		return err
	}
	if f.base == "" && f.named != "" {
		f.report.High = slices.Insert(f.report.High, 0, lostBase)
	}
	f.deps = ""
	if len(f.report.High) == 0 {
		return nil
	}
	r := f.report // the id is another one at each try, and a check can fail in another way
	r.Snapshot, r.Failed = "", ""
	digest, err := r.Digest()
	if err != nil {
		return err
	}
	both := sha256.Sum256([]byte(digest + "\n" + sum + "\n"))
	f.deps = hex.EncodeToString(both[:])
	return nil
}

// changedPackages walks the trees at roots in step, whose control paths are trees, and gives rootd's own list of what changed in their
// dependency trees. Each package takes from l what it does in a review, since the report, its digest and the answer can have an item for
// each. sum is over each file and link of the second one's dependency trees and each of its lockfiles, with the metadata that moves
// whenever one changes: a report has only names and numbers, so a second edit of a file could leave it as it is.
func changedPackages(l *wsfs.Limit, roots [2]string, trees [2]attach.Tree) (files []depreport.File, sum string, err error) {
	venvs := venvsOf(trees)
	link := func(n *treediff.Node) bool { return n != nil && n.E.Mode&fs.ModeSymlink != 0 }
	h := sha256.New()
	var old iter.Seq2[treediff.Node, error] = func(func(treediff.Node, error) bool) {}
	if roots[0] != "" {
		old = treediff.Nodes(l, roots[0], nil)
	}
	now := func(yield func(treediff.Node, error) bool) {
		for n, err := range treediff.Nodes(l, roots[1], nil) {
			if err == nil && !n.Dir {
				if _, _, in := venvs.Of(trees[1].Roots, n.Rel, false, link(&n)); in || isLockfile(trees[1].Roots, n.Rel) {
					fmt.Fprintf(h, "%s\x00%s\x00", n.Rel, n.Meta) // neither can end in another way (treediff.InStep)
				}
			}
			if !yield(n, err) {
				return
			}
		}
	}
	var list changedFiles
	var content int64
	of := map[string]*depreport.Package{}
	_, err = treediff.InStep(old, now, func(a, b *treediff.Node) error {
		n, t := b, 1
		if b == nil {
			n, t = a, 0
		}
		p, _, in := venvs.Of(trees[t].Roots, n.Rel, n.Dir, link(a) || link(b))
		if !in || n.Dir {
			return nil
		}
		f, changed, err := changeOf(l, roots[1], a, b, func() bool {
			size, _ := toRead(a, b)
			fits := 0 <= size && size <= reviewContent-content // holes can add up to more than an int64 holds
			if fits {
				content += size
			}
			return fits
		})
		if err != nil || !changed {
			return err
		}
		first := of[p.Dir] == nil
		if first {
			of[p.Dir] = &p
		}
		f.Of = of[p.Dir]
		if err := list.add(roots[1], f); err != nil || !first {
			return err
		}
		return l.Line(roots[1], countOf(p.Item(0, 0, 0)), func() string {
			room := map[string]int{}
			for dir, p := range of {
				room["/"+dir] = countOf(p.Item(0, 0, 0))
			}
			return attach.Most(room)
		})
	})
	slices.SortFunc(list.files, func(a, b depreport.File) int { return strings.Compare(a.Path, b.Path) })
	return list.files, hex.EncodeToString(h.Sum(nil)), err
}

// isLockfile is whether the file at rel is a lockfile by its name, also a yarn.lock, which depcheck can't read. roots are the git dirs of
// its tree: a branch can have such a name.
func isLockfile(roots controlpaths.Roots, rel string) bool {
	_, rest := roots.InGit(rel)
	name := path.Base(rel)
	return !gitdir.IsGits(rest) && (depcheck.Reader(name) != nil || name == "yarn.lock")
}

// withIncluded is sum with the content of the files below root that the high-risk items of high are about and that are no lockfiles by their
// names: a requirements file can include another one with any name, and only the report tells (#969). Of a file over depcheck's limit, which
// it doesn't read either, only the first bytes count, and of the directory of a package nothing.
func withIncluded(l *wsfs.Limit, sum, root string, roots controlpaths.Roots, high []depreport.Item) (string, error) {
	h, last := sha256.New(), ""
	fmt.Fprintf(h, "%s\n", sum)
	for _, i := range high {
		if i.Dir == last || isLockfile(roots, i.Dir) {
			continue
		}
		if err := l.Err(root, i.Dir); err != nil {
			return "", err
		}
		last = i.Dir
		b, _ := wsfs.ReadFile(root, i.Dir, depcheck.MaxFile)
		fmt.Fprintf(h, "%s\x00%x\n", i.Dir, sha256.Sum256(b))
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// inWorkspace is err, of a reader of the tree at dir and maybe of session-home, with the workspace in dir's place: what someone has to delete
// is there, and nobody can change a snapshot. A tree of session-home that has to go stays as it is, so wayOut still knows it.
func inWorkspace(err error, dir, workspace string) error {
	var te *wsfs.TreeError
	switch {
	case err == nil || dir == workspace || errors.As(err, &te) && te.Root != dir:
		return err
	case te != nil:
		return &wsfs.TreeError{Root: workspace, Path: te.Path, Why: te.Why}
	}
	return errors.New(strings.ReplaceAll(err.Error(), dir, workspace))
}

// notNow refuses r, an attach, for what goes on beside it: rootd's stop, the quota fence, an approved restore, which waits for the agent's
// task block (#30), and the nightly's reboot (#744). An attach looks before its check and once more after it, since that can take minutes.
func (s *server) notNow(r request) reply {
	if s.stopping.Load() {
		return stopped(sockAdmin, r)
	}
	if rep := s.fenceDeny("agent.attach"); rep != nil {
		return rep
	}
	if on, err := restorePending(s.db, r.Name, s.clock().UnixMilli()); err != nil {
		return reply{"ok": false, "error": "the agent's approved restores: " + err.Error()}
	} else if on {
		return reply{"ok": false, "reason": "restore_pending", "error": "an approved workspace.restore of " + r.Name +
			" waits for its task block: attach after it runs (agentbox pending list)"}
	}
	return s.rebootPending()
}

// cantSnapshot is the refusal of a rootd that no box has.
const cantSnapshot = "this rootd can't snapshot a workspace, so it can't check one"

// toCheck makes snap, the snapshot of acct's workspace that checkAttach reads, or says why there is none. Whoever asks for it drops it
// (dropAttach), also after a refusal.
func (s *server) toCheck(acct Account, snap string) reply {
	switch err := s.tasks.attachSnapshot(acct, snap); {
	case errors.Is(err, errBusy):
		rep := denyOp("agent.attach", floor(ops.Busy, "", "agent.attach"), "floor.workspace_lock")
		rep["reason"], rep["error"] = "workspace_lock", err.Error()+": try again"
		return rep
	case errors.Is(err, errNested):
		rep := denyOp("agent.attach", floor(ops.NestedSubvolume, "", "agent.attach"), "floor.nested")
		rep["reason"], rep["error"] = "nested_subvolume", escaped(err.Error())
		return rep
	case err != nil:
		return reply{"ok": false, "error": "the workspace's snapshot: " + escaped(masked(err.Error()))}
	}
	return s.fenceDeny("agent.attach") // the snapshot itself can raise it (#205)
}

// lowRoom is when an agent's disk counts as nearly full.
const lowRoom = 1 << 30

// lowDisk reports whether acct's disk is nearly full. One whose room rootd can't read isn't: only the space of a snapshot comes later then.
func (s *server) lowDisk(acct Account) bool {
	if s.bench.room == nil { // a rootd with no quotas: tests
		return false
	}
	room, err := s.bench.room(benchN(acct))
	if err != nil {
		log.Printf("agent.attach %s: how much of its disk is left: %v", acct.Name, err)
		return false
	}
	return room < lowRoom
}

// dropAttach deletes the snapshots that an attach leaves. On a nearly full disk it also waits until Linux has given their space back. Until
// then what a person deletes from the workspace frees nothing, so the command that a refusal gives would not help at first.
func (s *server) dropAttach(acct Account, snaps ...string) {
	if !s.tasks.dropLoose(acct, "agent.attach "+acct.Name, snaps...) || !s.lowDisk(acct) {
		return
	}
	if err := s.freed(); err != nil {
		log.Printf("agent.attach %s: the space of its deleted snapshots: %v", acct.Name, err)
	}
}

// against is the reviewed snapshot that the check compared with, for the journal.
func (f *attachCheck) against() string {
	if f.base == "" {
		return "no accepted snapshot"
	}
	return f.base
}

// routine is how many of the packages' changes are routine.
func (f *attachCheck) routine() int { return len(f.report.Routine.Direct) + len(f.report.Routine.Rest) }

// The flags of agentbox attach that take the digest of what the admin accepts.
const (
	ackControlFlag = "--ack-control-changes"
	ackDepsFlag    = "--ack-dependency-changes"
)

// refusal is the answer to an attach of agent that passed the digests control and deps, or nil if it may start: each check that found
// something needs its own. The answer has a part for each check that refuses, and ends with every flag that the next try needs, also one
// that was right this time.
func (f *attachCheck) refusal(agent, control, deps string) reply {
	noControl, noDeps := f.control != "" && control != f.control, f.deps != "" && deps != f.deps
	if !noControl && !noDeps {
		return nil
	}
	rep, parts := reply{"ok": false}, []string{}
	if noControl {
		rep["digest"] = f.control
		parts = append(parts, "workspace or session-home control paths changed since the last accepted state: "+firstOf(quoted(f.changed)))
		if control != "" {
			parts = append(parts, "the "+ackControlFlag+" digest does not match this list")
		}
	}
	high, notes := DependencyChanges(f.report)
	if noDeps {
		rep["dependencyDigest"], rep["report"], rep["look"] = f.deps, f.report, f.look
		parts = append(parts, "high-risk dependency changes since the last accepted state: "+firstOf(high))
		if deps != "" {
			parts = append(parts, "the "+ackDepsFlag+" digest does not match this check")
		}
	} else {
		notes = slices.DeleteFunc(notes, func(n string) bool { return !strings.HasPrefix(n, routineNote) })
	}
	rep["error"] = strings.Join(append(append(parts, notes...), f.next(agent, noControl, noDeps)), "; ")
	return rep
}

// next is what the admin does next, once one of the checks refused. A digest accepts all that its check found, so there is none if the list
// of one that refused has only the first of them (#210).
func (f *attachCheck) next(agent string, noControl, noDeps bool) string {
	var flags, digests []string
	n := 0
	if f.control != "" {
		flags, digests, n = append(flags, ackControlFlag), append(digests, ackControlFlag+"="+f.control), len(f.changed)
	}
	if f.deps != "" {
		flags, digests, n = append(flags, ackDepsFlag), append(digests, ackDepsFlag+"="+f.deps), n+len(f.report.High)
	}
	if noControl && len(f.changed) > namedChanges || noDeps && len(f.report.High) > namedChanges {
		word := "digest"
		if len(flags) > 1 {
			word = "digests"
		}
		return fmt.Sprintf("agentbox attach status --agent %s --changes lists all %d, with the %s for %s", agent, n, word, strings.Join(flags, " and "))
	}
	review := "review them"
	if noDeps && f.look != "" {
		review += " (" + f.look + ")"
	}
	return review + ", then attach with " + strings.Join(digests, " ")
}

// setLook sets f.look for acct's workspace. The review of a tainted one shows the changes since the last clear, which can be older than what
// was accepted last. A clean one has no review, so there it is a diff with the reviewed snapshot, which only names files: as root, since no
// agent reads a snapshot, and through cat -v, since the agent wrote the names.
func (f *attachCheck) setLook(acct Account, clean bool) {
	switch {
	case !clean:
		f.look = "agentbox taint review " + acct.Name + " shows what changed in the packages since the last clear"
	case f.base != "":
		f.look = "sudo diff -rq --no-dereference " + filepath.Join(acct.Snaps, f.base) + " " + acct.Workspace + " | cat -v names the files whose content changed"
	}
}

// isClean reports whether acct's workspace is clean. If auditd doesn't say, it isn't.
func (s *server) isClean(acct Account) bool {
	ws := accounts.WorkspaceSubject(acct.Name, int(acct.UID))
	v := s.taintOf([]string{ws})[ws]
	return v != nil && !v.Tainted
}

// DependencyChanges is r in words, for a refusal and for agentbox attach on a terminal: each high-risk item, and what else the admin has
// to know who accepts them. The routine changes are only a number: none of them makes a later change routine, because depdiff asks about
// the first code of each pin.
func DependencyChanges(r depreport.Report) (high, notes []string) {
	for _, i := range r.High {
		why := i.Why
		if i.Class == depreport.Tree { // whose words are about a review
			why = many(i.Files, "file")
		}
		high = append(high, itemOf(i, why))
	}
	if r.Base == "" {
		notes = append(notes, "there is no accepted snapshot that agentbox can compare with, so every installed package is new")
	}
	if r.Failed != "" {
		notes = append(notes, "the check of the packages failed ("+r.Failed+"), so every one that changed is high-risk")
	}
	if n := len(r.Routine.Direct) + len(r.Routine.Rest); n > 0 {
		notes = append(notes, routineNote+many(int64(n), "routine dependency change"))
	}
	return high, notes
}

// routineNote starts the note about routine changes, which an acknowledgement of control paths accepts too.
const routineNote = "an acknowledgement also accepts "

// itemOf is an item in a sentence. The agent chose its name, which is quoted, and its versions, which are in one word each.
func itemOf(i depreport.Item, why string) string {
	words := []string{strconv.QuoteToASCII(i.Name)}
	switch {
	case i.From != "":
		words = append(words, versionOf(i.From), "to", cmp.Or(versionOf(i.Version), "no version"))
	case i.Version != "":
		words = append(words, versionOf(i.Version))
	}
	return strings.Join(append(words, "("+why+")"), " ")
}

// namedChanges is how many changes a list in a refusal names (#210).
const namedChanges = 50

// firstOf is the first namedChanges of items, and how many more there are.
func firstOf(items []string) string {
	if more := len(items) - namedChanges; more > 0 {
		items = append(slices.Clone(items[:namedChanges]), fmt.Sprintf("... %d more", more))
	}
	return strings.Join(items, ", ")
}
