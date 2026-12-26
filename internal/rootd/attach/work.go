package attach

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"slices"

	"agentbox/internal/controlpaths"
	"agentbox/internal/wsfs"
)

// budget is how much work one control-path check does before it refuses the attach, in bytes (controlpaths.Spend): those it
// reads, hashes and looks through, and what stands for them where the work is no reading. A workspace of a few MiB can
// hold work for hours: thousands of names of one large file, or links that each lead through 40 others along a long path
// (#920). The largest of 14 public repos, with its packages or submodules in place, has 473,000 files and takes 1 GiB,
// and all 14 in one workspace take 7. A server's CPU takes 8 s for 8 GiB of hashing, a minute or so for small files that count
// for as much, and three for empty dirs (a var: tests lower it).
var budget = 8 << 30

const overBudget = "takes most of the work of one control-path check, which reads and follows at most 8 GiB in all"

// work is one control-path check.
type work struct {
	ctx    context.Context // done once nobody waits for the check
	dirs   [2]string       // the workspace and session-home, "" if the check goes without it
	done   int             // of budget
	next   int             // the done at which took gets its next sample
	took   froms           // samples of what the work was for, by its path in the session
	err    error           // what ended the work: each spend after it gives it again
	hashed map[wsfs.FileID]string
	buf    []byte

	// for a review (#165), nil for an attach
	limit  *wsfs.Limit
	dirsIn map[string]string // Tree.Dirs
	roots  controlpaths.Roots
}

var (
	errGone  = errors.New("the check ended early: whoever asked for it is gone")
	errSpent = errors.New("over the budget")
)

// spend counts n bytes of work for what is at at, a path in the session (controlpaths.Spend).
func (w *work) spend(at string, n int) error {
	if w.err == nil && w.ctx.Err() != nil {
		w.err = errGone
	}
	if w.err != nil {
		return w.err
	}
	// 512 samples or so of the whole budget, each taken at random: an agent can't have an innocent dir named
	for w.done += n; w.done >= w.next; w.next += 1 + rand.N(budget/256+1) {
		w.took[at]++
	}
	if w.done > budget {
		w.err = errSpent
	}
	return w.err
}

// controls is one check of the workspace ws, and of session-home unless home is "".
func controls(ctx context.Context, ws, home string) (map[string]string, error) {
	return newWork(ctx, ws, home).check()
}

func newWork(ctx context.Context, ws, home string) *work {
	return &work{ctx: ctx, dirs: [2]string{ws, home}, next: rand.N(budget/256 + 1), took: froms{}, hashed: map[wsfs.FileID]string{}}
}

func (w *work) check() (map[string]string, error) {
	m, err := w.controls(w.dirs[0], w.dirs[1])
	switch { // whatever the check made of the error that ended its work
	case w.err == errSpent:
		return nil, w.refuse(w.took.most(Workspace), overBudget)
	case w.err != nil:
		return nil, w.err
	}
	return m, err
}

// refuse refuses the attach for what is at at, a clean path in the session below one of the two dirs.
func (w *work) refuse(at, why string, args ...any) error {
	t, rel := controlpaths.Where(at, controlpaths.Trees(nil, nil))
	return &wsfs.TreeError{Root: w.dirs[t], Path: rel, Why: fmt.Sprintf(why, args...)}
}

// text is the data in the first hashCap bytes of the regular file rel of tree t, without its holes: they read as NULs, which
// no path holds. What it can't read ends the walk, which hashes the file.
func (w *work) text(t int, rel string) []byte {
	f, err := wsfs.Open(w.dirs[t], rel)
	if err != nil {
		return nil // a dir, FIFO or link imports nothing
	}
	defer f.Close()
	var ranges [][2]int64
	n := 0
	for at := int64(0); at < hashCap; {
		start, end, err := f.NextData(at)
		if end = min(end, hashCap); err != nil || start >= end {
			break
		}
		ranges, n, at = append(ranges, [2]int64{start, end}), n+int(end-start), end
	}
	b := slices.Grow(w.buf[:0], n) // one buffer for all: garbage of 64 MiB each would double what the check holds
	for _, r := range ranges {
		k, _ := f.ReadAt(b[len(b):len(b)+int(r[1]-r[0])], r[0])
		b = b[:len(b)+k]
	}
	w.buf = b
	return b
}

// sum is what the manifest has for the regular file e, at at in the session: its mode and the sha256 of its content, or
// of its size and data if it has holes, which are not read. A file with many names is read once.
func (w *work) sum(at string, e wsfs.Entry) (string, error) {
	f, err := e.Open()
	if err != nil {
		return "", err
	}
	defer f.Close()
	if err := w.spend(at, controlpaths.OpenCost(e.Name)); err != nil {
		return "", err
	}
	if f.Size > hashCap {
		return fmt.Sprintf("%s large %d %d", e.Mode.Perm(), f.Size, e.Ctime.UnixNano()), nil
	}
	if v, ok := w.hashed[f.ID]; ok {
		return v, nil
	}
	h, v := sha256.New(), e.Mode.Perm().String()+" "
	start, end, err := f.NextData(0)
	holes := start > 0 || end < f.Size
	if holes {
		v += fmt.Sprintf("sparse %d ", f.Size)
	}
	for err == nil && start < end {
		if holes {
			fmt.Fprintf(h, "%d %d\n", start, end)
		}
		if _, err = io.Copy(h, io.NewSectionReader(f, start, end-start)); err == nil {
			err = w.spend(at, int(end-start))
		}
		if err == nil {
			start, end, err = f.NextData(end)
		}
	}
	if err != nil {
		return "", err
	}
	v += hex.EncodeToString(h.Sum(nil))
	if f.Links > 1 {
		w.hashed[f.ID] = v
	}
	return v, nil
}
