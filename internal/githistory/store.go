package githistory

import (
	"bufio"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"maps"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"agentbox/internal/depreport"
	"agentbox/internal/gitdir"
	"agentbox/internal/shown"
)

// check finds out whether each file of s that git goes by says the truth, and what is in s. The objects with a file of their own have been
// checked by the walk.
func (r *run) check(s *store) {
	ok := func(bad, at, objects string, read func(io.Reader) error, args ...string) bool {
		why, err := r.git(bad, objects, nil, read, args...)
		if err == nil {
			return true
		}
		if why == depreport.GitFailed {
			at = ""
		}
		s.fail(why, at)
		r.tell("%q: %v", s.path, err)
		return false
	}
	silent := func(out io.Reader) error {
		_, err := io.Copy(io.Discard, out)
		return err
	}
	switch {
	case s.unread != "":
		r.tell("%q: %s %q", s.path, s.unread, s.at)
		return
	case !s.there:
		return
	}
	for _, name := range slices.Sorted(maps.Keys(s.packs)) {
		if s.packs[name] == 3 && !ok(depreport.BadObjects, "objects/pack/"+name+".idx", r.ours(), silent, "index-pack", "--verify", filepath.Join(s.path, "pack", name+".pack")) {
			return
		}
	}
	if s.midx && !ok(depreport.BadObjects, "objects/pack/multi-pack-index", s.path, silent, "multi-pack-index", "verify") ||
		s.graph != "" && !ok(depreport.BadObjects, s.graph, s.path, silent, "commit-graph", "verify") {
		return
	}
	if !ok(depreport.GitFailed, "", s.path, s.list, "cat-file", "--batch-all-objects", "--batch-check=%(objectname) %(objecttype)") {
		s.commits, s.tags, s.trees = nil, nil, nil
	}
}

// list reads what each object is.
func (s *store) list(out io.Reader) error {
	in := bufio.NewScanner(out)
	for in.Scan() {
		id, kind, _ := strings.Cut(in.Text(), " ")
		o, ok := parse(id)
		var to *[]oid
		switch kind {
		case "commit":
			to = &s.commits
		case "tag":
			to = &s.tags
		case "tree":
			to = &s.trees
		case "blob":
			continue
		}
		if !ok || to == nil || len(*to) > 0 && (*to)[len(*to)-1].compare(o) >= 0 {
			return fmt.Errorf("it lists %q", in.Text())
		}
		*to = append(*to, o)
	}
	return in.Err()
}

// reader reads the objects of one store with two gits: one says what an object is, and the other what it holds. So a large blob goes
// through no pipe unless its sum is wanted.
type reader struct {
	*gitdir.Objects
	s     *store
	ask   io.Writer
	says  *bufio.Reader
	err   error // why nothing can be read any more, beside Objects' own reason
	sums  *int64
	timer *time.Timer // ends both gits
	end   func()
}

const maxReaders = 8

// reader is the one of s. The gits may take gitTime until somebody asks for it again.
func (r *run) reader(s *store) *reader {
	if x := r.open[s]; x != nil {
		x.timer.Reset(gitTime)
		return x
	}
	if len(r.open) == maxReaders {
		r.close()
	}
	ctx, cancel := context.WithCancel(context.Background())
	x := &reader{s: s, sums: &r.sums, timer: time.AfterFunc(gitTime, cancel)}
	var gits []*exec.Cmd
	start := func(how string) (io.Writer, io.Reader) {
		c := r.command(ctx, r.objects(s), "cat-file", how)
		in, err := c.StdinPipe()
		x.err = errors.Join(x.err, err)
		out, err := c.StdoutPipe()
		if x.err = errors.Join(x.err, err); x.err != nil {
			return io.Discard, strings.NewReader("")
		}
		if x.err = c.Start(); x.err == nil {
			gits = append(gits, c)
		}
		return in, out
	}
	x.Objects = gitdir.NewObjects(start("--batch"))
	ask, says := start("--batch-check")
	x.ask, x.says = ask, bufio.NewReader(says)
	x.end = func() {
		x.timer.Stop()
		cancel()
		for _, c := range gits {
			c.Wait()
		}
	}
	r.open[s] = x
	return x
}

func (r *run) close() {
	for _, x := range r.open {
		x.end()
	}
	clear(r.open)
}

// lost is a *failure once x can read nothing any more.
func (x *reader) lost() error {
	if err := errors.Join(x.err, x.Lost()); err != nil {
		return &failure{x.s, err}
	}
	return nil
}

// kind is what the object id is, and its size. It is "" for one that isn't there.
func (x *reader) kind(id string) (kind string, size int64, err error) {
	if err := x.lost(); err != nil {
		return "", 0, err
	}
	line := ""
	if _, x.err = io.WriteString(x.ask, id+"\n"); x.err == nil {
		line, x.err = x.says.ReadString('\n')
	}
	f := strings.Fields(line)
	switch {
	case x.err != nil:
	case len(f) == 2 && f[0] == id && f[1] == "missing":
		return "", 0, nil
	case len(f) == 3 && f[0] == id:
		if size, x.err = strconv.ParseInt(f[2], 10, 63); x.err == nil {
			return f[1], size, nil
		}
	default:
		x.err = fmt.Errorf("asked what %s is, git said %q", id, line)
	}
	return "", 0, x.lost()
}

// What a page shows of a file, as the rest of a review has it.
const (
	maxBlob   = 1 << 20
	maxSummed = 1 << 30 // of a file that is too large to show
)

// blob reads the blob id for shown.ChangeOf.
func (x *reader) blob(id string, sum bool) (b shown.Blob, err error) {
	kind, size, err := x.kind(id)
	if err != nil || kind != "blob" {
		return shown.Blob{Gone: true}, err
	}
	if b.Size, b.Large = size, size > maxBlob; b.Large {
		if !sum || size > min(maxSummed, *x.sums) {
			return b, nil
		}
		*x.sums -= size
	}
	h, text := sha256.New(), &strings.Builder{}
	to := io.Writer(h)
	if !b.Large {
		to = io.MultiWriter(h, text)
	}
	if err := x.copy(to, id, x.Blob); err != nil {
		return b, err
	}
	b.Sum, b.Text = string(h.Sum(nil)), text.String()
	return b, nil
}

// copy writes the object id, which open opens, to w.
func (x *reader) copy(w io.Writer, id string, open func(id string) (int64, io.Reader, error)) error {
	size, from, err := open(id)
	if err != nil {
		if lost := x.lost(); lost != nil {
			return lost
		}
		return err
	}
	if n, err := io.Copy(w, from); err != nil || n != size {
		x.err = errors.Join(fmt.Errorf("%s ends after %d of %d bytes", id, n, size), err)
	}
	return x.lost()
}
