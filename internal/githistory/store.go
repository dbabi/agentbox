package githistory

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/binary"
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
	"agentbox/internal/treediff"
	"agentbox/internal/wsfs"
)

// check finds out whether each file of s that git goes by says the truth, and what is in s. The objects with a file of their own have been
// checked by the walk.
func (r *run) check(s *store) {
	ok := func(at, why string, err error) bool {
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
	git := func(bad, at string, read func(io.Reader) error, args ...string) bool {
		why, err := r.git(bad, s.path, nil, read, args...)
		return ok(at, why, err)
	}
	switch {
	case s.unread != "":
		r.tell("%q: %s %q", s.path, s.unread, s.at)
		return
	case !s.there:
		return
	}
	for _, name := range slices.Sorted(maps.Keys(s.packs)) {
		if s.packs[name] == 3 {
			if why, err := r.pack(s, name); !ok("objects/pack/"+name+".idx", why, err) {
				return
			}
		}
	}
	if s.midx {
		const at = "objects/pack/multi-pack-index"
		if !ok(at, depreport.BadTable, s.ownPacks(at)) || !git(depreport.BadTable, at, silent, "multi-pack-index", "verify") {
			return
		}
	}
	if s.graph != "" && !git(depreport.BadTable, s.graph, silent, "commit-graph", "verify") {
		return
	}
	if !git(depreport.GitFailed, "", s.list, "cat-file", "--batch-all-objects", "--batch-check=%(objectname) %(objecttype)") {
		s.commits, s.tags, s.trees = nil, nil, nil
	}
}

// ownPacks reports an error unless the index of several packs at names only packs that check has seen (gitformat-pack, gitformat-chunk). A name
// can lead git to a pack in another place, and git's own check goes there too.
func (s *store) ownPacks(at string) error {
	f, err := wsfs.Open(s.in.root, filepath.Join(s.name, at))
	if err != nil {
		return err
	}
	defer f.Close()
	head := make([]byte, 12+12*256) // it has at most 255 parts, and then a line for the end
	n, err := f.ReadAt(head, 0)
	if err != nil && err != io.EOF {
		return err
	}
	packs := binary.BigEndian.Uint32(head[8:])
	if int64(packs) > int64(len(s.packs)) { // a task can make such a file as long as it likes
		return fmt.Errorf("it names %d packs, and %d are here", packs, len(s.packs))
	}
	for part := head[:n]; len(part) >= 12+24; part = part[12:] { // the id of each and where it starts
		if string(part[12:16]) != "PNAM" {
			continue
		}
		from, to := int64(binary.BigEndian.Uint64(part[16:])), int64(binary.BigEndian.Uint64(part[28:]))
		names := bufio.NewReader(io.NewSectionReader(f, from, to-from))
		for range packs {
			name, err := names.ReadSlice(0)
			if err != nil {
				return fmt.Errorf("its names of packs: %w", err)
			}
			if pack, idx := strings.CutSuffix(string(name), ".idx\x00"); !idx || s.packs[pack] != 3 {
				return fmt.Errorf("it names %q, which is no pack here", name)
			}
		}
		return nil
	}
	return errors.New("it names no packs")
}

func silent(out io.Reader) error {
	_, err := io.Copy(io.Discard, out)
	return err
}

// checked is a pack that git checked for the store s, and what is wrong with it as run.git has it.
type checked struct {
	s   *store
	why string
	err error
}

// pack checks the pack name of s, with its index. git needs minutes for a large one, and the snapshot mostly has the packs of the base. So one with
// the same bytes as a pack that passed isn't checked again. Neither is one by the name of a pack that git needed too long for.
func (r *run) pack(s *store, name string) (why string, err error) {
	was, ok := r.packs[name]
	if at := "objects/pack/" + name; ok && (was.why == depreport.GitFailed || was.err == nil && r.same(was.s, s, at+".idx") && r.same(was.s, s, at+".pack")) {
		return was.why, was.err
	}
	why, err = r.git(depreport.BadObjects, r.ours(), nil, silent, "index-pack", "--verify", filepath.Join(s.path, "pack", name+".pack"))
	r.packs[name] = checked{s, why, err}
	return why, err
}

// same reports whether the git dirs of a and b have the same bytes in the file rel.
func (r *run) same(a, b *store, rel string) bool {
	x, err := wsfs.Open(a.in.root, filepath.Join(a.name, rel))
	if err != nil {
		return false
	}
	defer x.Close()
	y, err := wsfs.Open(b.in.root, filepath.Join(b.name, rel))
	if err != nil {
		return false
	}
	defer y.Close()
	ctx, cancel := context.WithTimeout(context.Background(), r.left())
	defer cancel()
	same, err := treediff.Equal(&wsfs.Limit{Ctx: ctx}, b.in.root, filepath.Join(b.name, rel), x, y)
	return err == nil && same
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

// reader is the one of s. The gits may take gitTime until somebody asks for it again. Only one is open, so whoever goes from repo to repo and
// back starts two gits each time.
func (r *run) reader(s *store) *reader {
	if x := r.open; x != nil && x.s == s && x.timer.Stop() { // else nobody asked for too long, and its gits are gone
		x.timer.Reset(r.left())
		return x
	}
	r.close()
	ctx, cancel := context.WithCancel(context.Background())
	x := &reader{s: s, sums: &r.sums, timer: time.AfterFunc(r.left(), cancel)}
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
	r.open = x
	return x
}

func (r *run) close() {
	if r.open != nil {
		r.open.end()
		r.open = nil
	}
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
