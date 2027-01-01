package rootd

import (
	"archive/tar"
	"bufio"
	"bytes"
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log"
	"net"
	"os/user"
	"path"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"agentbox/internal/ids"
	"agentbox/internal/ops"
	"agentbox/internal/rootd/accounts"
	"agentbox/internal/rootd/quota"
	"agentbox/internal/wsfs"
)

// workspace.put, workspace.get and workspace.show (§5.3, #1138) give an agent files, bring files of its workspace back, and show what is
// there. They are calls on rootd-admin.sock. An admin of the box can do all that as root anyway, so no approver signs them. But put and get
// leave a record of who did what, and what put brings in taints the workspace.
//
// After the request of a put the client sends a tar archive. The answer is {ok, files, bytes, paths, more, left, wasClean}. That of a get is
// {ok, files, bytes, tainted, stream}, a tar archive in frames, and {ok, files, bytes, left} at its end. Or {ok: false, reason, error}, which
// can also come after the frames. An archive has its own end and the size of each file, so whoever reads it can tell if something cut it.
const (
	opPut  = "workspace.put"
	opGet  = "workspace.get"
	opShow = "workspace.show"
)

const (
	inTask    = "/workspace" // where a task has its workspace, so the paths that an agent writes begin with it
	maxPaths  = 20           // how many paths an answer or an audit record names
	maxListed = 1000         // how many entries of a folder show lists
	shownText = 64 << 10     // and how much of a file it gives
)

func (s *server) putFiles(c net.Conn, p peer, r request, rest []byte) {
	s.keepsConn(c, p, r, func(v *openReview) (reply, func(), error) {
		rep, err := s.runPut(v, p, r.Agent, r.Replace, io.MultiReader(bytes.NewReader(rest), fromClient{v}))
		return rep, func() {}, err
	})
}

func (s *server) getFiles(c net.Conn, p peer, r request) {
	s.keepsConn(c, p, r, func(v *openReview) (reply, func(), error) {
		rep, err := s.runGet(v, p, r.Agent, r.Path)
		return rep, func() {}, err
	})
}

func (s *server) runPut(v *openReview, p peer, agent string, replace bool, in io.Reader) (reply, error) {
	a, acct, err := s.takesFiles(agent)
	if err != nil {
		return nil, err
	}
	d, err := wsfs.NewDelivery(acct.Workspace, replace)
	if err != nil {
		return nil, err
	}
	defer d.Close()
	got, err := unpack(d, in)
	if err == nil {
		err = s.tasks.cfg.Btrfs.Sync(acct.Workspace) // or a power cut could leave a name without what it is of
	}
	if err != nil {
		return nil, whyNot(err)
	}
	s.agentMu.Lock() // no agent goes, and none takes its name, until the files are there
	defer s.agentMu.Unlock()
	if now, _, err := s.takesFiles(agent); err != nil || now.N != a.N {
		return nil, cmp.Or[error](err, &reviewRefusal{word: "no_agent"})
	}
	ws := accounts.WorkspaceSubject(acct.Name, int(acct.UID))
	unlock := s.tasks.wsLock(ws, looseWait) // a clear that has it can wait for agentMu
	if unlock == nil {
		return nil, &reviewRefusal{"busy", "a snapshot, an undo or a clear of the workspace runs, so nothing was put. Run the command again in a minute"}
	}
	defer unlock()
	if err := cmp.Or(context.Cause(v.ctx), d.Check(acct.Workspace)); err != nil {
		return nil, whyNot(err)
	}
	wasClean := s.isClean(acct)
	paths := got.paths()
	named := make([]string, min(len(paths), maxPaths))
	for i := range named {
		named[i] = trunc(paths[i], ops.MaxKeep)
	}
	ended, err := s.recorded(p, opPut, agent, map[string]any{"names": named, "files": got.files, "bytes": got.bytes, "sha256": got.sum(), "replace": replace})
	if err != nil {
		return nil, err
	}
	n := 0
	if err = s.audit(map[string]any{"type": "TAINT", "subject": ws, "source": opPut}); err != nil { // before the agent can see any of it
		err = fmt.Errorf("audit: the TAINT was not ACKed, nothing was put: %v", err)
	} else if n, err = d.Place(); err != nil {
		err = fmt.Errorf("only %d of %s got into the workspace, which is tainted now: %w. agentbox workspace show lists what is there. To send all of them again, add --replace",
			n, many(got.files, "file"), err)
	} else if err = s.tasks.cfg.Btrfs.Sync(acct.Workspace); err != nil {
		err = fmt.Errorf("all is in the workspace, but a power cut may take it back: %w", err)
	}
	ended(err)
	if err != nil {
		return nil, err
	}
	return reply{"ok": true, "files": got.files, "bytes": got.bytes, "paths": asInTask(paths[:len(named)]), "more": len(paths) - len(named), "left": got.left,
		"wasClean": wasClean}, nil
}

// takesFiles is agent and its account, while the box lets anybody write for it.
func (s *server) takesFiles(agent string) (a accounts.Agent, acct Account, err error) {
	if a, err = s.importsTo(agent); err == nil {
		acct, err = s.tasks.cfg.Accounts.Lookup(agent)
	}
	return a, acct, err
}

// recorded audits that the human at p has op done for agent. ended then audits how that ended.
func (s *server) recorded(p peer, op, agent string, args map[string]any) (ended func(error), err error) {
	human, err := user.LookupId(strconv.Itoa(int(p.uid)))
	if err != nil {
		return nil, fmt.Errorf("uid %d names no user on this box, so the audit log can't name the human: %v", p.uid, err)
	}
	o, _ := ops.Lookup(op)
	id := ids.New(ids.Op)
	args["agent"] = agent
	if err := s.audit(map[string]any{"type": "INTENT", "opId": id, "name": o.Name, "origin": "admin", "chain": []string{"human:" + human.Username},
		"agent": agent, "args": ops.Classify(o.Args, args)}); err != nil {
		return nil, fmt.Errorf("audit: the INTENT was not ACKed, nothing was done: %v", err)
	}
	return func(err error) {
		status, detail := "executed", ""
		if err != nil {
			status, detail = "failed", trunc(escaped(masked(err.Error())), ops.MaxKeep)
		}
		if err := s.audit(map[string]any{"type": "RESULT", "opId": id, "status": status, "detail": detail}); err != nil {
			log.Printf("%s of %s: RESULT not audited: %v", op, agent, err) // the INTENT says who had it done
		}
	}, nil
}

// asInTask is paths as a task has them.
func asInTask(paths []string) []string {
	all := make([]string, len(paths))
	for i, p := range paths {
		all[i] = path.Join(inTask, p)
	}
	return all
}

// unpacked is what came in an archive.
type unpacked struct {
	files, bytes int64
	left         int             // files that macOS's tar adds for what only macOS has
	all          map[string]bool // each path, and whether it is a folder
	sums         []string        // "SHA256  PATH\n" of each file
}

// sum is the SHA-256 of the files' lines, in the order of their paths' bytes.
func (u *unpacked) sum() string {
	slices.SortFunc(u.sums, func(a, b string) int { return cmp.Compare(a[2*sha256.Size:], b[2*sha256.Size:]) })
	h := sha256.Sum256([]byte(strings.Join(u.sums, "")))
	return hex.EncodeToString(h[:])
}

// paths are what came, in order: each file or folder at the top, and in place of a folder that has one thing only that thing.
func (u *unpacked) paths() []string {
	in := map[string][]string{}
	for p := range u.all {
		in[path.Dir(p)] = append(in[path.Dir(p)], p)
	}
	tops := in["."]
	for i, p := range tops {
		for u.all[p] && len(in[p]) == 1 {
			p = in[p][0]
		}
		tops[i] = p
	}
	slices.Sort(tops)
	return tops
}

func (u *unpacked) add(rel string, folder bool) {
	for at := path.Dir(rel); at != "."; at = path.Dir(at) {
		u.all[at] = true
	}
	u.all[rel] = folder
}

// watched is a reader that says later how it ended.
type watched struct {
	io.Reader
	err error
}

func (w *watched) Read(b []byte) (int, error) {
	n, err := w.Reader.Read(b)
	if n > 0 && err == io.EOF {
		err = nil // the next call says it
	}
	w.err = cmp.Or(w.err, err)
	return n, err
}

// unpack puts what the tar archive in has into d.
func unpack(d *wsfs.Delivery, in io.Reader) (*unpacked, error) {
	w := &watched{Reader: in}
	u, err := unpackFrom(d, w)
	if w.err != nil && w.err != io.EOF {
		return nil, w.err
	}
	return u, err
}

const onLaptop = "If tar printed an error on your laptop, that is why"

func unpackFrom(d *wsfs.Delivery, in *watched) (*unpacked, error) {
	bad := func(format string, a ...any) error { return &reviewRefusal{"bad_archive", fmt.Sprintf(format, a...)} }
	u := &unpacked{all: map[string]bool{}}
	last, t := "", tar.NewReader(in)
	for {
		h, err := t.Next()
		switch {
		case err == nil:
		case err == io.EOF && in.err == nil:
			return u, u.done(in)
		case err == io.EOF && last == "":
			return nil, bad("nothing came. %s", onLaptop)
		case last == "":
			return nil, bad("what came is no tar archive. tar makes one with the options cf and -, and without z")
		case err == io.EOF || errors.Is(err, io.ErrUnexpectedEOF):
			return nil, bad("the archive ends in its middle, so nothing was put. %s", onLaptop)
		default:
			return nil, bad("after %s the archive is broken: %v", told(last), err)
		}
		last = h.Name
		rel := path.Clean(h.Name)
		switch h.Typeflag {
		case tar.TypeXGlobalHeader: // git archive's, with the commit
		case tar.TypeDir:
			if rel == "." {
				break // the workspace itself
			}
			if err := d.Folder(rel); err != nil {
				return nil, err
			}
			u.add(rel, true)
		case tar.TypeReg, tar.TypeGNUSparse, tar.TypeLink:
			if strings.HasPrefix(path.Base(rel), "._") {
				u.left++
				break
			}
			from := io.Reader(t)
			if h.Typeflag == tar.TypeLink { // a second name of a file, which gets a copy. GNU tar with h makes one of a link beside its file
				if from = d.Sent(path.Clean(h.Linkname)); from == nil {
					return nil, bad("%s is a second name of %s (a hard link), which the archive doesn't have before it", told(h.Name), told(h.Linkname))
				}
			}
			sum := sha256.New()
			n, err := d.File(rel, h.Mode&0o100 != 0, io.TeeReader(from, sum))
			if errors.Is(err, io.ErrUnexpectedEOF) {
				return nil, bad("the archive ends in the middle of %s, so nothing was put. %s", told(rel), onLaptop)
			} else if err != nil {
				return nil, err
			}
			u.files++
			u.bytes += n
			u.sums = append(u.sums, hex.EncodeToString(sum.Sum(nil))+"  "+rel+"\n")
			u.add(rel, false)
		case tar.TypeSymlink:
			return nil, bad("%s is a link, and the box takes only files and folders. With tar chf - in place of tar cf - your laptop sends what it leads to. If it leads nowhere, remove it", told(h.Name))
		default:
			return nil, bad("%s is neither a file nor a folder, and the box takes nothing else", told(h.Name))
		}
	}
}

// done reads what in still has after the end of its archive, which are zeros up to the size of tar's blocks.
func (u *unpacked) done(in io.Reader) error {
	b := make([]byte, 32<<10)
	for {
		n, err := in.Read(b)
		if len(bytes.Trim(b[:n], "\x00")) > 0 {
			return &reviewRefusal{"bad_archive", "more comes after the end of the archive, so nothing was put. Send one archive at a time"}
		}
		if err == io.EOF {
			break
		} else if err != nil {
			return err
		}
	}
	if len(u.all) == 0 {
		return &reviewRefusal{"bad_archive", "the archive has no file. " + onLaptop}
	}
	return nil
}

// told is a name from an archive or from the workspace, for a person.
func told(name string) string { return escaped(masked(name)) }

// whyNot is err, of a delivery, as a person may see it.
func whyNot(err error) error {
	var pe *fs.PathError
	var full *wsfs.CapError
	at := ""
	if errors.As(err, &pe) {
		at = told(path.Join(inTask, pe.Path))
	}
	no := func(word, format string, a ...any) error { return &reviewRefusal{word, fmt.Sprintf(format, a...)} }
	switch {
	case errors.Is(err, wsfs.ErrTaken):
		return no("taken", "%s is there already, so nothing was put. With --replace the new file takes its place", at)
	case errors.Is(err, wsfs.ErrKind):
		return no("other_kind", "nothing was put, since at %s the workspace has something else: a link, a folder where a file should go, or a file where a folder should", at)
	case errors.Is(err, wsfs.ErrTwice):
		return no("bad_archive", "the archive has %s twice, or has a file where another one needs a folder", at)
	case errors.Is(err, fs.ErrInvalid) && pe != nil:
		return no("bad_name", "%s would be outside the workspace. Run tar in the folder that has the file: tar cf - -C FOLDER FILE", told(pe.Path))
	case errors.Is(err, wsfs.ErrBadName):
		return no("bad_name", "%s: the box takes no name that is too long, isn't UTF-8 or has a control character", at)
	case errors.As(err, &full):
		return no("too_many", "the archive has more than %d files and folders, and the box takes no more at once. Put them into one file with tar, and send that", full.Limit)
	case errors.Is(err, wsfs.ErrMoved):
		return no("moved", "an undo or a clear has put another workspace in the place of this one meanwhile, so nothing was put. Run the command again")
	case quota.Full(err) || errors.Is(err, syscall.ENOSPC):
		return no("disk_full", "the disk limit of the agent is too small for this, or the box's disk is full, so nothing was put")
	}
	return err
}

// below is the path at of a request as one below the workspace.
func below(at string) (string, error) {
	rel := path.Clean(strings.TrimPrefix(path.Clean(at)+"/", inTask+"/"))
	if rel == "" || len(rel) > ops.MaxKeep || path.IsAbs(rel) || rel == ".." || strings.HasPrefix(rel, "../") || wsfs.BadName(rel) {
		return "", &reviewRefusal{"bad_path", "the path must be one in the workspace, such as report.pdf or /workspace/report.pdf"}
	}
	return rel, nil
}

// under calls fn for what the workspace at root has at rel, and for all below it.
func under(ctx context.Context, root, rel string, fn func(wsfs.Entry) error) error {
	found := false
	l := &wsfs.Limit{Ctx: ctx, Entries: wsfs.MaxEntries}
	err := l.Walk(root, func(e wsfs.Entry) error {
		switch {
		case rel == "." || e.Rel == rel || strings.HasPrefix(e.Rel, rel+"/"):
			found = true
			return fn(e)
		case e.Rel == ".":
		case strings.HasPrefix(rel, e.Rel+"/"): // on the way
			if !e.IsDir() {
				return &reviewRefusal{"no_file", fmt.Sprintf("%s is no folder, and the box follows no link", told(path.Join(inTask, e.Rel)))}
			}
		case e.IsDir():
			return fs.SkipDir
		}
		return nil
	})
	for _, moved := range []error{fs.ErrNotExist, syscall.ENOTDIR, syscall.ELOOP, wsfs.ErrNotRegular} {
		if errors.Is(err, moved) { // it was something else when the walk came to it
			return &reviewRefusal{"changed", "the workspace changed while the box read it. Run the command again"}
		}
	}
	if err == nil && !found {
		err = &reviewRefusal{"no_file", fmt.Sprintf("%s isn't there. agentbox workspace show lists what is", told(path.Join(inTask, rel)))}
	}
	return err
}

// neither is the refusal of an entry that is no file and no folder.
func neither(e wsfs.Entry) error {
	what := "is neither a file nor a folder"
	if e.Mode&fs.ModeSymlink != 0 {
		what = "is a link, and the box follows none"
	}
	return &reviewRefusal{"no_file", told(path.Join(inTask, e.Rel)) + " " + what}
}

func (s *server) runGet(v *openReview, p peer, agent, at string) (reply, error) {
	rel, err := below(at)
	if err != nil {
		return nil, err
	}
	acct, err := s.accountOf(agent)
	if err != nil {
		return nil, err
	}
	files, size := 0, int64(0)
	if err := under(v.ctx, acct.Workspace, rel, func(e wsfs.Entry) error {
		if e.Rel == rel && !e.IsDir() && !e.Mode.IsRegular() {
			return neither(e)
		}
		if e.Mode.IsRegular() {
			files, size = files+1, size+e.Size
		}
		return nil
	}); err != nil {
		return nil, err
	}
	ended, err := s.recorded(p, opGet, agent, map[string]any{"path": rel, "files": files, "bytes": size})
	if err != nil {
		return nil, err
	}
	g := &gotten{}
	err = v.stream(reply{"ok": true, "files": files, "bytes": size, "tainted": !s.isClean(acct), "stream": true}, func(out io.Writer) error {
		w := bufio.NewWriterSize(out, exportFrame)
		t := tar.NewWriter(w)
		err := under(v.ctx, acct.Workspace, rel, func(e wsfs.Entry) error { return g.add(t, e, path.Dir(rel)) })
		if err == nil {
			err = t.Close() // so an archive that isn't whole lacks its end
		}
		return cmp.Or(err, w.Flush())
	})
	ended(err)
	return reply{"ok": true, "files": g.files, "bytes": g.bytes, "left": g.left, "more": g.more}, err
}

// accountOf is the account of an active agent.
func (s *server) accountOf(agent string) (Account, error) {
	if _, err := accounts.Lookup(s.db, agent); errors.Is(err, accounts.ErrNotFound) {
		return Account{}, &reviewRefusal{word: "no_agent"}
	} else if err != nil {
		return Account{}, err
	}
	return s.tasks.cfg.Accounts.Lookup(agent)
}

// gotten is what went out in an archive.
type gotten struct {
	files int
	bytes int64
	left  []string // what didn't: links, and names that no laptop should have to take
	more  int      // and how many more of them
}

// add writes e to t, with the path that it has below base.
func (g *gotten) add(t *tar.Writer, e wsfs.Entry, base string) error {
	leave := func() error {
		if len(g.left) < maxPaths {
			g.left = append(g.left, told(path.Join(inTask, e.Rel)))
		} else {
			g.more++
		}
		if e.IsDir() {
			return fs.SkipDir
		}
		return nil
	}
	name := strings.TrimPrefix(e.Rel, base+"/")
	switch {
	case e.Rel == ".":
		return nil
	case wsfs.BadName(name):
		return leave()
	case e.IsDir():
		return t.WriteHeader(&tar.Header{Typeflag: tar.TypeDir, Name: name + "/", Mode: 0o755, ModTime: e.Ctime.Truncate(time.Second)})
	case !e.Mode.IsRegular():
		return leave()
	}
	f, err := e.Open()
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return nil // the agent has removed it since
	case errors.Is(err, wsfs.ErrNotRegular) || errors.Is(err, syscall.ELOOP):
		return leave() // or put something else there
	case err != nil:
		return err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return err
	}
	mode := int64(0o644)
	if fi.Mode()&0o100 != 0 {
		mode = 0o755
	}
	// archive/tar rounds a time, and tar warns of one in the future
	if err := t.WriteHeader(&tar.Header{Typeflag: tar.TypeReg, Name: name, Mode: mode, Size: f.Size, ModTime: fi.ModTime().Truncate(time.Second)}); err != nil {
		return err
	}
	n, err := io.CopyN(t, f, f.Size)
	if err == io.EOF {
		return &reviewRefusal{"changed", fmt.Sprintf("%s got shorter while the box sent it. Run the command again", told(path.Join(inTask, e.Rel)))}
	}
	g.files++
	g.bytes += n
	return err
}

// shownEntry is one line of a folder's list.
type shownEntry struct {
	Name  string `json:"name"`
	Kind  string `json:"kind"` // file, folder, link or other
	Bytes int64  `json:"bytes,omitempty"`
}

// showFiles is workspace.show{agent, path}: {ok, entries, more} of a folder, and {ok, text, bytes, cut} of a text file. It changes nothing and
// takes nothing out, so it leaves no record.
func (s *server) showFiles(agent, at string) reply {
	rep := reply{"ok": true}
	rel, err := below(at)
	var acct Account
	if err == nil {
		acct, err = s.accountOf(agent)
	}
	if err == nil {
		err = under(context.Background(), acct.Workspace, rel, func(e wsfs.Entry) error {
			if e.Rel != rel {
				return listEntry(rep, e)
			}
			if e.IsDir() {
				rep["entries"], rep["more"] = []shownEntry{}, 0
				return nil
			}
			return showText(rep, e)
		})
	}
	var no *reviewRefusal
	switch {
	case errors.As(err, &no):
		return no.reply()
	case err != nil:
		return reply{"ok": false, "error": opShow + ": " + escaped(masked(err.Error()))}
	}
	return rep
}

// listEntry adds e to a folder's entries, and keeps the walk out of it.
func listEntry(rep reply, e wsfs.Entry) error {
	one := shownEntry{Name: told(e.Name), Kind: "other"}
	switch {
	case e.IsDir():
		one.Kind = "folder"
	case e.Mode.IsRegular():
		one.Kind, one.Bytes = "file", e.Size
	case e.Mode&fs.ModeSymlink != 0:
		one.Kind = "link"
	}
	if all := rep["entries"].([]shownEntry); len(all) < maxListed {
		rep["entries"] = append(all, one)
	} else {
		rep["more"] = rep["more"].(int) + 1
	}
	if e.IsDir() {
		return fs.SkipDir
	}
	return nil
}

// showText puts the beginning of the text file e into rep.
func showText(rep reply, e wsfs.Entry) error {
	if !e.Mode.IsRegular() {
		return neither(e)
	}
	f, err := e.Open()
	if err != nil {
		return err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, shownText))
	if err != nil {
		return err
	}
	if bytes.IndexByte(b, 0) >= 0 {
		return &reviewRefusal{"no_text", fmt.Sprintf("%s is no text. agentbox workspace get brings it to your laptop", told(path.Join(inTask, e.Rel)))}
	}
	if i := bytes.LastIndexByte(b, '\n'); int64(len(b)) < f.Size && i >= 0 {
		b = b[:i+1] // whole lines
	}
	rep["text"], rep["bytes"], rep["cut"] = string(b), f.Size, int64(len(b)) < f.Size
	return nil
}
