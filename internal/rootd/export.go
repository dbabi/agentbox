package rootd

import (
	"bufio"
	"bytes"
	"cmp"
	"context"
	"crypto/rsa"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log"
	"net"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"agentbox/internal/audit"
	"agentbox/internal/broker"
	"agentbox/internal/export"
	"agentbox/internal/ids"
	"agentbox/internal/ops"
	"agentbox/internal/recovery"
	"agentbox/internal/rootd/quota"
)

// box.export{key} (§3.2, #117) is one call on rootd-admin.sock from its request to its end. rootd takes read-only snapshots of what goes
// into the file and reads them once, for the manifest. Then it waits for an approver's signature, which binds the manifest and the one
// key that can open the file, reads them again, and writes the file to the client. Nobody but that key's owner can read what it sends.
// Agents go on with their work meanwhile: each copy is of one moment, and what changes later isn't in the file.
//
// The answers: {ok, copied, tasks} once it has the snapshots, {ok, part, bytes} for each part read, {ok, pending, h, expiresAt, agents,
// bytes, manifest} once the row waits, {ok, stream} before the file, which comes in frames of a 4-byte length and that many bytes, up
// to a length of 0, and {ok} at the end. {ok: false, reason, error} can come in place of each of them, and after the frames.

// boxExport is the one that runs. An import that runs is one with no row.
type boxExport struct {
	*openReview
	id   string        // of its pending row
	run  chan struct{} // from the effect of that row: now the file
	over chan error    // to it: how that ended
}

// exportPart is a part of the file. read hands the same bytes to f each time.
type exportPart struct {
	name string
	read func(f func(io.Reader) error) error
}

// Vars, so tests shorten them: how often an export looks whether its row has ended, and the bytes of a frame.
var (
	exportLook  = time.Second
	exportFrame = 1 << 20
)

func (s *server) exportBox(c net.Conn, p peer, r request) {
	s.keepsConn(c, p, r, func(v *openReview) (reply, func(), error) {
		rep, err := s.runExport(v, p, r.Key)
		return rep, func() {}, err
	})
}

// runExport runs v up to its last message, or the reason for one. The snapshots are gone then, and another export can begin.
func (s *server) runExport(v *openReview, p peer, key string) (rep reply, err error) {
	human, err := user.LookupId(strconv.Itoa(int(p.uid)))
	if err != nil {
		return nil, fmt.Errorf("uid %d names no user on this box, so the approval can't name the human: %v", p.uid, err)
	}
	pub, err := recovery.ParsePublic([]byte(key))
	if err != nil {
		return nil, &reviewRefusal{"bad_key", err.Error()}
	}
	sum, err := recovery.SHA256(pub)
	if err != nil {
		return nil, err
	}
	x := &boxExport{openReview: v, id: ids.New(ids.Pending), run: make(chan struct{}), over: make(chan error, 1)}
	if !s.exporting.CompareAndSwap(nil, x) {
		return nil, &reviewRefusal{"busy", "another export or an import runs"}
	}
	defer func() {
		if err := s.dropCopies(); err != nil {
			log.Printf("box.export: its copies: %v; the next export or start deletes them", err)
		}
		s.exporting.Store(nil)
	}()

	// a clear or a restore leaves the facts whose epoch it ended to agentboxd, which ends them at the next look at them (§8). In the copy they
	// would still count as an agent's own. If it can't, the export goes on, since it may be all that a person can save, and says so
	facts, no, _ := s.askFacts("memory.list", map[string]any{})
	m, parts, tasks, err := s.exportCopies(v)
	if err == nil {
		rep := reply{"ok": true, "copied": m.At, "tasks": tasks}
		if no != nil || facts["left"] == true {
			rep["oldNotes"] = true
		}
		err = v.tell(rep)
	}
	if err == nil {
		err = s.measureExport(v, m, &parts)
	}
	if err != nil {
		return nil, err
	}
	manifest, err := m.Encode()
	if err != nil {
		return nil, err
	}
	digest, agents := export.Head{Manifest: manifest}.Digest(), int64(len(m.Active()))
	o, _ := ops.Lookup(export.Op)
	st, exp, err := s.humanRow(x.id, "ask", "pending", runner{}, nil, o, human.Username, "", map[string]any{"recoveryPub": sum},
		map[string]any{"recoveryPub": sum, "manifest": digest, "agents": agents, "bytes": m.Bytes()}, nil, 0)
	if err != nil {
		return nil, fmt.Errorf("nothing waits for a signature: %w", err)
	}
	log.Printf("pending %s: box.export of %d agents and %d bytes by human %s waits for an approver's signature, expires %s", x.id, agents, m.Bytes(),
		human.Username, time.UnixMilli(exp).UTC().Format(time.RFC3339))
	err = v.tell(reply{"ok": true, "pending": x.id, "h": st.h, "expiresAt": exp, "agents": agents, "bytes": m.Bytes(), "manifest": digest})
	if err == nil {
		err = s.approvedExport(x)
	}
	if err != nil { // so that nobody signs what no one waits for
		if d := s.pendingDeny(request{ID: x.id}, human.Username); d["ok"] != true {
			s.denyOpen(x.id, nil, false)
		}
		return nil, err
	}
	err = s.writeExport(x, pub, manifest, m, parts)
	x.over <- err
	return reply{"ok": true}, err
}

// tell sends r within reviewSend.
func (v *openReview) tell(r reply) error {
	if err := v.within(v.c.SetWriteDeadline, reviewSend); err != nil {
		return err
	}
	return v.send(r)
}

// exportDir holds an export's snapshots: outside data/, whose subvolumes are the agents'.
func (s *server) exportDir() string { return filepath.Join(s.attachRoot(), ".export") }

// dropCopies deletes what is in exportDir.
func (s *server) dropCopies() error {
	es, err := os.ReadDir(s.exportDir())
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	for _, e := range es {
		if derr := s.overQuota(func() error { return s.tasks.cfg.Btrfs.Delete(filepath.Join(s.exportDir(), e.Name())) }); derr != nil {
			err = errors.Join(err, derr)
		}
	}
	return cmp.Or(err, os.Remove(s.exportDir()))
}

// exportCopies takes the snapshots, and gives the parts that they are, with a manifest that lacks the audit chains and the parts'
// hashes, and the number of tasks that run. It holds agentOpMu, so the agents in the manifest are the ones whose workspaces it copies.
func (s *server) exportCopies(v *openReview) (m *export.Manifest, parts []exportPart, tasks int64, err error) {
	if !s.snapshots() {
		return nil, nil, 0, errors.New("this rootd takes no snapshots")
	}
	if err := s.lockAgents(v.ctx); err != nil {
		return nil, nil, 0, err
	}
	defer s.agentOpMu.Unlock()
	if s.tasks.fenced != nil && s.tasks.fenced() {
		return nil, nil, 0, &reviewRefusal{word: "quota_fence"}
	}
	m = &export.Manifest{V: 1, Release: s.cfg.Version, At: s.clock().UnixMilli()}
	if err := s.exportRows(m, &tasks); err != nil {
		return nil, nil, 0, err
	}
	if len(m.Agents) == 0 {
		return nil, nil, 0, &reviewRefusal{"no_agents", "this box never had an agent, so there is nothing to export"}
	}
	if err := cmp.Or(s.dropCopies(), os.Mkdir(s.exportDir(), 0o700)); err != nil {
		return nil, nil, 0, err
	}
	take := func(name, from, qgroup string) error {
		if v.ctx.Err() != nil {
			return context.Cause(v.ctx)
		}
		snap := filepath.Join(s.exportDir(), strings.ReplaceAll(name, "/", "-"))
		if err := s.overQuota(func() error { return s.tasks.cfg.Btrfs.Snapshot(from, snap, qgroup, true) }); err != nil {
			return fmt.Errorf("the copy of %s: %w", name, err)
		}
		parts = append(parts, exportPart{name, func(f func(io.Reader) error) error { return s.sent(v.ctx, snap, f) }})
		return nil
	}
	for _, a := range m.Active() {
		acct, err := s.tasks.cfg.Accounts.Lookup(a.Name)
		if err != nil {
			return nil, nil, 0, err
		}
		if err := s.tasks.noNested(acct); errors.Is(err, errNested) {
			return nil, nil, 0, &reviewRefusal{"nested_subvolume", a.Name + ": " + masked(err.Error())}
		} else if err != nil {
			return nil, nil, 0, err
		}
		if err := take(export.Workspace(a.Name), acct.Workspace, quota.AgentQgroup(a.N)); err != nil {
			return nil, nil, 0, err
		}
	}
	// state/ and memory/ are outside 2/0, and a snapshot of a subvolume that no qgroup holds needs none
	for _, d := range []struct{ name, qgroup string }{{export.Git, quota.Parent}, {export.State, ""}, {export.Memory, ""}} {
		if err := take(d.name, filepath.Join(s.attachRoot(), d.name), d.qgroup); err != nil {
			return nil, nil, 0, err
		}
	}
	return m, parts, tasks, nil
}

// lockAgents takes agentOpMu, unless ctx ends before it can: an agent.remove holds it for minutes when the agent's processes don't end.
func (s *server) lockAgents(ctx context.Context) error {
	for !s.agentOpMu.TryLock() {
		select {
		case <-ctx.Done():
			return context.Cause(ctx)
		case <-time.After(100 * time.Millisecond):
		}
	}
	return nil
}

// exportRows fills in what m has of rootd.db: every agent that the box ever had, whose number no other may get, and the remotes of the
// ones it has now. tasks is how many tasks run.
func (s *server) exportRows(m *export.Manifest, tasks *int64) error {
	tx, err := s.reader().Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	each := func(q string, row func(scan func(...any) error) error) error {
		rows, err := tx.Query(q)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			if err := row(rows.Scan); err != nil {
				return err
			}
		}
		return rows.Err()
	}
	m.Agents, m.Remotes = []export.Agent{}, []export.Remote{}
	return cmp.Or(
		each(`SELECT i.n, i.name, i.state = 'active', i.created_at, coalesce(i.retired_at, 0), coalesce(d.bytes, 0) FROM ids i LEFT JOIN agent_disk d ON d.n = i.n
			WHERE i.kind = 'agent' ORDER BY i.n`, func(scan func(...any) error) error {
			var a export.Agent
			err := scan(&a.N, &a.Name, &a.Active, &a.CreatedAt, &a.RetiredAt, &a.Disk)
			m.Agents = append(m.Agents, a)
			return err
		}),
		each(`SELECT id, project, owner, remote_url, gh_node_id, visibility FROM remotes WHERE owner IN (SELECT name FROM ids WHERE kind = 'agent' AND state = 'active')
			ORDER BY id`, func(scan func(...any) error) error {
			var r export.Remote
			err := scan(&r.ID, &r.Project, &r.Agent, &r.URL, &r.NodeID, &r.Visibility)
			m.Remotes = append(m.Remotes, r)
			return err
		}),
		each(`SELECT count(*) FROM task_registry WHERE ended_at IS NULL`, func(scan func(...any) error) error { return scan(tasks) }))
}

// measureExport reads each part once, for its hashes, and tells the client how far it is. After the snapshots it adds the audit chains:
// the box's own, then those of the boxes that its data came from, which an import keeps in prior/1, prior/2 and so on (§9).
func (s *server) measureExport(v *openReview, m *export.Manifest, parts *[]exportPart) error {
	for _, p := range *parts {
		err := p.read(func(r io.Reader) error {
			got, err := export.Measure(p.name, r)
			m.Parts = append(m.Parts, got)
			return err
		})
		if err == nil {
			err = v.tell(reply{"ok": true, "part": p.name, "bytes": m.Parts[len(m.Parts)-1].Bytes})
		}
		if err != nil {
			return cmp.Or(context.Cause(v.ctx), err)
		}
	}
	for i := 0; ; i++ {
		dir := s.cfg.AuditDir
		if i > 0 {
			dir = audit.PriorDir(dir, i)
			if _, err := os.Lstat(dir); errors.Is(err, fs.ErrNotExist) {
				return nil
			}
		}
		var c audit.Chain
		var bytesIn int64
		var err error
		c.Seq, c.Hash, err = audit.ReadChain(dir, func(n uint64, data []byte) error {
			c.Segments = int(n)
			name := export.Segment(i, c.Segments)
			got, err := export.Measure(name, bytes.NewReader(data))
			m.Parts, bytesIn = append(m.Parts, got), bytesIn+got.Bytes
			*parts = append(*parts, exportPart{name, func(f func(io.Reader) error) error {
				seg, _, err := audit.OpenSegment(dir, n)
				if err != nil {
					return err
				}
				defer seg.Close()
				return f(seg)
			}})
			return cmp.Or(err, context.Cause(v.ctx))
		})
		if err == nil {
			err = v.tell(reply{"ok": true, "part": "audit/" + strconv.Itoa(i), "bytes": bytesIn})
		}
		if err != nil {
			return cmp.Or(context.Cause(v.ctx), fmt.Errorf("the audit log in %s: %w", dir, err))
		}
		m.Audit = append(m.Audit, c)
	}
}

// sent hands a btrfs send of snap to f, and returns once the command has ended.
func (s *server) sent(ctx context.Context, snap string, f func(io.Reader) error) error {
	r, w := io.Pipe()
	ended := make(chan struct{})
	go func() {
		defer close(ended)
		w.CloseWithError(s.tasks.cfg.Btrfs.Send(ctx, w, snap)) // no error is the end of what f reads
	}()
	err := f(r)
	r.CloseWithError(cmp.Or(err, io.ErrClosedPipe))
	<-ended
	return err
}

// approvedExport waits until x's row runs, and is an error if that can't come any more.
func (s *server) approvedExport(x *boxExport) error {
	look := time.NewTicker(exportLook)
	defer look.Stop()
	for {
		select {
		case <-x.run:
			return nil
		case <-x.ctx.Done():
			return context.Cause(x.ctx)
		case <-look.C:
		}
		var state, reason string
		if err := s.reader().QueryRow(`SELECT state, coalesce(reason, '') FROM pending WHERE id=?`, x.id).Scan(&state, &reason); err != nil {
			return err
		}
		switch state {
		case "pending", "approved", "executing": // or its effect has begun, and x.run says so next
		default:
			return &reviewRefusal{cmp.Or(reason, state), "the approval " + x.id + " is " + state + ", so there is no file"}
		}
	}
}

// writeExport writes the file to x's client. After an error the client has a file that doesn't open.
func (s *server) writeExport(x *boxExport, pub *rsa.PublicKey, manifest []byte, m *export.Manifest, parts []exportPart) error {
	var p, sig string
	if err := s.reader().QueryRow(`SELECT op, coalesce(sig, '') FROM pending WHERE id=?`, x.id).Scan(&p, &sig); err != nil {
		return err
	}
	var by struct{ Kind, Armored string }
	if err := json.Unmarshal([]byte(sig), &by); err != nil || by.Kind != "ssh" {
		return errors.New("only a signature on the laptop approves an export")
	}
	return x.stream(reply{"ok": true, "stream": true}, func(to io.Writer) error {
		w := bufio.NewWriterSize(to, exportFrame)
		out, err := export.Seal(w, pub)
		if err != nil {
			return err
		}
		if err := export.WriteHead(out, export.Head{P: []byte(p), Sig: []byte(by.Armored), Manifest: manifest}); err != nil {
			return err
		}
		for i, part := range parts {
			if err := part.read(func(r io.Reader) error { return m.Parts[i].Copy(out, r) }); err != nil {
				return err
			}
		}
		return cmp.Or(out.Close(), w.Flush())
	})
}

// stream sends first, and then in frames what write writes. The frame that ends them goes out with the last message, also after an error.
func (v *openReview) stream(first reply, write func(io.Writer) error) (err error) {
	said := v.tell(first)
	defer func() {
		if said == nil || len(v.cut) > 0 { // the client has that line, or gets the rest of it, and then reads frames
			v.cut = append(v.cut, broker.Frame(nil)...)
		}
		if err != nil {
			err = cmp.Or(context.Cause(v.ctx), err)
		}
	}()
	if said != nil {
		return said
	}
	return write(frames{v})
}

// frames writes each piece as a frame.
type frames struct{ *openReview }

func (f frames) Write(b []byte) (int, error) {
	if err := f.within(f.c.SetWriteDeadline, reviewSend); err != nil {
		return 0, err
	}
	return len(b), f.write(broker.Frame(b))
}

// exportExec is box.export's executor. No agent asks for it.
type exportExec struct{}

func (exportExec) Bind(*server, *bindCtx, map[string]any) (binding, reply) {
	return binding{}, denyOp(export.Op, floor(ops.FloorNever, "never_available", export.Op), "floor.admin")
}

var errNoExport = &reviewRefusal{"export_ended", "the agentbox export that asked for this has ended: run it again, and approve that one"}

// Recheck refuses a row whose client is gone, as after a restart of rootd: nobody would get the file.
func (exportExec) Recheck(s *server, id string, _ pendingP, _ json.RawMessage) reply {
	if x := s.exporting.Load(); x == nil || x.id != id {
		return s.factRefused(id, errNoExport)
	}
	return nil
}

// Effect has the open export write the file, and waits for that.
func (exportExec) Effect(s *server, id string, p pendingP, _ json.RawMessage) effectOut {
	err := error(errNoExport)
	if x := s.exporting.Load(); x != nil && x.id == id {
		select {
		case x.run <- struct{}{}:
			err = <-x.over
		case <-x.done:
		}
	}
	if err == nil {
		return effectOut{out: map[string]any{}} // which the row keeps, for Reconcile
	}
	return effectOut{d: floor(ops.EffectFailed, "", p.Name), detail: escaped(masked(err.Error())), err: err, word: ops.EffectFailed.String()}
}

// Reconcile settles an export whose RESULT auditd doesn't have. The row says how it ended, unless rootd ended before it.
func (exportExec) Reconcile(s *server, row pendingRow, p pendingP) reply {
	if string(row.Result) == "{}" {
		return s.result(row.ID, p, "executed", ops.Denial{}, map[string]any{}, "")
	}
	var kept struct{ Error string }
	json.Unmarshal(row.Result, &kept)
	return s.result(row.ID, p, "failed", floor(ops.EffectFailed, "", p.Name), nil,
		cmp.Or(kept.Error, "the file was never finished: run agentbox export again"), ops.EffectFailed.String())
}
