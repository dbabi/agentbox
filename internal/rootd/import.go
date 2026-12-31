package rootd

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"golang.org/x/mod/semver"
	"modernc.org/sqlite"

	"agentbox/internal/approval"
	"agentbox/internal/audit"
	"agentbox/internal/bus"
	"agentbox/internal/export"
	"agentbox/internal/git"
	"agentbox/internal/rootd/accounts"
	"agentbox/internal/rootd/attach"
	"agentbox/internal/rootd/gens"
	"agentbox/internal/rootd/quota"
	"agentbox/internal/sshsig"
)

// box.import (§3.2, #117) is one call on rootd-admin.sock from its request to its end. After the request the client sends a whole file of
// agentbox export, decrypted. A box takes it only while it never had an agent, as after a reinstall, and only with the signature of one of
// its own approvers.
//
// rootd first puts all copies into importDir and checks them. Then it restores them, and the rows of rootd.db come last, in one
// transaction. Until that commits the box has no agent, so nothing has used what is there, and a failure takes all of it back. So does the
// next start of a rootd that ended meanwhile. After the commit only steps are left that rootd can do again (settleImport).
//
// The answers: {ok, part, bytes} for each part received, {ok, repo, branches} for each repo restored, and {ok, agents, repos, tasks,
// messages, facts, left?} at the end, left being why rootd still has to do the last steps. {ok: false, reason, error} can come in place of
// each of them.
const opImport = "box.import"

// importSteps are the steps of an import that need the box itself; tests replace them.
type importSteps struct {
	keep    func(from string) error                  // audit.Files.Keep
	seal    func() error                             // audit.Files.SealKept
	group   func(n int, disk uint64, p string) error // puts subvolume p into the qgroup of agent n with its limit, or for n 0 into 2/0
	unstore func(accounts.Agent) error               // accounts.DropStore
	space   func() (size, free uint64, err error)    // the file system's, with every write counted
}

// boxImport are the steps on a box, whose audit log is files'.
func boxImport(files *audit.Files) importSteps {
	return importSteps{keep: files.Keep, seal: files.SealKept, unstore: accounts.DropStore,
		group: func(n int, disk uint64, p string) (err error) {
			if n == 0 {
				err = quota.EnsureParent(p)
			} else {
				err = quota.EnsureAgent(n, disk, p)
			}
			if err != nil {
				return err
			}
			// p came in outside 2/0, and rootd's timer may have lowered the limit of 2/0 by that. Now p counts in it
			return quota.Refresh()
		},
		space: func() (size, free uint64, err error) {
			if size, _, err = quota.Space(); err == nil {
				free, err = poolFree()
			}
			return size, free, err
		}}
}

const (
	receiveUnit = "agentbox-receive.service" // where btrfs receive runs
	repoWait    = time.Hour                  // for agentbox-git to read one repo
)

// importAgain is how often rootd tries to settle an import. A var, so tests shorten it.
var importAgain = 10 * time.Second

// lent are the copies that go to the service which owns their directory, and the name that they have in it. state/ and memory/ are in no
// qgroup but their own.
var lent = []struct{ part, as, qgroup string }{
	{export.Git, git.ImportName, quota.Parent}, {export.State, bus.ImportDir, ""}, {export.Memory, bus.ImportDir, ""},
}

// importDir holds an import's manifest and what it received: parts/<part>/ has the read-only copy of a part, audit/<i>/ the segments of an
// audit log, and live/<part> a writable copy before and after its service has it. Only root can enter it, and it is outside data/, whose
// subvolumes are the agents'.
func (s *server) importDir() string { return filepath.Join(s.attachRoot(), ".import") }

func (s *server) importBox(c net.Conn, p peer, r request, rest []byte) {
	s.keepsConn(c, p, r, func(v *openReview) (reply, func(), error) {
		rep, err := s.runImport(v, io.MultiReader(bytes.NewReader(rest), fromClient{v}))
		return rep, func() {}, err
	})
}

// fromClient is what v's client sends, each read within reviewSend.
type fromClient struct{ *openReview }

func (f fromClient) Read(b []byte) (int, error) {
	if err := f.within(f.c.SetReadDeadline, reviewSend); err != nil {
		return 0, err
	}
	n, err := f.c.Read(b)
	if err == nil || err == io.EOF {
		return n, err
	}
	switch cause := context.Cause(f.ctx); {
	case cause != nil:
		return n, cause
	case errors.Is(err, os.ErrDeadlineExceeded):
		return n, &reviewRefusal{"silent", fmt.Sprintf("nothing came for %v, so the box has ended the call. If the command that sends it needs longer, write its output to a file first, and send that file", reviewSend)}
	}
	return n, errHungUp
}

// runImport runs v up to its last message, or the reason for one. The next export or import can begin by then.
func (s *server) runImport(v *openReview, in io.Reader) (rep reply, err error) {
	if !s.exporting.CompareAndSwap(nil, &boxExport{openReview: v}) {
		return nil, &reviewRefusal{"busy", "an export or another import runs"}
	}
	defer s.exporting.Store(nil)
	if err := s.settleImport(); err != nil {
		return nil, fmt.Errorf("what an earlier import left: %w", err)
	}
	if err := s.importable(); err != nil { // before the client has sent much
		return nil, err
	}
	head, m, rec, err := s.importHead(v, in)
	if err != nil {
		return nil, err
	}
	if err = s.beginImport(v, head, m, rec); err == nil {
		err = s.receiveImport(v, m, in)
	}
	if err == nil {
		rep, err = s.restoreImport(v, m, rec)
	}
	left := errors.New("rootd stops, and does the rest at its next start")
	if !s.stopping.Load() {
		left = s.settleImport()
	}
	if left != nil {
		log.Printf("box.import: to settle: %v; rootd tries again every %v", left, importAgain)
		if err == nil {
			rep["left"] = escaped(masked(left.Error()))
		}
	}
	return rep, err
}

// importable is an error on a box that has or had an agent: its number stands in the box's own records, and an import brings such numbers.
func (s *server) importable() error {
	if !s.snapshots() {
		return errors.New("this rootd takes no snapshots")
	}
	var n int
	if err := s.db.QueryRow(`SELECT count(*) FROM ids`).Scan(&n); err != nil {
		return err
	}
	if n > 0 {
		return &reviewRefusal{"not_empty", "only a box that never had an agent takes an import, and this one has or had some: agentbox agent list"}
	}
	return nil
}

// importHead reads what stands before the parts and checks all that it says, before the box changes. rec is the audit record for the end.
func (s *server) importHead(v *openReview, in io.Reader) (head export.Head, m *export.Manifest, rec map[string]any, err error) {
	bad := func(err error) (export.Head, *export.Manifest, map[string]any, error) {
		return head, nil, nil, cmp.Or[error](context.Cause(v.ctx), &reviewRefusal{"bad_file", err.Error()})
	}
	head, _, m, err = export.Read(in)
	if err != nil {
		return bad(err)
	}
	msg, err := approval.Message(approval.HashHex(head.P))
	if err != nil {
		return bad(err)
	}
	s.approverMu.Lock()
	names, keys, err := s.approverKeys()
	s.approverMu.Unlock()
	if err != nil {
		return head, nil, nil, err
	}
	i, err := sshsig.Verify(string(head.Sig), approval.Namespace, msg, keys)
	if err != nil {
		return head, nil, nil, &reviewRefusal{"bad_signature", "no approver of this box has signed the export (" + err.Error() +
			"): agentbox approver list shows them. If another one signed it, add that one first"}
	}
	if theirs, ours := "v"+m.Release, "v"+s.cfg.Version; semver.IsValid(ours) && semver.Compare(theirs, ours) > 0 {
		return head, nil, nil, &reviewRefusal{"newer_release", "the export is from agentbox " + m.Release + ", and this box has the older " + s.cfg.Version}
	}
	agents := []string{}
	for _, a := range m.Agents {
		if !accounts.ValidName(a.Name) || accounts.Reserved(a.Name) || a.Disk != 0 && a.Disk < accounts.MinDisk {
			return bad(fmt.Errorf("no agent can have the name %q or the limit %d", a.Name, a.Disk))
		}
		if a.Active {
			agents = append(agents, a.Name+"#"+strconv.Itoa(a.N))
		}
	}
	for _, r := range m.Remotes {
		if owner, repo, err := git.ParseRemoteURL(r.URL); err != nil || git.CanonURL(owner, repo) != r.URL || !reRemoteID.MatchString(r.ID) || !git.ValidProject(r.Project) {
			return bad(fmt.Errorf("no remote can be %q, of project %q at %q", r.ID, r.Project, r.URL))
		}
	}
	rec = map[string]any{"manifest": head.Digest(), "release": m.Release, "at": m.At, "signer": names[i] + ":ssh", "agents": agents, "chains": m.Audit}
	b, err := json.Marshal(rec)
	if err == nil {
		_, err = audit.ParseImport(b)
	}
	if err == nil && len(m.Agents) == 0 {
		err = errors.New("it has no agent")
	}
	if err != nil {
		return bad(err)
	}
	rec["type"] = audit.TypeImport
	return head, m, rec, nil
}

// importRows writes what rootd.db gets of m, with the audit record. Without commit it only tries that, so a row which the tables don't
// take is found before anything else changes.
func (s *server) importRows(m *export.Manifest, rec map[string]any, commit bool) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	for _, a := range m.Agents {
		state, retired := "active", any(nil)
		if !a.Active {
			state, retired = "retired", a.RetiredAt
		}
		_, err := tx.Exec(`INSERT INTO ids(kind, n, name, state, created_at, retired_at) VALUES ('agent', ?, ?, ?, ?, ?)`, a.N, a.Name, state, a.CreatedAt, retired)
		if err == nil && a.Disk > 0 {
			_, err = tx.Exec(`INSERT INTO agent_disk(n, bytes) VALUES (?, ?)`, a.N, a.Disk)
		}
		if err != nil {
			return fmt.Errorf("agent %s: %w", a.Name, err)
		}
	}
	// the other box may still have had to delete a removed agent's facts and messages, and they came along (#1076). It had done that before a
	// later agent got the name, so only the newest of a name counts
	if _, err := tx.Exec(`INSERT INTO agent_cleanup SELECT n, 'gate' FROM ids i WHERE kind='agent' AND state='retired'
		AND n=(SELECT max(n) FROM ids WHERE kind='agent' AND name=i.name)`); err != nil {
		return err
	}
	for _, r := range m.Remotes {
		if _, err := tx.Exec(`INSERT INTO remotes(id, project, owner, remote_url, gh_node_id, visibility, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)`,
			r.ID, r.Project, r.Agent, r.URL, r.NodeID, r.Visibility, s.clock().UnixMilli()); err != nil {
			return fmt.Errorf("remote %s: %w", r.ID, err)
		}
	}
	if err := queueAudit(tx, rec); err != nil || !commit {
		return err
	}
	return tx.Commit()
}

// beginImport makes importDir. While it is there no agent can be added (agentOp), so the box stays one that takes an import. undoImport
// deletes all that stands where m's agents get theirs, so nothing may stand there now.
func (s *server) beginImport(v *openReview, head export.Head, m *export.Manifest, rec map[string]any) error {
	if err := s.lockAgents(v.ctx); err != nil {
		return err
	}
	defer s.agentOpMu.Unlock()
	if s.fenced.Load() {
		return &reviewRefusal{word: "quota_fence"}
	}
	if err := s.importable(); err != nil {
		return err
	}
	if err := s.importRows(m, rec, false); err != nil {
		const constraint = 19 // sqlite.org/rescode.html
		if e := (*sqlite.Error)(nil); errors.As(err, &e) && e.Code()&0xff == constraint {
			return &reviewRefusal{"bad_file", err.Error()}
		}
		return err
	}
	places := []string{filepath.Join(s.cfg.AuditDir, "prior")}
	for _, a := range m.Active() {
		for _, d := range []string{"data/workspaces", "data/agents", export.Git} {
			places = append(places, filepath.Join(s.attachRoot(), d, a.Name))
		}
	}
	for _, p := range places {
		if exists(p) {
			return &reviewRefusal{"not_empty", p + " is there already. agentbox didn't make it: move it away first"}
		}
	}
	for _, d := range []string{"", "parts", "audit", "live"} {
		if err := os.Mkdir(filepath.Join(s.importDir(), d), 0o700); err != nil {
			return err
		}
	}
	return gens.WriteAtomic(filepath.Join(s.importDir(), "manifest"), head.Manifest, 0o600)
}

// receiveImport puts the copies into importDir. A part's bytes go on only once their hash is the one in the manifest, and an audit log has
// to be a whole chain that ends as the manifest says.
func (s *server) receiveImport(v *openReview, m *export.Manifest, in io.Reader) error {
	for _, p := range m.Parts {
		err := s.receivePart(p, in)
		if err == nil {
			err = v.tell(reply{"ok": true, "part": p.Name, "bytes": p.Bytes})
		}
		if err != nil {
			return cmp.Or(context.Cause(v.ctx), err)
		}
	}
	for i, want := range m.Audit {
		var got audit.Chain
		var err error
		got.Seq, got.Hash, err = audit.ReadChain(s.importedLog(i), func(n uint64, _ []byte) error {
			got.Segments = int(n)
			return context.Cause(v.ctx)
		})
		if err == nil && got != want {
			err = fmt.Errorf("it ends with record %d, %s, in segment %d, and the manifest has %d, %s, in segment %d", got.Seq, got.Hash, got.Segments,
				want.Seq, want.Hash, want.Segments)
		}
		if err != nil {
			return cmp.Or[error](context.Cause(v.ctx), &reviewRefusal{"bad_file", fmt.Sprintf("audit log %d: %v", i, err)})
		}
	}
	return nil
}

// importedLog is where the i-th audit log of the manifest is, i from 0, for its place in prior/ (§9).
func (s *server) importedLog(i int) string {
	return filepath.Join(s.importDir(), "audit", strconv.Itoa(i+1))
}

func (s *server) receivePart(p export.Part, in io.Reader) error {
	put := func(w io.Writer) error {
		err := p.Copy(roomy{w, s.imports.space}, in)
		if errors.Is(err, export.ErrOther) {
			return &reviewRefusal{"bad_file", err.Error()}
		}
		return err
	}
	var chain int
	var n uint64
	if _, err := fmt.Sscanf(p.Name, "audit/%d/%d", &chain, &n); err == nil {
		if err := os.MkdirAll(s.importedLog(chain), 0o700); err != nil {
			return err
		}
		f, err := os.OpenFile(filepath.Join(s.importedLog(chain), audit.SegName(n)), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
		if err != nil {
			return err
		}
		return errors.Join(put(f), f.Close())
	}
	if err := os.Mkdir(s.partDir(p.Name), 0o700); err != nil {
		return err
	}
	if err := s.tasks.cfg.Btrfs.Receive(s.partDir(p.Name), put); err != nil {
		return err
	}
	_, err := s.importedCopy(p.Name)
	return err
}

func (s *server) partDir(part string) string {
	return filepath.Join(s.importDir(), "parts", strings.ReplaceAll(part, "/", "-"))
}

// importedCopy is the read-only copy that a btrfs receive made of part.
func (s *server) importedCopy(part string) (string, error) {
	es, err := os.ReadDir(s.partDir(part))
	if err != nil {
		return "", err
	}
	if len(es) != 1 || !es[0].IsDir() {
		return "", &reviewRefusal{"bad_file", part + " is not one subvolume"}
	}
	return filepath.Join(s.partDir(part), es[0].Name()), nil
}

// roomy writes only what leaves the file system its reserve (§3.2): no qgroup limits what an import receives.
type roomy struct {
	io.Writer
	space func() (size, free uint64, err error)
}

func (r roomy) Write(b []byte) (int, error) {
	if r.space != nil {
		size, free, err := r.space()
		if err != nil {
			return 0, err
		}
		if free < quota.Reserve(size)+uint64(len(b)) {
			return 0, &reviewRefusal{"no_room", fmt.Sprintf("%d MB are free, and the box keeps %d MB of them for itself", free/1e6, quota.Reserve(size)/1e6)}
		}
	}
	return r.Writer.Write(b)
}

// Receive runs btrfs receive in a unit of its own. As root it follows every path and every link that the stream names, so of rootd's
// files the unit has only dir.
func (btrfsCmd) Receive(dir string, send func(io.Writer) error) error {
	args := []string{"--quiet", "--wait", "--pipe", "--collect", "--service-type=exec", "--unit=" + receiveUnit, "--setenv=LC_ALL=C"}
	for _, p := range []string{"ProtectSystem=strict", "TemporaryFileSystem=" + quota.Agentbox, "BindPaths=" + dir, "ProtectHome=yes", "PrivateTmp=disconnected",
		"PrivateNetwork=yes", "NoNewPrivileges=yes",
		"CapabilityBoundingSet=CAP_SYS_ADMIN CAP_CHOWN CAP_DAC_OVERRIDE CAP_DAC_READ_SEARCH CAP_FOWNER CAP_FSETID CAP_MKNOD CAP_SETFCAP"} {
		args = append(args, "-p", p)
	}
	cmd, errs := exec.Command("systemd-run", append(args, "btrfs", "receive", "-q", dir)...), &capped{max: 4096}
	cmd.Stderr = errs
	in, err := cmd.StdinPipe()
	if err == nil {
		err = cmd.Start()
	}
	if err != nil {
		return err
	}
	sent := send(in)
	in.Close() // which ends the unit too, whatever it has read
	if err = cmd.Wait(); err != nil {
		err = fmt.Errorf("btrfs receive %s: %v: %s", dir, err, bytes.TrimSpace(errs.b))
	}
	if err != nil && errors.Is(sent, syscall.EPIPE) { // it ended first, and says why
		return err
	}
	return cmp.Or(sent, err)
}

// restoreImport makes the box's state of the copies. All that can be wrong with the file is known by now, so a client that goes no longer
// ends it.
func (s *server) restoreImport(v *openReview, m *export.Manifest, rec map[string]any) (reply, error) {
	for _, d := range lent {
		if err := s.lend(d.part, d.as, d.qgroup); err != nil {
			return nil, fmt.Errorf("%s: %w", d.part, err)
		}
	}
	repos, err := s.importedRepos(m)
	if err != nil {
		return nil, err
	}
	for _, r := range repos {
		if s.stopping.Load() {
			return nil, errStopping
		}
		rep, err := s.gitOK(r.request(false), repoWait)
		if err != nil {
			return nil, fmt.Errorf("the repo %s/%s: %w", r.agent, r.project, err)
		}
		if v.tell(reply{"ok": true, "repo": r.agent + "/" + r.project, "branches": rep["branches"]}) != nil {
			v.end(errHungUp) // so the next message doesn't wait for it
		}
	}
	for _, a := range m.Active() {
		if s.stopping.Load() {
			return nil, errStopping
		}
		if err := s.importWorkspace(a); err != nil {
			return nil, fmt.Errorf("the workspace of %s: %w", a.Name, err)
		}
	}
	got, err := s.gateImport(false)
	if err != nil {
		return nil, err
	}
	if err := s.imports.keep(filepath.Join(s.importDir(), "audit")); err != nil {
		return nil, fmt.Errorf("the audit logs: %w", err)
	}
	if err := s.tasks.cfg.Btrfs.Sync(s.attachRoot()); err != nil { // a power cut must not leave the rows without what they are of
		return nil, err
	}
	if err := s.importRows(m, rec, true); err != nil {
		return nil, err
	}
	select { // or cleanupLoop could take a day until it asks. Not in finishImport: that can run every 10 s, and each word starts the minute again
	case s.removed <- struct{}{}:
	default:
	}
	log.Printf("box.import: %d agents and %d repos of the box as it was at %s, manifest %s, signed by %s", len(m.Active()), len(repos),
		time.UnixMilli(m.At).UTC().Format(time.RFC3339), rec["manifest"], rec["signer"])
	return reply{"ok": true, "agents": len(m.Active()), "repos": len(repos), "tasks": got["tasks"], "messages": got["messages"], "facts": got["facts"]}, nil
}

// lend gives the service that owns <root>/<part> a writable copy of that part, as <root>/<part>/<as>.
func (s *server) lend(part, as, qgroup string) error {
	from, err := s.importedCopy(part)
	if err != nil {
		return err
	}
	home, to := filepath.Join(s.attachRoot(), part), filepath.Join(s.importDir(), "live", part)
	if qgroup != "" { // while nothing shares its data: later the kernel would lose count (quota.EnsureAgent)
		if err := s.imports.group(0, 0, from); err != nil {
			return err
		}
	}
	if err := s.writable(from, to, qgroup); err != nil {
		return err
	}
	fi, err := os.Stat(home)
	if err != nil {
		return err
	}
	owner := fi.Sys().(*syscall.Stat_t)
	// a service's number on the other box needn't be the one it has here. Nobody else gets at the tree yet, so no path changes under this
	if err := filepath.WalkDir(to, func(p string, _ fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		return os.Lchown(p, int(owner.Uid), int(owner.Gid))
	}); err != nil {
		return err
	}
	return os.Rename(to, filepath.Join(home, as))
}

// takeBack moves what lend gave the services back to importDir. A service could have put anything in its place, so rootd deletes nothing
// in their directories by a path.
func (s *server) takeBack() error {
	for _, d := range lent {
		err := s.overQuota(func() error {
			return os.Rename(filepath.Join(s.attachRoot(), d.part, d.as), filepath.Join(s.importDir(), "live", d.part))
		})
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
	}
	return nil
}

func (s *server) writable(from, to, qgroup string) error {
	return s.overQuota(func() error { return s.tasks.cfg.Btrfs.Snapshot(from, to, qgroup, false) })
}

// importedRepo is a repo in the copy of git/.
type importedRepo struct{ agent, project string }

func (r importedRepo) request(undo bool) map[string]any {
	return map[string]any{"call": "repo.import", "agent": r.agent, "project": r.project, "undo": undo}
}

// importedRepos are the repos of m's agents. What else the copy has stays out, such as the repos of a removed agent, or a directory that
// agentbox-git takes for no repo.
func (s *server) importedRepos(m *export.Manifest) (repos []importedRepo, err error) {
	from, err := s.importedCopy(export.Git)
	if err != nil {
		return nil, err
	}
	for _, a := range m.Active() {
		es, err := os.ReadDir(filepath.Join(from, a.Name))
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			return nil, err
		}
		for _, e := range es {
			if p, ok := strings.CutSuffix(e.Name(), ".git"); ok && git.Exists(from, a.Name, p) {
				repos = append(repos, importedRepo{a.Name, p})
			}
		}
	}
	return repos, nil
}

// importWorkspace makes a's stores, with the copy as its workspace, which is tainted before any task can read it.
func (s *server) importWorkspace(a export.Agent) error {
	from, err := s.importedCopy(export.Workspace(a.Name))
	if err != nil {
		return err
	}
	to := attach.AgentPaths(s.attachRoot(), a.Name, "").Workspace
	if err := errors.Join(s.imports.group(a.N, a.Disk, from), os.MkdirAll(filepath.Dir(to), 0o755)); err != nil {
		return err
	}
	if err := s.writable(from, to, quota.AgentQgroup(a.N)); err != nil {
		return err
	}
	ag := agentOf(a)
	if err := s.store(ag, a.Disk); err != nil { // on a smaller disk than the other box had, the workspace can be over the limit
		return err
	}
	return s.audit(map[string]any{"type": "TAINT", "subject": accounts.WorkspaceSubject(a.Name, ag.UID()), "source": "import"})
}

func agentOf(a export.Agent) accounts.Agent {
	return accounts.Agent{N: a.N, Name: a.Name, Active: a.Active, Disk: a.Disk}
}

// gateImport has agentboxd take the other box's tasks, messages and facts, or with undo give them back.
func (s *server) gateImport(undo bool) (map[string]any, error) {
	rep, err := s.tasks.cfg.Svc("gate", map[string]any{"call": opImport, "undo": undo})
	if err == nil && rep["ok"] != true {
		err = fmt.Errorf("%v", rep["error"])
	}
	if err != nil {
		return nil, fmt.Errorf("agentboxd: %w", err)
	}
	return rep, nil
}

// settleImport ends what an import left in importDir. If its rows are there, the import counts, and only the last steps are to do. If not,
// all that it had restored goes. Every step can run again. The caller has s.exporting.
func (s *server) settleImport() error {
	if !exists(s.importDir()) {
		return nil
	}
	m := &export.Manifest{}
	switch b, err := os.ReadFile(filepath.Join(s.importDir(), "manifest")); {
	case errors.Is(err, fs.ErrNotExist): // nothing was restored yet, or all but importDir is settled
	case err != nil:
		return err
	default:
		if m, err = export.Parse(b); err != nil {
			return err
		}
	}
	var agents int
	if err := s.db.QueryRow(`SELECT count(*) FROM ids`).Scan(&agents); err != nil {
		return err
	}
	settle := s.undoImport
	if agents > 0 {
		settle = s.finishImport
	}
	if err := settle(m); err != nil {
		return err
	}
	for _, copies := range []string{"parts/*/*", "live/*"} {
		ps, err := filepath.Glob(filepath.Join(s.importDir(), copies))
		if err != nil {
			return err
		}
		for _, p := range ps {
			if err := s.overQuota(func() error { return s.tasks.cfg.Btrfs.Delete(p) }); err != nil {
				return err
			}
		}
	}
	return os.RemoveAll(s.importDir())
}

// finishImport does what is left once the rows are there: the old logs become immutable, and the agents get their users.
func (s *server) finishImport(m *export.Manifest) error {
	if err := cmp.Or(s.takeBack(), s.imports.seal()); err != nil {
		return err
	}
	s.agentOpMu.Lock()
	defer s.agentOpMu.Unlock()
	s.agentMu.Lock()
	defer s.agentMu.Unlock()
	if err := s.applyOS(); err != nil {
		return err
	}
	s.refreshShares()
	for _, a := range m.Active() {
		if acct, err := s.tasks.cfg.Accounts.Lookup(a.Name); err == nil && s.tasks.images != nil {
			s.tasks.images.load(acct) // in the background, as agent.add does
		}
	}
	go s.tasks.drainAudit()
	return nil
}

// undoImport takes back what an import of m had restored. No agent can be added until that worked: one with the number of an agent of m
// would get what is still there of it.
func (s *server) undoImport(m *export.Manifest) error {
	if _, err := s.systemctl("stop", receiveUnit); err != nil && !strings.Contains(err.Error(), "not loaded") { // an earlier rootd's
		return err
	}
	if exists(filepath.Join(s.attachRoot(), export.Git, git.ImportName)) {
		repos, err := s.importedRepos(m)
		if err != nil {
			return err
		}
		for _, r := range repos {
			if _, err := s.gitOK(r.request(true), repoWait); err != nil {
				return fmt.Errorf("the repo %s/%s: %w", r.agent, r.project, err)
			}
		}
	}
	if exists(filepath.Join(s.attachRoot(), export.Memory, bus.ImportDir)) { // which agentboxd got last
		if _, err := s.gateImport(true); err != nil {
			return err
		}
	}
	if err := s.takeBack(); err != nil {
		return err
	}
	for _, a := range m.Active() {
		if err := s.imports.unstore(agentOf(a)); err != nil {
			return fmt.Errorf("the stores of %s: %w", a.Name, err)
		}
	}
	if err := os.Rename(filepath.Join(s.cfg.AuditDir, "prior"), filepath.Join(s.importDir(), "audit")); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return nil
}

// settleLoop settles what an earlier rootd left of an import, and one whose end failed.
func (s *server) settleLoop(ctx context.Context) {
	t := time.NewTicker(importAgain)
	defer t.Stop()
	for told := ""; ; {
		if exists(s.importDir()) && s.exporting.CompareAndSwap(nil, &boxExport{}) {
			err := s.settleImport()
			s.exporting.Store(nil)
			switch {
			case err == nil:
				log.Printf("box.import: what an earlier one left is settled")
				told = ""
			case err.Error() != told:
				told = err.Error()
				log.Printf("box.import: what an earlier one left: %s; rootd tries again every %v", escaped(masked(told)), importAgain)
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}
