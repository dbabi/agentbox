package rootd

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"agentbox/internal/approval"
	"agentbox/internal/audit"
	"agentbox/internal/export"
	"agentbox/internal/rootd/accounts"
	"agentbox/internal/secrets"
	"agentbox/internal/sshsig/sshsigtest"
)

// anExport is an export that a test can change before it is a file.
type anExport struct {
	m     export.Manifest
	p     approval.P
	parts [][]byte
}

// exported is the export of an exportRig's box, as rootd wrote it.
func exported(t *testing.T) *anExport {
	t.Helper()
	r := newExportRig(t)
	r.write(t, "git/claude/lib.git/HEAD", "ref: refs/heads/main\n")
	r.write(t, "git/codex/app.git/HEAD", "ref: refs/heads/main\n")
	r.write(t, "git/gone/old.git/HEAD", "ref: refs/heads/main\n")
	r.write(t, "git/claude/notes", "")
	r.write(t, "git/claude/file.git", "")
	r.write(t, "git/claude/hollow.git/objects/x", "") // agentbox-git takes it for no repo
	r.write(t, "git/claude/Odd Name.git/HEAD", "ref: refs/heads/main\n")
	v, id, _ := r.waits(t)
	ran := r.goes(t, v, id)
	file, last := v.file()
	if rep := <-ran; rep["state"] != "executed" {
		t.Fatalf("the export: %v, %s", rep, last)
	}
	in, err := export.Open(bytes.NewReader(file), []byte(exportKey().priv))
	must(t, err)
	_, p, m, err := export.Read(in)
	must(t, err)
	x := &anExport{m: *m, p: *p}
	for _, part := range m.Parts {
		var b bytes.Buffer
		must(t, part.Copy(&b, in))
		x.parts = append(x.parts, b.Bytes())
	}
	return x
}

// file is x with k's signature, as its box would have written it: the hashes are those of the parts.
func (x *anExport) file(t *testing.T, k ssh.Signer) []byte {
	t.Helper()
	for i, b := range x.parts {
		var err error
		x.m.Parts[i], err = export.Measure(x.m.Parts[i].Name, bytes.NewReader(b))
		must(t, err)
	}
	manifest, err := json.Marshal(x.m)
	must(t, err)
	x.p.Bound["manifest"] = export.Head{Manifest: manifest}.Digest()
	p, err := x.p.Canonical()
	must(t, err)
	msg, err := approval.Message(approval.HashHex(p))
	must(t, err)
	sig, err := sshsigtest.Sign(k, approval.Namespace, msg)
	must(t, err)
	var b bytes.Buffer
	must(t, export.WriteHead(&b, export.Head{P: p, Sig: []byte(sig), Manifest: manifest}))
	return append(b.Bytes(), bytes.Join(x.parts, nil)...)
}

// bareRig is a box after its install: an undoRig's rootd that never had an agent. steps are what an import has done, each with the
// number of agents that rootd.db had then, and at can fail each. The services do something for their part, if they find the copies where
// they look for them, and that is there also when their step fails.
type bareRig struct {
	*undoRig
	copies    groupedBtrfs
	root, log string
	steps     []string
	at        func(step string) error
}

func newBareRig(t *testing.T) *bareRig {
	t.Helper()
	r := &bareRig{undoRig: newUndoRig(t)}
	r.root, r.log = r.s.cfg.AttachRoot, r.gitRig.dir
	r.s.cfg.AuditDir = r.log
	for _, q := range []string{`DROP TRIGGER ids_never_deleted`, `DELETE FROM ids`, `DELETE FROM remotes`, `DELETE FROM task_registry`, `DELETE FROM audit_outbox`, accounts.Schema} {
		_, err := r.s.db.Exec(q)
		must(t, err)
	}
	must(t, os.RemoveAll(filepath.Join(r.root, "data")))
	for _, d := range []string{"git", "state", "memory"} {
		must(t, os.Mkdir(filepath.Join(r.root, d), 0o700))
	}
	r.fb.fail = r.step
	r.copies = groupedBtrfs{r.fb, map[string]string{}}
	r.s.tasks.cfg.Btrfs = r.copies
	r.s.tasks.cfg.Accounts = idsAccounts{r.s.db}
	r.s.tasks.cfg.SecretScan = func(Account, []byte, []string) ([]secrets.Hit, int, error) { return nil, 0, nil }
	files := &audit.Files{Dir: r.log, UID: os.Getuid(), GID: os.Getgid()}
	r.s.imports = importSteps{
		keep: func(from string) error { return errors.Join(r.step("keep the logs"), files.Keep(from)) },
		seal: func() error {
			_, err := os.Stat(filepath.Join(r.log, "prior"))
			return errors.Join(r.step("seal the logs"), err)
		},
		group: func(n int, disk uint64, p string) error {
			return r.step(fmt.Sprintf("group %d %d %s", n, disk, filepath.Base(filepath.Dir(p))))
		},
		unstore: func(a accounts.Agent) error {
			return errors.Join(r.step("unstore "+a.Name), os.RemoveAll(filepath.Join(r.root, "data/workspaces", a.Name)), os.RemoveAll(filepath.Join(r.root, "data/agents", a.Name)))
		},
	}
	r.s.store = func(a accounts.Agent, disk uint64) error {
		if err := r.step(fmt.Sprintf("store %s#%d %d", a.Name, a.N, disk)); err != nil {
			return err
		}
		return os.MkdirAll(filepath.Join(r.root, "data/agents", a.Name), 0o700)
	}
	r.s.applyOS = func() error { return r.step("accounts") }
	r.s.cfg.Systemctl = func(args ...string) ([]byte, error) {
		if err := r.step("systemctl " + strings.Join(args, " ")); err != nil {
			return nil, err
		}
		return nil, errors.New("Failed to stop " + args[1] + ": Unit " + args[1] + " not loaded.")
	}
	r.s.git = func(m map[string]any, _ time.Duration) (map[string]any, error) {
		name := fmt.Sprintf("%v/%v", m["agent"], m["project"])
		repo := filepath.Join(r.root, "git", name+".git")
		_, err := os.Stat(filepath.Join(r.root, "git/.import", name+".git/HEAD"))
		if m["undo"] == true {
			os.Remove(repo)
			os.Remove(filepath.Dir(repo))
		} else {
			err = errors.Join(err, os.MkdirAll(repo, 0o700))
		}
		if err := errors.Join(r.step(fmt.Sprintf("%v %s %v", m["call"], name, m["undo"])), err); err != nil {
			return map[string]any{"ok": false, "error": err.Error()}, nil
		}
		return map[string]any{"ok": true, "branches": 2}, nil
	}
	r.s.tasks.cfg.Svc = func(svc string, m map[string]any) (map[string]any, error) {
		_, serr := os.Stat(filepath.Join(r.root, "state/.import/state.db"))
		_, merr := os.Stat(filepath.Join(r.root, "memory/.import/memory.db"))
		for _, p := range []string{"state/rows", "memory/rows"} {
			if m["undo"] == true {
				serr, merr = nil, nil // one of them can be missing
				os.Remove(filepath.Join(r.root, p))
			} else {
				serr = errors.Join(serr, os.WriteFile(filepath.Join(r.root, p), nil, 0o600))
			}
		}
		if err := errors.Join(r.step(fmt.Sprintf("%s %v %v, workspaces tainted %v", svc, m["call"], m["undo"], r.tainted(t))), serr, merr); err != nil {
			return map[string]any{"ok": false, "error": err.Error()}, nil
		}
		return map[string]any{"ok": true, "tasks": 1, "messages": 2, "facts": 3}, nil
	}
	return r
}

func (r *bareRig) step(name string) error {
	var agents int
	if err := r.s.db.QueryRow(`SELECT count(*) FROM ids`).Scan(&agents); err != nil {
		return err
	}
	r.steps = append(r.steps, fmt.Sprintf("%d: %s", agents, name))
	if r.at != nil {
		return r.at(name)
	}
	return nil
}

// tainted are the workspaces of the export's agents that auditd has as tainted.
func (r *bareRig) tainted(t *testing.T) (out []string) {
	t.Helper()
	for _, ws := range []string{"claude#1", "codex#3"} {
		if rep, err := r.s.tasks.wsTaint("", "workspace:"+ws); err != nil {
			t.Fatal(err)
		} else if rep.Tainted {
			out = append(out, ws)
		}
	}
	return out
}

// start sends file to a box.import, the first bytes with the request.
func (r *bareRig) start(t *testing.T, file []byte) *reviewer {
	t.Helper()
	first := min(100, len(file))
	v := keepsConn(t, peer{uid: uint32(os.Getuid())}, func(c net.Conn, p peer) { r.s.importBox(c, p, request{Op: opImport}, file[:first]) })
	go func() {
		v.c.Write(file[first:])
		v.c.CloseWrite()
	}()
	return v
}

// ends is the last line of an import of file, with the lines before it.
func (r *bareRig) ends(t *testing.T, file []byte) (last string, lines []string) {
	t.Helper()
	v := r.start(t, file)
	for {
		m := v.next()
		if !strings.Contains(m.raw, `"part"`) && !strings.Contains(m.raw, `"repo"`) {
			<-v.ended
			return m.raw, lines
		}
		lines = append(lines, m.raw)
	}
}

// box is all that an import changes, but for auditd's taints: the rows, the audit logs of earlier boxes, and what is below the root.
func (r *bareRig) box(t *testing.T) string {
	t.Helper()
	var out strings.Builder
	for _, q := range []string{`SELECT 'agent '||n||' '||name||' '||state||' '||created_at||' '||coalesce(retired_at,'')||' '||coalesce((SELECT bytes FROM agent_disk d WHERE d.n=ids.n),'') FROM ids ORDER BY n`,
		`SELECT 'remote '||id||' '||project||' '||owner||' '||remote_url||' '||gh_node_id||' '||visibility FROM remotes ORDER BY id`,
		`SELECT 'cleanup '||n||' '||svc FROM agent_cleanup ORDER BY n, svc`} {
		rows, err := r.s.column(q)
		must(t, err)
		for _, row := range rows {
			fmt.Fprintln(&out, row)
		}
	}
	for _, dir := range []string{r.root, filepath.Join(r.log, "prior")} {
		filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
			if err != nil {
				return nil // it isn't there
			}
			rel, _ := filepath.Rel(filepath.Dir(dir), p)
			if _, rel, _ = strings.Cut(rel, "/"); dir != r.root {
				rel = "prior/" + rel
			}
			switch {
			case slices.Contains([]string{"data", "data/agents", "data/workspaces"}, rel): // an undo leaves them, empty
			case d.Type().IsRegular():
				b, err := os.ReadFile(p)
				must(t, err)
				fmt.Fprintf(&out, "%s %.40q\n", rel, b)
			default:
				fmt.Fprintf(&out, "%s/\n", rel)
			}
			return nil
		})
	}
	return out.String()
}

const wholeImport = `{"agents":2,"facts":3,"messages":2,"ok":true,"repos":3,"tasks":1}`

// #117: an import gives a box that never had an agent all that the export has. Every copy is there and checked before the first step, and
// the rows come last, so that no agent exists before what is its own does. The services get their copies beside their own files, and the
// workspaces are tainted by the time that agentboxd binds the facts to them. The numbers stay, so the next agent gets a new one. The logs
// of the other box and of the one before it stand beside this box's, whose chain names them, and agentbox audit verify reads them all.
func TestImport(t *testing.T) {
	x, r := exported(t), newBareRig(t)
	last, lines := r.ends(t, x.file(t, r.key))
	if last != wholeImport {
		t.Fatalf("it ends with %s", last)
	}
	var want []string
	for i, p := range x.m.Parts {
		want = append(want, fmt.Sprintf(`{"bytes":%d,"ok":true,"part":"%s"}`, len(x.parts[i]), p.Name))
	}
	for _, repo := range []string{"claude/app", "claude/lib", "codex/app"} {
		want = append(want, `{"branches":2,"ok":true,"repo":"`+repo+`"}`)
	}
	if !slices.Equal(lines, want) {
		t.Errorf("the lines:\n%s\nwant\n%s", strings.Join(lines, "\n"), strings.Join(want, "\n"))
	}
	if want := []string{
		"0: receive workspace-claude", "0: receive workspace-codex", "0: receive git", "0: receive state", "0: receive memory",
		"0: group 0 0 git", "0: snapshot received git ro=false", "0: snapshot received state ro=false", "0: snapshot received memory ro=false",
		"0: repo.import claude/app false", "0: repo.import claude/lib false", "0: repo.import codex/app false",
		"0: group 1 0 workspace-claude", "0: snapshot received claude ro=false", "0: store claude#1 0",
		"0: group 3 5368709120 workspace-codex", "0: snapshot received codex ro=false", "0: store codex#3 5368709120",
		"0: gate box.import false, workspaces tainted [claude#1 codex#3]", "0: keep the logs", "0: sync " + filepath.Base(r.root),
		"3: seal the logs", "3: accounts",
		"3: delete received", "3: delete received", "3: delete received", "3: delete received", "3: delete received", "3: delete git", "3: delete memory", "3: delete state",
	}; !slices.Equal(r.steps, want) {
		t.Errorf("the steps, each with the number of rows:\n%s\nwant\n%s", strings.Join(r.steps, "\n"), strings.Join(want, "\n"))
	}
	// a writable copy counts for whoever owns it. agentboxd's two have a limit each, which their own subvolumes have, and no group
	if got, want := fmt.Sprint(r.copies.got), `map[claude:"1/1" false codex:"1/3" false git:"2/0" false memory:"" false state:"" false]`; got != want {
		t.Errorf("the qgroups of the writable copies: %s", got)
	}
	a, seg := x.m.Agents, func(i int) string { return fmt.Sprintf("%.40q", x.parts[i]) }
	if got, want := r.box(t), fmt.Sprintf(`agent 1 claude active %d  
agent 2 gone retired %d %d 
agent 3 codex active %d  5368709120
remote origin app claude https://github.com/acme/app R_1 private
cleanup 2 gate
/
data/agents/claude/
data/agents/codex/
data/workspaces/claude/
data/workspaces/claude/src/
data/workspaces/claude/src/a.txt "claude's\n"
data/workspaces/codex/
data/workspaces/codex/b.txt "codex's\n"
git/
git/claude/
git/claude/app.git/
git/claude/lib.git/
git/codex/
git/codex/app.git/
memory/
memory/rows ""
state/
state/rows ""
prior//
prior/1/
prior/1/seg-000001.jsonl %s
prior/2/
prior/2/seg-000001.jsonl %s
`, a[0].CreatedAt, a[1].CreatedAt, a[1].RetiredAt, a[2].CreatedAt, seg(5), seg(6)); got != want {
		t.Errorf("the box:\n%s\nwant\n%s", got, want)
	}
	r.s.tasks.drainAudit() // or it waits for the one that the import began
	if _, prior, err := audit.VerifyBox(r.log, false); err != nil || len(prior) != 2 || prior[0].Chain != x.m.Audit[0] || prior[1].Chain != x.m.Audit[1] {
		t.Errorf("agentbox audit verify: %v, %+v", err, prior)
	}
	var rec audit.Import
	for _, l := range strings.Split(r.chain(), "\n") {
		var line struct {
			Type string
			Body audit.Import
		}
		if json.Unmarshal([]byte(l), &line); line.Type == audit.TypeImport {
			rec = line.Body
		}
	}
	rec.Chains = nil // which VerifyBox has compared
	if got, want := fmt.Sprintf("%+v", rec), fmt.Sprintf("{Manifest:%v Release:0.6.0 At:%d Signer:boxadmin:ssh Agents:[claude#1 codex#3] Chains:[]}", x.p.Bound["manifest"], x.m.At); got != want {
		t.Errorf("the record: %s\nwant %s", got, want)
	}
	if rep := agentCall(r.s, "agent.add", "claude2"); rep["ok"] != true || rep["agent"].(map[string]any)["n"] != 4 {
		t.Errorf("the next agent: %v", rep)
	}
	if last, _ := r.ends(t, x.file(t, r.key)); !strings.Contains(last, `"reason":"not_empty"`) {
		t.Errorf("a second import: %s", last)
	}
}

// #1076: the other box may not have cleaned up yet after an agent that it had removed. What is left of that agent comes along with the facts
// and the messages, so this box asks agentboxd to delete it, until it has. It asks nothing about a removed agent whose name a later one got:
// the other box cleaned up before it added that one, and agentboxd would delete what others have sent to the name since.
func TestImportRemoved(t *testing.T) {
	x, r := exported(t), newBareRig(t)
	x.m.Agents[1].Name = "codex" // and codex#3 has the name now
	x.m.Agents = append(x.m.Agents, export.Agent{N: 4, Name: "gone", CreatedAt: 4, RetiredAt: 5}, export.Agent{N: 5, Name: "gone", CreatedAt: 6, RetiredAt: 7})
	r.s.removed = make(chan struct{}, 1)
	if last, _ := r.ends(t, x.file(t, r.key)); last != wholeImport {
		t.Fatalf("it ends with %s", last)
	}
	select {
	case <-r.s.removed:
	default:
		t.Error("cleanupLoop doesn't hear of the import, so it can take a day until it asks")
	}
	if err := r.s.finishImport(&x.m); err != nil || len(r.s.removed) != 0 { // as settleLoop does every 10 s while a last step fails
		t.Errorf("the last steps again: %v, and %d more word to cleanupLoop, which starts its minute again for each", err, len(r.s.removed))
	}
	var calls []string
	ask := func(svc string, m map[string]any) (map[string]any, error) {
		calls = append(calls, fmt.Sprintf("%s %v %v#%v", svc, m["call"], m["agent"], m["n"]))
		return map[string]any{"ok": len(calls) > 1}, nil // the first one fails
	}
	r.s.tasks.cfg.Svc = ask
	r.s.git = func(m map[string]any, _ time.Duration) (map[string]any, error) { return ask("git", m) }
	for round, want := range [][]string{{"gone#5"}, {"gone#5"}, nil, nil} {
		if round > 0 {
			r.s.cleanupAgain()
		}
		if got := r.s.cleanupStatus(); !slices.Equal(slices.Collect(maps.Keys(got)), want) {
			t.Errorf("after %d rounds agentbox status has %v, want %q", round, got, want)
		}
	}
	if want := []string{"gate agent.retire gone#5", "gate agent.retire gone#5"}; !slices.Equal(calls, want) {
		t.Errorf("rootd asks %q, want %q", calls, want)
	}
}

// #117: whatever is wrong with the file is found before the box has anything of it, and rootd says what. No service hears of such an
// import, and auditd neither.
func TestImportRefuses(t *testing.T) {
	x, r := exported(t), newBareRig(t)
	other := newBareRig(t).key
	before, chain := r.box(t), r.chain()
	for _, c := range []struct {
		name   string
		change func(x *anExport)
		file   func(b []byte) []byte
		box    func(r *bareRig) (undo func())
		want   string
	}{
		{name: "another approver", file: func([]byte) []byte { return x.file(t, other) }, want: `"reason":"bad_signature"`},
		{name: "a manifest that nobody signed", file: func(b []byte) []byte {
			return bytes.Replace(b, []byte(`"disk":5368709120`), []byte(`"disk":5368709121`), 1)
		}, want: "isn't of this manifest"},
		{name: "a newer release", change: func(x *anExport) { x.m.Release = "0.6.1" }, want: `"reason":"newer_release"`},
		{name: "a changed byte", file: func(b []byte) []byte { return bytes.Replace(b, []byte("codex's"), []byte("codex'z"), 1) }, want: "aren't the ones|are not the ones"},
		{name: "a cut file", file: func(b []byte) []byte { return b[:len(b)-1] }, want: "it ends too early"},
		{name: "a cut head", file: func(b []byte) []byte { return b[:200] }, want: "it ends too early"},
		{name: "no file", file: func(b []byte) []byte { return nil }, want: `"reason":"bad_file"`},
		{name: "a log with a changed record", change: func(x *anExport) { x.parts[5] = bytes.Replace(x.parts[5], []byte("task:none"), []byte("task:some"), 1) }, want: "audit log 0"},
		{name: "a log without its end", change: func(x *anExport) { x.m.Audit[1].Seq++ }, want: "audit log 1: it ends with record"},
		{name: "a name that no agent can have", change: func(x *anExport) { x.m.Agents[1].Name = "app-1" }, want: "no agent can have the name"},
		{name: "a name that is a path", change: func(x *anExport) { x.m.Agents[1].Name = "../gone" }, want: "no agent can have the name"},
		{name: "a number that no agent can have", change: func(x *anExport) { x.m.Agents[2].N = 1000 }, want: "IMPORT is"},
		{name: "a limit that no agent can have", change: func(x *anExport) { x.m.Agents[2].Disk = 1 }, want: "or the limit 1"},
		{name: "a remote elsewhere", change: func(x *anExport) { x.m.Remotes[0].URL = "https://example.com/acme/app" }, want: "no remote can be"},
		{name: "a remote's address that isn't written as agentbox does", change: func(x *anExport) { x.m.Remotes[0].URL += ".git" }, want: "no remote can be"},
		{name: "a remote with an odd project", change: func(x *anExport) { x.m.Remotes[0].Project = "../app" }, want: "no remote can be"},
		{name: "a remote with an odd id", change: func(x *anExport) { x.m.Remotes[0].ID = "-o" }, want: "no remote can be"},
		{name: "a remote that rootd.db doesn't take", change: func(x *anExport) { x.m.Remotes[0].Visibility = "secret" }, want: `(275)","ok":false,"reason":"bad_file"}`},
		{name: "a release that no record can have", change: func(x *anExport) { x.m.Release = "a b" }, want: "IMPORT is"},
		{name: "no agent", change: func(x *anExport) { x.m.Agents, x.m.Remotes, x.m.Parts, x.parts = nil, nil, x.m.Parts[2:], x.parts[2:] }, want: "it has no agent"},
		{name: "no room", box: func(r *bareRig) func() {
			r.s.imports.space = func() (uint64, uint64, error) { return 100 << 30, 10<<30 + uint64(len(x.parts[0])) - 1, nil }
			return func() { r.s.imports.space = nil }
		}, want: `"reason":"no_room"`},
		{name: "a rootd.db that fails", box: func(r *bareRig) func() {
			exec := func(q string) {
				_, err := r.s.db.Exec(q)
				must(t, err)
			}
			exec(`ALTER TABLE audit_outbox RENAME TO away`)
			return func() { exec(`ALTER TABLE away RENAME TO audit_outbox`) }
		}, want: `no such table: audit_outbox (1)","ok":false}`},
		{name: "two subvolumes for one", box: func(r *bareRig) func() {
			r.at = func(step string) error {
				if step == "receive git" {
					return os.Mkdir(filepath.Join(r.s.partDir("git"), "more"), 0o700)
				}
				return nil
			}
			return func() { r.at = nil }
		}, want: "git is not one subvolume"},
		{name: "a fence", box: func(r *bareRig) func() { r.s.fenced.Store(true); return func() { r.s.fenced.Store(false) } }, want: `"reason":"quota_fence"`},
		{name: "an export that runs", box: func(r *bareRig) func() {
			r.s.exporting.Store(&boxExport{})
			return func() { r.s.exporting.Store(nil) }
		}, want: `"reason":"busy"`},
	} {
		t.Run(c.name, func(t *testing.T) {
			y := anExport{m: x.m, p: x.p, parts: slices.Clone(x.parts)}
			y.m.Agents, y.m.Remotes, y.m.Audit, y.m.Parts = slices.Clone(x.m.Agents), slices.Clone(x.m.Remotes), slices.Clone(x.m.Audit), slices.Clone(x.m.Parts)
			if c.change != nil {
				c.change(&y)
			}
			b := y.file(t, r.key)
			if c.file != nil {
				b = c.file(b)
			}
			if c.box != nil {
				defer c.box(r)()
			}
			r.steps = nil
			last, _ := r.ends(t, b)
			if !slices.ContainsFunc(strings.Split(c.want, "|"), func(w string) bool { return strings.Contains(last, w) }) || !strings.HasSuffix(last, `"ok":false}`) && !strings.Contains(last, `"ok":false,`) {
				t.Errorf("rootd says %s, want %s", last, c.want)
			}
			if got := r.box(t); got != before {
				t.Errorf("the box:\n%s\nbefore\n%s", got, before)
			}
			for _, s := range r.steps {
				if _, step, _ := strings.Cut(s, ": "); !slices.Contains([]string{"receive", "delete", "unstore", "systemctl"}, strings.Fields(step)[0]) {
					t.Errorf("a step: %s", s)
				}
			}
		})
	}
	if r.chain() != chain {
		t.Error("auditd has new records")
	}
	r.steps = nil
	if last, _ := r.ends(t, x.file(t, r.key)); last != wholeImport {
		t.Errorf("the file as it was: %s", last)
	}
}

// #117: an import takes nothing that it didn't make itself, since its undo would delete that: not an agent that came while the client had
// sent nothing yet, and no directory that stands where one of its agents gets its own.
func TestImportTakesNothing(t *testing.T) {
	x, r := exported(t), newBareRig(t)
	file := x.file(t, r.key)
	for _, d := range []string{"data/workspaces/claude", "data/agents/codex", "git/claude"} {
		p := filepath.Join(r.root, d, "mine")
		must(t, os.MkdirAll(p, 0o700))
		if last, _ := r.ends(t, file); !strings.Contains(last, `"reason":"not_empty"`) || !strings.Contains(last, d+" is there already") || !exists(p) {
			t.Errorf("%s: rootd says %s, and it is there: %v", d, last, exists(p))
		}
		must(t, os.RemoveAll(filepath.Join(r.root, d)))
	}
	prior := filepath.Join(r.log, "prior")
	must(t, os.Mkdir(prior, 0o700))
	if last, _ := r.ends(t, file); !strings.Contains(last, "prior is there already") || !exists(prior) {
		t.Errorf("the logs of an earlier box: rootd says %s", last)
	}
	must(t, os.Remove(prior))

	r.s.agentOpMu.Lock() // as while an agent is added: an import waits for that, unless its client goes
	v := r.start(t, file)
	time.Sleep(50 * time.Millisecond) // it has read the manifest
	close(v.gone)
	select {
	case <-v.ended:
	case <-time.After(10 * time.Second):
		t.Error("the client has gone, and its import still waits")
	}
	r.s.agentOpMu.Unlock()
	if <-v.ended; exists(r.s.importDir()) {
		t.Error("an import whose client went before it began has begun")
	}

	v = keepsConn(t, peer{uid: uint32(os.Getuid())}, func(c net.Conn, p peer) { r.s.importBox(c, p, request{Op: opImport}, nil) })
	waitFor(t, func() bool { return r.s.exporting.Load() != nil })
	time.Sleep(50 * time.Millisecond) // it has looked for agents
	if rep := agentCall(r.s, "agent.add", "late"); rep["ok"] != true {
		t.Fatal(rep)
	}
	before := r.box(t)
	go v.c.Write(file)
	if m := v.next(); !strings.Contains(m.raw, `"reason":"not_empty"`) || r.box(t) != before {
		t.Errorf("an agent came meanwhile: rootd says %s, the box:\n%s", m.raw, r.box(t))
	}
}

// #117: whichever step fails, or whenever rootd dies, the box ends as it was before, or with everything once the rows are there, even if
// each try to settle it fails, one step later than the one before. An import after that works. Until the box is settled no agent can be
// added.
func TestImportSettles(t *testing.T) {
	x := exported(t)
	whole := newBareRig(t)
	if last, _ := whole.ends(t, x.file(t, whole.key)); last != wholeImport {
		t.Fatal(last)
	}
	short(t, &importAgain, time.Millisecond)
	all := whole.box(t)
	for i, s := range whole.steps {
		rows, step, _ := strings.Cut(s, ": ")
		for _, how := range []string{"fails", "dies"} {
			t.Run(fmt.Sprintf("%d %s %s", i, strings.ReplaceAll(step, "#", "-"), how), func(t *testing.T) { // SQLite cuts a file's name at a #
				r := newBareRig(t)
				file, before := x.file(t, r.key), r.box(t)
				tries, passes := 0, i
				r.at = func(string) error {
					if passes > 0 {
						passes--
						return nil
					}
					if tries++; tries == 1 && how == "dies" {
						runtime.Goexit()
					}
					passes = tries - 1
					return errors.New("no luck")
				}
				last, _ := r.ends(t, file)
				if want := map[string]string{"dies": "closed", "fails": "no luck"}[how]; !strings.Contains(last, want) || (rows != "0" && how == "fails") != strings.Contains(last, `"left":`) {
					t.Errorf("rootd says %s", last)
				}
				if rep := agentCall(r.s, "agent.add", "new"); rep["ok"] == true || !strings.Contains(fmt.Sprint(rep["error"]), "import") {
					t.Errorf("an agent before that is settled: %v", rep)
				}
				ctx, stop := context.WithCancel(context.Background())
				ended := make(chan struct{})
				go func() { defer close(ended); r.s.settleLoop(ctx) }()
				settled := eventually(func() bool { return !exists(r.s.importDir()) && r.s.exporting.Load() == nil })
				stop()
				<-ended
				want := before
				if rows != "0" {
					want = all
				}
				if got := r.box(t); !settled || got != want {
					t.Fatalf("settled %v after %d tries, the box:\n%s\nwant\n%s", settled, tries, got, want)
				}
				r.at = nil
				unit := slices.Index(r.steps, "0: systemctl stop agentbox-receive.service")
				if gone := slices.IndexFunc(r.steps, func(s string) bool { return strings.HasPrefix(s, "0: delete") }); (unit < 0) != (rows != "0") || gone >= 0 && gone < unit {
					t.Errorf("the unit of btrfs receive stops at step %d, and the first copy goes at %d", unit, gone)
				}
				if rows == "0" {
					if last, _ := r.ends(t, file); last != wholeImport || r.box(t) != all {
						t.Errorf("the next import: %s, the box:\n%s", last, r.box(t))
					}
				}
			})
		}
	}
}

// #117: what comes in can fill 2/0, and git/ is in it. The import still takes back the copy that it had lent agentbox-git, and is done.
func TestImportFullQuota(t *testing.T) {
	x, r := exported(t), newBareRig(t)
	repos := filepath.Join(r.root, "git")
	r.at = func(step string) error {
		if strings.HasPrefix(step, "sync ") { // the last step before the rows; from now on rootd can change nothing in git/
			return os.Chmod(repos, 0o500)
		}
		return nil
	}
	t.Cleanup(func() { os.Chmod(repos, 0o700) })
	r.s.past = func(step func() error) error {
		was, err := os.Stat(repos)
		must(t, err, os.Chmod(repos, 0o700))
		defer os.Chmod(repos, was.Mode())
		return step()
	}
	if last, _ := r.ends(t, x.file(t, r.key)); last != wholeImport || exists(r.s.importDir()) {
		t.Errorf("it ends with %s, and something is left: %v", last, exists(r.s.importDir()))
	}
}

// #117: an import whose client goes while it still sends leaves nothing. Once rootd has all of it, it needs no client. A rootd that stops
// does no more steps than the one it is at, and the next one settles the import, before it does another one.
func TestImportEnds(t *testing.T) {
	x := exported(t)
	whole := newBareRig(t)
	if last, _ := whole.ends(t, x.file(t, whole.key)); last != wholeImport {
		t.Fatal(last)
	}
	short(t, &importAgain, 20*time.Millisecond)
	for _, c := range []struct {
		at, last string
		stop     bool // rootd stops, and otherwise the client goes
		restored bool
		again    bool // the next rootd gets the same file at once
	}{
		{at: "receive git", last: "closed"},
		{at: "repo.import claude/app false", last: "closed", restored: true},
		{at: "receive git", stop: true, last: "stopping"},
		{at: "repo.import claude/app false", stop: true, last: "stopping", again: true},
		{at: "store claude#1 0", stop: true, last: "stopping"},
		{at: "keep the logs", stop: true, last: `"left":"rootd stops, and does the rest at its next start"`, restored: true},
		{at: "seal the logs", stop: true, last: wholeImport, restored: true},
	} {
		t.Run(fmt.Sprintf("%s, rootd stops %v", strings.ReplaceAll(c.at, "#", "-"), c.stop), func(t *testing.T) {
			r := newBareRig(t)
			want, client := r.box(t), make(chan *reviewer, 1)
			if c.restored || c.again {
				want = whole.box(t)
			}
			r.at = func(step string) error {
				if step != c.at {
					return nil
				}
				v, o := <-client, r.s.exporting.Load().openReview
				if c.stop {
					r.s.stopping.Store(true)
					o.end(errStopping)
				} else {
					close(v.gone)
					v.c.Close()
				}
				<-o.ctx.Done()
				return nil
			}
			v := r.start(t, x.file(t, r.key))
			client <- v
			last := v.next()
			for ; strings.Contains(last.raw, `"part"`) || strings.Contains(last.raw, `"repo"`); last = v.next() {
			}
			<-v.ended
			if !strings.Contains(last.raw, c.last) {
				t.Errorf("rootd says %s", last.raw)
			}
			if left := exists(r.s.importDir()); left != (c.stop && c.last != wholeImport) {
				t.Errorf("there is something to settle: %v", left)
			}
			if c.last == "stopping" && r.steps[len(r.steps)-1] != "0: "+c.at {
				t.Errorf("rootd stops at %s, and goes on: %q", c.at, r.steps)
			}
			r.s.stopping.Store(false)
			r.at = nil
			if c.again {
				if last, _ := r.ends(t, x.file(t, r.key)); last != wholeImport {
					t.Errorf("the next import: %s", last)
				}
			}
			ctx, stop := context.WithCancel(context.Background())
			ended := make(chan struct{})
			go func() { defer close(ended); r.s.settleLoop(ctx) }()
			defer func() { stop(); <-ended }()
			if !eventually(func() bool { return !exists(r.s.importDir()) && r.s.exporting.Load() == nil }) || r.box(t) != want {
				t.Errorf("the box:\n%s\nwant\n%s", r.box(t), want)
			}
		})
	}
}

// #117: a client that sends nothing more, but keeps its connection, holds an import up only for a while.
func TestImportStalls(t *testing.T) {
	x, r := exported(t), newBareRig(t)
	file, before := x.file(t, r.key), r.box(t)
	short(t, &reviewSend, 100*time.Millisecond)
	for _, n := range []int{200, len(file) / 2} { // in what stands before the parts, and in a part
		v := keepsConn(t, peer{uid: uint32(os.Getuid())}, func(c net.Conn, p peer) { r.s.importBox(c, p, request{Op: opImport}, file[:100]) })
		go v.c.Write(file[100:n])
		select {
		case <-v.ended:
		case <-time.After(10 * time.Second):
			t.Fatalf("after %d bytes the import goes on", n)
		}
		if said, err := io.ReadAll(v.in); err != nil || !strings.Contains(string(said), "nothing came for 100ms, so the box has ended the call") {
			t.Errorf("after %d bytes, the client gets %s, %v", n, said, err)
		}
		if got := r.box(t); got != before || r.s.exporting.Load() != nil {
			t.Errorf("after %d bytes, the box:\n%s", n, got)
		}
	}
}
