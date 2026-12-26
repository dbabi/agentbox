package rootd

import (
	"bytes"
	"cmp"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log"
	"os/exec"
	"path"
	"path/filepath"
	"strings"
	"time"

	"agentbox/internal/controlpaths"
	"agentbox/internal/devcontainer"
	"agentbox/internal/gate"
	"agentbox/internal/ops"
	"agentbox/internal/wsfs"
)

// A devcontainer.json as a workbench recipe (ARCHITECTURE.md §4.2, #132). workbench.import copies the file from an agent's
// workspace, has a unit with no network and no workspace read it, and asks for its packages with one human-started
// workbench.add_package. Nothing of it runs then: it is a repo's text. workbench.setup runs its commands, once a human signed
// the packages and they are in the agent's image, as a task that is tainted from its start and may ask for nothing.

// importSchema is each agent's last import, by its N: the file, the script of its commands, "" for none, and the P that
// asks for its packages, "" for none. The next import replaces it.
const importSchema = `CREATE TABLE IF NOT EXISTS workbench_imports(agent_n INTEGER PRIMARY KEY, path TEXT NOT NULL, script TEXT NOT NULL,
  pending TEXT NOT NULL) STRICT;`

// setupTaint is the source that taints a setup's task.
const setupTaint = "workbench.setup"

// parseTimeout bounds the unit that reads a file of 64 KiB, which takes well under a second.
const parseTimeout = 20 * time.Second

// devcontainerArgv is the transient unit that reads a devcontainer.json on its stdin: a sandbox with no capability, no
// network and no workspace.
func devcontainerArgv(root, exe string) []string {
	return sandboxArgv(root, exe, parseTimeout, []string{"CapabilityBoundingSet=", "MemoryMax=256M"}, "devcontainer", "parse")
}

// devcontainerUnit runs that unit on a file, and returns the report it writes, which Check has yet to pass. Its error is
// the unit's own words.
func devcontainerUnit(control string) func([]byte) ([]byte, error) {
	return func(file []byte) ([]byte, error) {
		root := filepath.Join(control, "devcontainer-root")
		exe, err := sandboxRoot(root)
		if err != nil {
			return nil, err
		}
		ctx, cancel := context.WithTimeout(context.Background(), parseTimeout+10*time.Second)
		defer cancel()
		argv := devcontainerArgv(root, exe)
		cmd := exec.CommandContext(ctx, argv[0], argv[1:]...)
		out, errb := &capped{max: devcontainer.MaxBytes}, &capped{max: 1024} // more fails the unit
		cmd.Stdin, cmd.Stdout, cmd.Stderr = bytes.NewReader(file), out, errb
		if err := cmd.Run(); err != nil {
			said := strings.TrimPrefix(string(bytes.TrimSpace(errb.b)), "agentbox: ")
			return nil, errors.New(cmp.Or(escaped(said), "the unit that reads it failed: "+err.Error()))
		}
		return out.b, nil
	}
}

// readDevcontainer is the report on the devcontainer.json at rel in agent a's workspace, and its bytes.
func (s *server) readDevcontainer(a Account, rel string) (r devcontainer.Report, raw []byte, err error) {
	file, err := wsfs.ReadFile(a.Workspace, rel, devcontainer.MaxBytes)
	switch {
	case errors.Is(err, wsfs.ErrTooLarge):
		return r, nil, fmt.Errorf("it is over %d bytes", devcontainer.MaxBytes)
	case errors.Is(err, fs.ErrNotExist):
		return r, nil, errors.New("no such file")
	case err != nil:
		return r, nil, fmt.Errorf("it is no plain file, or a link is on its way: %v", err)
	}
	if raw, err = s.bench.parse(file); err == nil {
		r, err = devcontainer.Check(raw)
	}
	return r, raw, err
}

// benchImported is an agent's last import: its file, its script, its P, and that P's state as every read path shows it:
// executed too for an import that asked for no packages, and "" for no import.
type benchImported struct{ path, script, pending, state string }

// importWaits is an import whose P still waits for a signature: it holds off the agent's next import, and its setup.
type importWaits struct{ benchImported }

func (e *importWaits) Error() string {
	return fmt.Sprintf("the packages of %s wait for an approver's signature: approve or deny %s first", e.path, e.pending)
}

// imported is agent a's last import, or an *importWaits.
func (s *server) imported(q rowQuerier, a Account) (i benchImported, err error) {
	var expires, approved int64
	err = q.QueryRow(`SELECT i.path, i.script, i.pending, coalesce(p.state, iif(i.pending = '', 'executed', 'gone')), coalesce(p.expires_at, 0), coalesce(p.approved_at, 0)
		FROM workbench_imports i LEFT JOIN pending p ON p.id = i.pending WHERE i.agent_n = ?`, benchN(a)).Scan(&i.path, &i.script, &i.pending, &i.state, &expires, &approved)
	if errors.Is(err, sql.ErrNoRows) {
		return i, nil
	}
	if i.state, _ = effState(i.state, "", expires, approved, s.clock().UnixMilli()); err == nil && i.state == "pending" {
		err = &importWaits{i}
	}
	return i, err
}

// importRefused is op's refusal, an import's or a setup's.
func importRefused(op string, err error) reply {
	rep := reply{"ok": false, "error": op + ": " + err.Error()}
	if w := (*importWaits)(nil); errors.As(err, &w) {
		rep["reason"] = "import_pending"
	}
	return rep
}

// benchImport is workbench.import{agent, path} on rootd-admin.sock from user. path is a devcontainer.json in the agent's
// workspace, at one of the places where tools look for one, which are all control paths. The reply has the whole report, and
// the P that an approver signs for its packages: none, if the file names no package that the agent's image lacks. The
// commands are kept for workbench.setup in that P's transaction.
func (s *server) benchImport(r request, user string) reply {
	a, rep := s.benchAgent(r.Op, r.Agent)
	if rep != nil {
		return rep
	}
	project, ok := devcontainer.Project(r.Path)
	if !ok {
		return importRefused(r.Op, errors.New("the path is relative to the agent's workspace, and one of [PROJECT/].devcontainer.json, "+
			"[PROJECT/].devcontainer/devcontainer.json and [PROJECT/].devcontainer/NAME/devcontainer.json"))
	}
	if _, err := s.imported(s.db, a); err != nil {
		return importRefused(r.Op, err)
	}
	report, raw, err := s.readDevcontainer(a, r.Path)
	script := setupScript(project, report.Lifecycle)
	if err == nil && gate.PromptLen(script) > gate.MaxPrompt {
		err = fmt.Errorf("its commands take over %d bytes as one task's script", gate.MaxPrompt)
	}
	if err != nil {
		return importRefused(r.Op, fmt.Errorf("%s: %w", r.Path, err))
	}

	c := &bindCtx{agent: a.Name}
	defer func() { c.ticket.Close() }()
	var b binding
	if len(report.Packages) > 0 {
		pkgs := make([]any, len(report.Packages))
		for i, p := range report.Packages {
			pkgs[i] = p
		}
		c.id = s.pendingID()
		b, rep = benchAdd{}.Bind(s, c, map[string]any{"packages": pkgs})
		if rep != nil && str(rep, "detail") != errNothing.Error() {
			return s.planRefused(a.Name, rep)
		} else if rep != nil {
			c.id = "" // the image has them all, as after an import of the file as it was before
		}
	}
	keep := func(tx *sql.Tx) error {
		_, err := s.imported(tx, a) // again, as another import may have run beside this one
		if err == nil {
			_, err = tx.Exec(`INSERT OR REPLACE INTO workbench_imports(agent_n, path, script, pending) VALUES(?,?,?,?)`, benchN(a), r.Path, script, c.id)
		}
		return err
	}
	rep = reply{"ok": true, "report": json.RawMessage(raw)}
	if c.id != "" {
		o, _ := ops.Lookup(benchOp)
		var st storedP
		st, _, err = s.humanRow(c.id, "ask", "pending", runner{}, c.ticket, o, user, a.Name, b.args, b.bound, nil, 0, keep)
		rep["pending"], rep["h"] = c.id, st.h
	} else if tx, terr := s.db.Begin(); terr != nil {
		err = terr
	} else {
		defer tx.Rollback()
		if err = keep(tx); err == nil {
			err = tx.Commit()
		}
	}
	if err != nil {
		return importRefused(r.Op, err)
	}
	log.Printf("%s: %s of agent %s by human %s: %d packages, %d commands, %d parts refused; an approver signs %q", r.Op, r.Path, a.Name, user,
		len(report.Packages), len(report.Lifecycle), len(report.Refused), c.id)
	return rep
}

// setupScript is steps as one script for a task's sh -s, in project's dir of the workspace: one after another, and the
// first that fails ends it with its status. Each is a process of its own, so none changes the next one, and reads nothing,
// as stdin is the script. All that they print goes to stdout: it is the task's result, whose end agentbox task result shows.
func setupScript(project string, steps []devcontainer.Step) string {
	if len(steps) == 0 {
		return ""
	}
	quote := func(s string) string { return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'" }
	var b strings.Builder
	fmt.Fprintf(&b, "exec 2>&1\ncd -- %s || exit\n", quote(path.Join(controlpaths.Workspace, project)))
	for _, s := range steps {
		fmt.Fprintf(&b, "printf '%%s\\n' %s\n", quote(s.At))
		if s.Sh != "" {
			fmt.Fprintf(&b, "/bin/sh -c -- %s", quote(s.Sh))
		} else {
			b.WriteString(`/bin/sh -c 'exec "$@"' sh`) // a program, never a word of the shell's; dash has no exec --
			for _, a := range s.Argv {
				b.WriteString(" " + quote(a))
			}
		}
		b.WriteString(" </dev/null || exit\n")
	}
	return b.String()
}

// benchSetup is workbench.setup{agent, ackSecrets?} on rootd-admin.sock from user: it starts the task that runs the commands
// of agent's last import, once its packages are in the agent's image. The file is not read again: what runs is what the
// import showed. The task is tainted from its start, by what a repo wrote, and has no asks.
func (s *server) benchSetup(r request, user string) reply {
	a, rep := s.benchAgent(r.Op, r.Agent)
	if rep == nil {
		rep = s.fenceDeny(r.Op)
	}
	if rep != nil {
		return rep
	}
	i, err := s.imported(s.db, a)
	switch {
	case err != nil:
	case i.state == "":
		err = fmt.Errorf("agent %s has no import: run agentbox workbench import first", a.Name)
	case i.state == "approved" || i.state == "executing":
		rep := importRefused(r.Op, fmt.Errorf("the packages of %s are being installed: try again once %s has ended", i.path, i.pending))
		rep["reason"] = "busy"
		return rep
	case i.state != "executed":
		err = fmt.Errorf("the packages of %s were not installed, as %s is %s: import it again", i.path, i.pending, i.state)
	case i.script == "":
		err = fmt.Errorf("%s has no commands", i.path)
	}
	if err != nil {
		return importRefused(r.Op, err)
	}
	if rep = s.rebootPending(); rep == nil { // all three here too, as for task.new
		rep = s.tasks.kernelGate()
	}
	if rep == nil {
		rep = s.tasks.secretGate(a, r.AckSecrets)
	}
	if rep != nil {
		return rep
	}
	req, err := s.tasks.newTaintedRequest(user, a.Name, 0, DefaultDeadline, setupTaint)
	if err != nil {
		return importRefused(r.Op, err)
	}
	return s.dispatch(req, map[string]any{"call": "setup", "human": user, "agent": a.Name, "prompt": i.script})
}
