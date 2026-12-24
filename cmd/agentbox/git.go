package main

import (
	"bytes"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"math"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"agentbox/internal/audit"
	"agentbox/internal/dial"
	"agentbox/internal/git"
	"agentbox/internal/ids"
	"agentbox/internal/ops"
	"agentbox/internal/render"
	"agentbox/internal/sshsig"
)

// cmdGit is agentbox-git.service (ARCHITECTURE.md §2, §6.3): svc-git.sock comes from its .socket unit, the GitHub
// token from its systemd credentials.
func cmdGit(args []string) error {
	fs := flag.NewFlagSet("git", flag.ContinueOnError)
	max := fs.Int64("max-push-bytes", git.MaxPushBytes, "receive.maxInputSize: git's cap on one push")
	api := fs.String("api", "https://"+git.APIHost, "GitHub REST")
	if err := parse(fs, args); err != nil {
		return err
	}
	if err := serviceFilter(); err != nil { // git, its hook and http-backend inherit it
		return err
	}
	ls, err := listenFDs()
	if err != nil {
		return err
	}
	ctl, ok := ls["svc-git"]
	if !ok || len(ls) != 1 {
		return errors.New("git: want exactly the svc-git socket from systemd")
	}
	out, err := exec.Command("git", "--exec-path").Output()
	if err != nil {
		return fmt.Errorf("git --exec-path: %v (is git installed?)", err)
	}
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	deny := &audit.Coalescer{Send: git.Auditor{Sock: git.AuditSock}.Send} // git's own refusals and its task sockets' (§9, #428, #457)
	go deny.Run(context.Background())
	hc := dial.Dialer{Sock: git.ResolveSock}.Client() // pinned dialing (§6.3): rootd's addresses only, no redirect, no cookies
	hc.Timeout = time.Minute                          // one REST call; a push runs under its op's own deadline
	s := &git.Server{Root: git.Root, TaskDir: git.TaskDir, Hooks: git.HooksDir, Backend: filepath.Join(strings.TrimSpace(string(out)), "git-http-backend"),
		MaxPush: *max, AgentIDs: func(a string) (uint32, uint32, error) { return uidOf("ag-" + a) },
		Audit: git.Auditor{Sock: git.AuditSock}, Rootd: git.Rootd{Sock: git.ResolveSock}, Deny: deny.Deny, Revoked: deny.Flush,
		GitHub: &git.GitHub{API: *api, HTTP: hc, Token: git.Token},
		Pusher: git.Pusher{Sock: git.ResolveSock, Helper: "!" + exe + " git-credential", Env: []string{"CREDENTIALS_DIRECTORY=" + os.Getenv("CREDENTIALS_DIRECTORY")}}}
	if _, err := os.Stat(s.Backend); err != nil {
		return fmt.Errorf("git-http-backend: %v", err)
	}
	if err := s.Open(); err != nil {
		return err
	}
	if err := s.Rebind(); err != nil { // before READY=1, as rebindLive
		return fmt.Errorf("task.list_live: %v", err)
	}
	sdNotify("READY=1")
	return s.ServeControl(ctl)
}

// ownGitStore gives git/ (a subvolume quota.Ensure makes, root's at first) to agentbox-git, mode 0700: the service
// alone reads and writes the repos.
func ownGitStore(dir string) error {
	uid, gid, err := uidOf("agentbox-git")
	if err != nil {
		return fmt.Errorf("no agentbox-git user (sysusers.d/agentbox.conf): %v", err)
	}
	if uid > math.MaxInt32 || gid > math.MaxInt32 { // Lchown takes ints, and -1 there means "unchanged"
		return fmt.Errorf("agentbox-git's uid %d or gid %d is out of range", uid, gid)
	}
	if err := os.Lchown(dir, int(uid), int(gid)); err != nil {
		return err
	}
	return os.Chmod(dir, 0o700)
}

// cmdGitHook is `agentbox git-hook pre-receive`, the release's root-owned hook (git-hooks/pre-receive).
func cmdGitHook(args []string) error {
	if len(args) != 1 || args[0] != "pre-receive" {
		return errors.New("git-hook: expected pre-receive")
	}
	os.Exit(git.Hook(os.Stdin, os.Stdout, os.Stderr, os.Getenv, time.Now()))
	return nil
}

// cmdGitCredential is the git credential helper of agentbox-git's own pushes: `agentbox git-credential get`.
func cmdGitCredential(args []string) error {
	if len(args) != 1 {
		return errors.New("git-credential: expected get, store or erase")
	}
	in, err := io.ReadAll(io.LimitReader(os.Stdin, 64<<10))
	if err != nil {
		return err
	}
	var out bytes.Buffer
	if err := git.Credential(args[0], in, &out); err != nil {
		return err
	}
	_, err = os.Stdout.Write(out.Bytes())
	return err
}

// cmdRemote is the admin CLI for the remotes registry (Appendix E), over rootd-admin.sock.
func cmdRemote(args []string) error {
	if len(args) == 0 {
		return errors.New("remote: expected set, list or push-policy")
	}
	fs := flag.NewFlagSet("remote "+args[0], flag.ContinueOnError)
	switch args[0] {
	case "set":
		id := fs.String("id", "", "the remote's id, which the agent names in repo.push and gh.*")
		agent := fs.String("agent", "", "the agent that owns it")
		project := fs.String("project", "", "the agent's local repo that pushes to it (made if missing)")
		url := fs.String("url", "", "https://github.com/<owner>/<repo>")
		if err := parse(fs, args[1:]); err != nil {
			return err
		}
		if *id == "" || *agent == "" || *project == "" || *url == "" {
			return errors.New("remote set: --id, --agent, --project and --url are required")
		}
		return adminCall(map[string]any{"op": "remote.set", "args": map[string]any{"id": *id, "agent": *agent, "project": *project, "url": *url}}, "remote set")
	case "list":
		agent := fs.String("agent", "", "only this agent's remotes")
		if err := parse(fs, args[1:]); err != nil {
			return err
		}
		return adminCall(map[string]any{"op": "remote.list", "agent": *agent}, "remote list")
	case "push-policy":
		// allow makes a P that an approver signs with agentbox approve; off takes effect at once (§5.3)
		id := fs.String("id", "", "the remote's id")
		policy := fs.String("policy", "", "allow (a clean task's push to this private remote asks no one) or off")
		if err := parse(fs, args[1:]); err != nil {
			return err
		}
		if *id == "" || *policy != "allow" && *policy != "off" {
			return errors.New("remote push-policy: --id and --policy allow|off are required")
		}
		return adminCall(map[string]any{"op": "push.policy.set", "args": map[string]any{"remote": *id, "policy": *policy}}, "remote push-policy")
	}
	return fmt.Errorf("remote: unknown subcommand %q", args[0])
}

// cmdPending is the admin CLI for the asks waiting for a human (§5.4), over rootd-admin.sock. An approval is the
// approver's SSH signature over H, on standard input: the box holds no approver key.
func cmdPending(args []string) error {
	if len(args) == 0 {
		return errors.New("pending: expected list, get, approve or deny")
	}
	fs := flag.NewFlagSet("pending "+args[0], flag.ContinueOnError)
	switch args[0] {
	case "list":
		if err := parse(fs, args[1:]); err != nil {
			return err
		}
		return adminCall(map[string]any{"op": "pending.list"}, "pending list")
	case "get", "approve", "deny":
		id := fs.String("id", "", "the pending id (pnd_...)")
		asJSON, strike, all := new(bool), new(string), new(bool)
		switch args[0] {
		case "get":
			fs.BoolVar(asJSON, "json", false, "rootd's reply: its bytes as sent into a pipe, escaped on a terminal")
		case "deny":
			fs.StringVar(strike, "strike", "", "a batch's pages to strike, K,... from 1: each a final no for its op in the task, the others asked again")
			fs.BoolVar(all, "all", false, "strike every page of a batch")
		}
		if err := parse(fs, args[1:]); err != nil {
			return err
		}
		if !ids.Is(ids.Pending, *id) {
			return fmt.Errorf("pending %s: --id must be a pending id, pnd_ and a ULID", args[0])
		}
		switch {
		case args[0] == "get" && *asJSON:
			fi, err := os.Stdout.Stat()
			return pendingJSON(*id, os.Stdout, err == nil && fi.Mode()&os.ModeCharDevice != 0)
		case args[0] == "get":
			return pendingShow(*id, os.Stdout)
		case args[0] == "deny":
			req, err := denyRequest(*id, *strike, *all)
			if err != nil {
				return err
			}
			return adminCall(req, "pending deny")
		}
		sig, err := io.ReadAll(io.LimitReader(os.Stdin, sshsig.MaxArmored+1))
		if err != nil {
			return err
		}
		if len(sig) == 0 || len(sig) > sshsig.MaxArmored {
			return errors.New("pending approve: expected the signature on standard input, at most 1 KiB (ssh-keygen -Y sign's output)")
		}
		// rootd answers at the approval's commit; the op runs after it, and pending get shows how it ended (#350)
		line, err := adminLine(map[string]any{"op": "pending.approve", "id": *id, "sig": string(sig)}, "pending approve")
		fmt.Print(printable(string(line)))
		return err
	}
	return fmt.Errorf("pending: unknown subcommand %q", args[0])
}

// denyRequest is pending deny's line (§5.2 Batches Deny): a single's id alone; a batch's with --strike K,... (its pages,
// from 1, which go as idx values from 0) or --all. rootd refuses a batch's with neither, and a single's with either.
func denyRequest(id, strike string, all bool) (map[string]any, error) {
	req := map[string]any{"op": "pending.deny", "id": id}
	switch {
	case strike != "" && all:
		return nil, errors.New("pending deny: --strike and --all name the batch's pages two ways: give one")
	case all:
		req["all"] = true
	case strike != "":
		var idx []int
		for _, k := range strings.Split(strike, ",") {
			n, err := strconv.Atoi(k)
			if err != nil || n < 1 || strconv.Itoa(n) != k {
				return nil, errors.New("pending deny: --strike takes the batch's page numbers, from 1, with commas between: 2 or 1,3")
			}
			idx = append(idx, n-1)
		}
		req["strike"] = idx
	}
	return req, nil
}

// cmdOp is the admin CLI for an op only a human settles (§5.2 recovery), over rootd-admin.sock: op resolve tells rootd
// whether an indeterminate write took effect, as the human found it on the remote.
func cmdOp(args []string) error {
	if len(args) == 0 || args[0] != "resolve" {
		return errors.New("op: expected resolve")
	}
	fs := flag.NewFlagSet("op resolve", flag.ContinueOnError)
	id := fs.String("id", "", "the indeterminate pending id (pnd_...)")
	outcome := fs.String("outcome", "", "executed or failed: whether the write took effect")
	if err := parse(fs, args[1:]); err != nil {
		return err
	}
	if !ids.Is(ids.Pending, *id) || *outcome != "executed" && *outcome != "failed" {
		return errors.New("op resolve: --id must be a pending id, pnd_ and a ULID, and --outcome executed or failed")
	}
	return adminCall(map[string]any{"op": "op.resolve", "args": map[string]any{"id": *id, "outcome": *outcome}}, "op resolve")
}

// pendingJSON is pending get --json: rootd's reply line as it sent it, into a pipe, where the laptop CLI reads it
// (§5.4 CLI step 1), and through printable() on a terminal (tty), since it holds an agent's text.
func pendingJSON(id string, out io.Writer, tty bool) error {
	line, err := adminLine(map[string]any{"op": "pending.get", "id": id}, "pending get")
	if tty {
		_, werr := io.WriteString(out, printable(string(line)))
		return errors.Join(err, werr)
	}
	_, werr := out.Write(line)
	return errors.Join(err, werr)
}

// cmdApprover is the admin CLI for the approver keys (§5.3 Admin trust), over rootd-admin.sock. An admin's add is a P
// that an approver signs; root's, with sudo, adds at once and alerts.
func cmdApprover(args []string) error {
	if len(args) == 0 {
		return errors.New("approver: expected add, remove or list")
	}
	fs := flag.NewFlagSet("approver "+args[0], flag.ContinueOnError)
	switch args[0] {
	case "add":
		name := fs.String("name", "", "the approver's name: a lowercase letter, then up to 31 lowercase letters, digits or dashes")
		pub := fs.String("pub", "", "the key's line from its .pub file: ssh-ed25519 or sk-ssh-ed25519@openssh.com")
		if err := parse(fs, args[1:]); err != nil {
			return err
		}
		if *name == "" || *pub == "" {
			return errors.New("approver add: --name and --pub are required")
		}
		return adminCall(map[string]any{"op": "approver.add", "args": map[string]any{"name": *name, "sshPub": strings.TrimSuffix(*pub, "\n")}}, "approver add")
	case "remove":
		name := fs.String("name", "", "the approver to remove")
		if err := parse(fs, args[1:]); err != nil {
			return err
		}
		if *name == "" {
			return errors.New("approver remove: --name is required")
		}
		return adminCall(map[string]any{"op": "approver.remove", "args": map[string]any{"name": *name}}, "approver remove")
	case "list":
		if err := parse(fs, args[1:]); err != nil {
			return err
		}
		return adminCall(map[string]any{"op": "approver.list"}, "approver list")
	}
	return fmt.Errorf("approver: unknown subcommand %q", args[0])
}

// pendingShow is pending get on the box (§5.4 CLI rendering): the row's state, then its P through internal/render, an
// ask.batch's as its pages, then H. It refuses a reply whose p doesn't hash to its h or isn't P's RFC 8785 JSON
// (replyOf). A final row keeps no text P hashes (§5.2 Plaintext lifetime), so its P may not render; an open row's must.
func pendingShow(id string, w io.Writer) error {
	line, err := adminLine(map[string]any{"op": "pending.get", "id": id}, "pending get")
	if err != nil {
		fmt.Fprint(w, printable(string(line)))
		return err
	}
	var rep getReply
	if err := decodeLine(line, &rep, true); err != nil {
		return err
	}
	p, bp, ms, err := replyOf(rep)
	if err != nil {
		return err
	}
	q := strconv.QuoteToASCII
	fmt.Fprintf(w, "%s: state %s, reason %s, next %s\n", id, q(rep.State), q(rep.Reason), q(rep.Next))
	var d render.Doc
	if bp != nil {
		d, err = render.Batch(bp, ms) // an ask.batch: one page per member (#358)
	} else {
		o, _ := ops.Lookup(p.Name)
		if d, err = render.Single(o, p, rep.Plaintext, rep.Related); err == nil {
			d.Summary, err = rep.summary() // after the footer: decide's label, untrusted (#31)
		}
	}
	if err == nil {
		rows, cols := 0, 0
		if f, ok := w.(*os.File); ok {
			rows, cols, _ = render.TermSize(f)
		}
		err = render.Pager(w, os.Stdin, d, rows, cols)
	} else if !slices.Contains([]string{"pending", "approved", "executing"}, rep.State) {
		fmt.Fprintf(w, "not shown: the texts it hashed are gone (%v)\n", err) // render's error names a field, never a value
		err = nil
	}
	fmt.Fprintf(w, "H %s\n", q(rep.H))
	return err
}

// cmdPasskey is agentbox passkey (§5.4 Passkey registration). On the box, the admin CLI over rootd-admin.sock:
// register --name N opens a registration window and prints its URL, confirm --reg-id ID [--json] makes the P that the
// passkey's approver signs, list shows every passkey, and revoke --id ID revokes one. confirm with no --reg-id is the
// laptop's (laptopPasskeyConfirm), which runs the box's confirm --json over ssh.
func cmdPasskey(args []string) error {
	if len(args) == 0 {
		return usageError("passkey: expected register, confirm, list or revoke")
	}
	box := func(a string) bool {
		n := strings.TrimLeft(a, "-")
		return strings.HasPrefix(a, "-") && (n == "reg-id" || strings.HasPrefix(n, "reg-id="))
	}
	if args[0] == "confirm" && !slices.ContainsFunc(args[1:], box) {
		return laptopPasskeyConfirm(args[1:])
	}
	fs := flag.NewFlagSet("passkey "+args[0], flag.ContinueOnError)
	switch args[0] {
	case "register":
		name := fs.String("name", "", "the approver whose passkey it is")
		if err := parse(fs, args[1:]); err != nil {
			return err
		}
		if *name == "" {
			return errors.New("passkey register: --name is required")
		}
		return adminCall(map[string]any{"op": "passkey.register", "args": map[string]any{"name": *name}}, "passkey register")
	case "confirm":
		reg := fs.String("reg-id", "", "the registration id (reg_...) that passkey register printed")
		asJSON := fs.Bool("json", false, "rootd's reply: its bytes as sent into a pipe, escaped on a terminal")
		if err := parse(fs, args[1:]); err != nil {
			return err
		}
		if !ids.Is(ids.Reg, *reg) {
			return errors.New("passkey confirm: --reg-id must be a registration id, reg_ and a ULID")
		}
		req := map[string]any{"op": "passkey.confirm", "args": map[string]any{"regId": *reg}}
		if !*asJSON {
			return adminCall(req, "passkey confirm")
		}
		// as pending get --json: the laptop's passkey confirm reads this line from the pipe (#352)
		line, err := adminLine(req, "passkey confirm")
		if fi, serr := os.Stdout.Stat(); serr == nil && fi.Mode()&os.ModeCharDevice != 0 {
			_, werr := io.WriteString(os.Stdout, printable(string(line)))
			return errors.Join(err, werr)
		}
		_, werr := os.Stdout.Write(line)
		return errors.Join(err, werr)
	case "list":
		if err := parse(fs, args[1:]); err != nil {
			return err
		}
		return adminCall(map[string]any{"op": "passkey.list"}, "passkey list")
	case "revoke":
		id := fs.String("id", "", "the passkey's id: its registration id (reg_...), which passkey list shows")
		if err := parse(fs, args[1:]); err != nil {
			return err
		}
		if !ids.Is(ids.Reg, *id) {
			return errors.New("passkey revoke: --id must be a registration id, reg_ and a ULID")
		}
		return adminCall(map[string]any{"op": "passkey.revoke", "args": map[string]any{"id": *id}}, "passkey revoke")
	}
	return fmt.Errorf("passkey: unknown subcommand %q", args[0])
}
