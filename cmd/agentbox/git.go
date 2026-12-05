package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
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

	"agentbox/internal/approval"
	"agentbox/internal/dial"
	"agentbox/internal/git"
	"agentbox/internal/ids"
	"agentbox/internal/ops"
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
	hc := dial.Dialer{Sock: git.ResolveSock}.Client() // pinned dialing (§6.3): rootd's addresses only, no redirect, no cookies
	hc.Timeout = time.Minute                          // one REST call; a push runs under its op's own deadline
	s := &git.Server{Root: git.Root, TaskDir: git.TaskDir, Hooks: git.HooksDir, Backend: filepath.Join(strings.TrimSpace(string(out)), "git-http-backend"),
		MaxPush: *max, AgentIDs: func(a string) (uint32, uint32, error) { return uidOf("ag-" + a) },
		Audit: git.Auditor{Sock: git.AuditSock}, Rootd: git.Rootd{Sock: git.ResolveSock},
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
		return errors.New("remote: expected set or list")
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
		asJSON := new(bool)
		if args[0] == "get" {
			fs.BoolVar(asJSON, "json", false, "rootd's reply: its bytes as sent into a pipe, escaped on a terminal")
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
			return showPending(*id)
		case args[0] == "deny":
			return adminCall(map[string]any{"op": "pending.deny", "id": *id}, "pending deny")
		}
		sig, err := io.ReadAll(io.LimitReader(os.Stdin, sshsig.MaxArmored+1))
		if err != nil {
			return err
		}
		if len(sig) == 0 || len(sig) > sshsig.MaxArmored {
			return errors.New("pending approve: expected the signature on standard input, at most 1 KiB (ssh-keygen -Y sign's output)")
		}
		// an executing row's approve inspects it before rootd answers, which can take minutes
		line, err := adminLineFor(map[string]any{"op": "pending.approve", "id": *id, "sig": string(sig)}, "pending approve", 20*time.Minute)
		fmt.Print(printable(string(line)))
		return err
	}
	return fmt.Errorf("pending: unknown subcommand %q", args[0])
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

// cmdApprove is `agentbox approve <id>` on the box (§5.4): the approver key is never on the box, so it prints how to
// sign where the key is, and fails. The laptop's agentbox approve comes with #352.
func cmdApprove(args []string) error {
	io.WriteString(os.Stderr, approveSteps)
	return errors.New("approve: sign on the machine that holds your approver key, not on the box")
}

const approveSteps = `An approval is your approver key's SSH signature over the op's H, made where the key is, never on the box.
On that machine, with BOX your box, ID the pending id and KEY your approver key:
  1. ssh BOX agentbox pending get --id ID          # the op; its last line is H
  2. printf %s H | ssh-keygen -Y sign -n agentbox-approve-v1 -f KEY > ID.sig
  3. ssh BOX agentbox pending approve --id ID < ID.sig
`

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

// showPending prints one pending P for a human (§5.4 CLI rendering). It refuses a reply whose p doesn't hash to its h
// or is no P, and a text that isn't the one P hashes (#347). Then the fields of the op's template, one line each, and
// the agent's text under "untrusted text", quoted with every non-ASCII and control byte escaped.
// shortcut: these lines are the box's own until the laptop CLI renders P with internal/render (#352).
func showPending(id string) error {
	line, err := adminLine(map[string]any{"op": "pending.get", "id": id}, "pending get")
	if err != nil {
		fmt.Print(printable(string(line)))
		return err
	}
	var rep struct {
		ID, State, H, P, Reason, Next string
		Plaintext                     map[string]string
	}
	if err := json.Unmarshal(line, &rep); err != nil {
		return err
	}
	if approval.HashHex([]byte(rep.P)) != rep.H {
		return errors.New("pending get: the reply's p does not hash to its h, so it is not the P rootd stored: refusing it")
	}
	p, err := approval.ParseP([]byte(rep.P))
	if err != nil {
		return fmt.Errorf("pending get: the reply's p is not a P: %v", err)
	}
	o, _ := ops.Lookup(p.Name)
	// each text, checked against P: a hash-class one from plaintext, a keep-class free-text arg from P itself
	texts, hashed := map[string]string{}, map[string]bool{}
	for _, f := range append(slices.Clone(o.FreeText), textFields(o)...) {
		v, ok := p.Args[f]
		if !ok {
			v = p.Bound[f]
		}
		switch x := v.(type) {
		case string:
			texts[f] = x
		case approval.Hashed:
			hashed[f] = true
			t, ok := rep.Plaintext[f]
			sum := sha256.Sum256([]byte(t))
			if ok && (hex.EncodeToString(sum[:]) != x.SHA256 || int64(len(t)) != x.Len) {
				return fmt.Errorf("pending get: the reply's %s is not the text P hashes: refusing it", f)
			}
			if ok {
				texts[f] = t
			}
		}
	}
	for k := range rep.Plaintext {
		if !hashed[k] {
			return fmt.Errorf("pending get: the reply carries a %q text P doesn't hash: refusing it", k)
		}
	}
	q := strconv.QuoteToASCII
	fmt.Printf("pending %s: %s, state %s, expires %s\n", q(rep.ID), q(p.Name), q(rep.State), time.UnixMilli(p.ExpiresAt).UTC().Format(time.RFC3339))
	if p.Task != "" {
		fmt.Printf("task %s, agent %s, chain %s\n", q(p.Task), q(p.Agent), q(strings.Join(p.Chain, " ")))
	} else {
		fmt.Printf("requested by %s, agent %s\n", q(p.Chain[0]), q(p.Agent))
	}
	if v, _ := p.Bound["visibility"].(string); v != "" && v != "private" {
		fmt.Printf("DELIVERS TO A %s REMOTE\n", strings.ToUpper(v))
	}
	for _, f := range o.Fields {
		label, v := f.Name, p.Args[f.Name]
		if f.From == ops.FromBound {
			label, v = "bound "+f.Name, p.Bound[f.Name]
		}
		switch x := v.(type) {
		case string:
			fmt.Printf("%s: %s\n", label, q(x))
		case json.Number, bool:
			fmt.Printf("%s: %v\n", label, x)
		}
	}
	if rep.Reason != "" || rep.Next != "" {
		fmt.Printf("reason %s, next %s\n", q(rep.Reason), q(rep.Next))
	}
	fmt.Println("untrusted text:")
	for _, f := range append(slices.Clone(o.FreeText), textFields(o)...) {
		if t, ok := texts[f]; ok {
			fmt.Printf("  %s (%d bytes, %d code points): %s\n", f, len(t), len([]rune(t)), q(t))
		} else if x, ok := p.Args[f].(approval.Hashed); ok {
			fmt.Printf("  %s (%d bytes): gone; P keeps only its SHA-256 %s\n", f, x.Len, x.SHA256)
		}
	}
	fmt.Printf("H %s\n", q(rep.H))
	return nil
}

// textFields are the names of op's template fields of kind text: P holds each as {sha256, len}, its text in plaintext.
func textFields(o ops.Op) []string {
	var out []string
	for _, f := range o.Fields {
		if f.Kind == ops.KindText {
			out = append(out, f.Name)
		}
	}
	return out
}
