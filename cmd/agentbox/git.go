package main

import (
	"bufio"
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
	"agentbox/internal/ops"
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

// cmdPending is the admin CLI for the asks waiting for a human (§5.4), over rootd-admin.sock.
// shortcut: approve is the admin's own rootd-admin.sock call, not an SSHSIG over H made on the laptop (#24, #303).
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
		if err := parse(fs, args[1:]); err != nil {
			return err
		}
		if *id == "" {
			return fmt.Errorf("pending %s: --id is required", args[0])
		}
		if args[0] == "get" {
			return showPending(*id)
		}
		// an approval runs the effect before rootd answers: a push or a GitHub call can take minutes
		line, err := adminLineFor(map[string]any{"op": "pending." + args[0], "id": *id}, "pending "+args[0], 20*time.Minute)
		fmt.Print(printable(string(line)))
		return err
	}
	return fmt.Errorf("pending: unknown subcommand %q", args[0])
}

// cmdApprove is `agentbox approve [--yes] <id>`: it shows P, asks, then approves it.
func cmdApprove(args []string) error {
	fs := flag.NewFlagSet("approve", flag.ContinueOnError)
	yes := fs.Bool("yes", false, "approve without asking")
	if err := fs.Parse(args); err != nil {
		return errUsage
	}
	if fs.NArg() != 1 {
		return errors.New("approve: expected one pending id")
	}
	id := fs.Arg(0)
	if err := showPending(id); err != nil {
		return err
	}
	if !*yes {
		fmt.Print("Approve this op? Type yes: ")
		ans, _ := bufio.NewReader(os.Stdin).ReadString('\n')
		if strings.TrimSpace(ans) != "yes" {
			return errors.New("approve: not approved")
		}
	}
	line, err := adminLineFor(map[string]any{"op": "pending.approve", "id": id}, "approve", 20*time.Minute)
	fmt.Print(printable(string(line)))
	return err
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
