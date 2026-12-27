package git

import (
	"bufio"
	"bytes"
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"agentbox/internal/canary"
	"agentbox/internal/ids"
	"agentbox/internal/ops"
	"agentbox/internal/secrets"
)

// HookEnv names the request file the service writes for each push.
const HookEnv = "AGENTBOX_GIT_HOOK"

// HookRequest is what the hook acts on, written by the service for one push (0600, in its own temp dir): the hook
// takes nothing from the pusher but git's ref updates and the pushed objects.
type HookRequest struct {
	Task    string `json:"task"`
	Agent   string `json:"agent"`
	Project string `json:"project"`
	Canary  string `json:"canary,omitempty"`
	DayCap  int64  `json:"dayCap"`
	Store   string `json:"store"`   // git/, which holds .state.db
	Resolve string `json:"resolve"` // rootd's resolve-git.sock
	Deny    string `json:"deny"`    // the service's hook.sock for this push, which takes the hook's refusal (#863)
	Audit   string `json:"audit"`   // auditd's git.sock, for a refusal the service did not take
}

// RefUpdate is one line of pre-receive's stdin: a ref's old and new OIDs.
type RefUpdate struct{ Old, New, Ref string }

// maxRefUpdates bounds one push: a push of more refs than this is refused, not read without end. MaxRefTaints bounds the
// refs that all of one task's tainted pushes taint, each a record in the audit log (#770): as many as one push may update.
const (
	maxRefUpdates = 4096
	MaxRefTaints  = maxRefUpdates
)

// reportRefs is how many refs one push.report names (F3.18). rootd reads a resolve-git.sock line of at most 128 KiB
// (internal/rootd maxLine), and a ref that InNamespace passed is at most 250 bytes with nothing for JSON to escape, so
// 256 of them take at most 65 KB.
const reportRefs = 256

// ParseRefUpdates reads pre-receive's stdin: git's "<old> <new> <ref>" lines, each ref name as the pusher sent it. It
// splits a line at its first two spaces only and keeps the rest whole, so the hook checks the very ref git updates:
// git takes a name that ends in a Unicode space such as U+00A0, which strings.Fields would cut off. A line the hook
// can't parse fails the push.
func ParseRefUpdates(r io.Reader) ([]RefUpdate, error) {
	var out []RefUpdate
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 4096), 64<<10)
	sc.Split(func(b []byte, eof bool) (int, []byte, error) { // bufio.ScanLines, but a CR stays in the name
		if i := bytes.IndexByte(b, '\n'); i >= 0 {
			return i + 1, b[:i], nil
		}
		if eof && len(b) > 0 {
			return len(b), b, nil
		}
		return 0, nil, nil
	})
	for sc.Scan() {
		old, rest, _ := strings.Cut(sc.Text(), " ")
		nw, ref, ok := strings.Cut(rest, " ")
		if !ok || !ValidOID(old) || !ValidOID(nw) || len(out) == maxRefUpdates {
			return nil, fmt.Errorf("bad pre-receive line %q", sc.Text())
		}
		out = append(out, RefUpdate{old, nw, ref})
	}
	return out, sc.Err()
}

func zero(oid string) bool { return strings.Trim(oid, "0") == "" }

// DirSize sums the regular-file bytes under dir: the push's quarantine (GIT_QUARANTINE_PATH). No dir is 0.
func DirSize(dir string) (int64, error) {
	if dir == "" {
		return 0, nil
	}
	var n int64
	err := filepath.WalkDir(dir, func(_ string, e fs.DirEntry, err error) error {
		if err != nil {
			if errors.Is(err, fs.ErrNotExist) {
				return nil
			}
			return err
		}
		if e.Type().IsRegular() {
			fi, err := e.Info()
			if err != nil {
				return err
			}
			n += fi.Size()
		}
		return nil
	})
	return n, err
}

// pushScan is what a push brings in: its new commits, all that its branches show, a branch's tip that is no commit
// (its kind and its id), whether any object holds the canary, the gitleaks rules that matched a new file, and each
// match shaped like a canary (#420).
type pushScan struct {
	Commits []string
	Shown   []string
	Odd     string
	Canary  bool
	Secrets []string
	Shaped  []Shaped
}

// Shaped is a credential match shaped like a canary, or inside text so shaped (#881), as push.report carries it: its
// rule, and the SHA-256 of that text in hex. Every task's canary has an Anthropic key's shape, so a pushed copy of an
// earlier task's canary matches too. rootd counts one whose hash is one of the agent's canaries apart, as the workspace
// scan does (#289, #420), and alerts any other as its rule.
type Shaped struct {
	Rule   string `json:"rule"`
	SHA256 string `json:"sha256"`
}

// maxShaped is how many Shaped one push reports: past it, a match goes as its rule, and alerts.
const maxShaped = 64

// scanPush lists the objects the push brings in that no ref has yet (`rev-list --objects ... --not --all`) and reads
// each one through `cat-file --batch`, in pieces, so a large blob costs bounded memory. env is the hook's own: it
// names the quarantine, where the pushed objects are until the hook accepts them. One canary scanner reads them
// all, so a value split across two files that git sends next to each other is found too.
func scanPush(repo string, env, news []string, c string, extra []byte) (pushScan, error) {
	var res pushScan
	sc := canary.New(c)
	if sc != nil {
		sc.Write(extra)
	}
	if len(news) == 0 {
		res.Canary = sc.Hit()
		return res, nil
	}
	var stderr strings.Builder
	rl := exec.Command("git", append(append([]string{"-C", repo, "rev-list", "--objects", "--no-object-names"}, news...), "--not", "--all")...)
	rl.Env, rl.Stderr = env, &stderr
	out, err := rl.Output()
	if err != nil {
		return res, fmt.Errorf("rev-list: %v: %s", err, strings.TrimSpace(stderr.String()))
	}
	objs := strings.Fields(string(out))
	if len(objs) == 0 {
		res.Canary = sc.Hit()
		return res, nil
	}
	cmd := exec.Command("git", "-C", repo, "cat-file", "--batch")
	cmd.Env = env
	in, err := cmd.StdinPipe()
	if err != nil {
		return res, err
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return res, err
	}
	if err := cmd.Start(); err != nil {
		return res, err
	}
	go func() {
		w := bufio.NewWriter(in)
		for _, o := range objs {
			w.WriteString(o + "\n")
		}
		w.Flush()
		in.Close()
	}()
	br := bufio.NewReaderSize(stdout, 64<<10)
	tips, found, shaped := map[string]bool{}, map[string]bool{}, map[Shaped]bool{}
	for _, n := range news {
		tips[n] = true
	}
	buf := make([]byte, 1<<20)
	var serr error
	for range objs {
		line, err := br.ReadString('\n')
		if err != nil {
			serr = err
			break
		}
		f := strings.Fields(line)
		if len(f) != 3 {
			serr = fmt.Errorf("cat-file: %q", line)
			break
		}
		size, err := strconv.ParseInt(f[2], 10, 64)
		if err != nil || size < 0 {
			serr = fmt.Errorf("cat-file: %q", line)
			break
		}
		if f[1] == "commit" {
			res.Commits = append(res.Commits, f[0])
		}
		if f[1] != "commit" && tips[f[0]] {
			res.Odd = f[1] + " " + f[0]
		}
		var keep []byte // a blob's first secrets.FileCap bytes, for the gitleaks rules
		for left := size; left > 0; {
			n, err := io.ReadFull(br, buf[:min(left, int64(len(buf)))])
			if err != nil {
				serr = err
				break
			}
			left -= int64(n)
			if sc != nil {
				sc.Write(buf[:n])
			}
			if f[1] == "blob" && len(keep) < secrets.FileCap {
				keep = append(keep, buf[:min(n, secrets.FileCap-len(keep))]...)
			}
		}
		if serr != nil {
			break
		}
		if _, err := br.Discard(1); err != nil { // the LF after each object
			serr = err
			break
		}
		for _, m := range secrets.Matches(keep) { // the task's own canary needs no hash: Hook refuses a push with it first
			if canary.Valid(string(m.Secret)) {
				sum := sha256.Sum256(m.Secret)
				if k := (Shaped{m.Rule, hex.EncodeToString(sum[:])}); shaped[k] || len(shaped) < maxShaped {
					shaped[k] = true
					continue
				}
			}
			found[m.Rule] = true
		}
	}
	io.Copy(io.Discard, br)
	werr := cmd.Wait()
	if serr != nil {
		return res, serr
	}
	if werr != nil {
		return res, werr
	}
	res.Shown = objs
	res.Secrets = slices.Sorted(maps.Keys(found))
	res.Shaped = slices.SortedFunc(maps.Keys(shaped), func(a, b Shaped) int { return strings.Compare(a.SHA256+a.Rule, b.SHA256+b.Rule) })
	res.Canary = sc.Hit()
	return res, nil
}

// hidden returns an object that a push would add to the repo although no commit of its branches holds it, or "". Git
// keeps such an object and serves it by its id, but no branch shows it, so no review does, and no record of a tainted
// commit covers it. A git client sends none. shown is all that the push's branches show, which hidden sorts: any other
// object of the quarantine must be in the repo already, as the bases of a thin pack are. A push that only deletes
// branches has no quarantine. A pack can hold millions of objects, so git's two lists are read as they come.
func hidden(repo, quarantine string, env, shown []string) (string, error) {
	if quarantine == "" {
		return "", nil
	}
	slices.Sort(shown)
	ctx, stop := context.WithCancel(context.Background())
	defer stop()
	catFile := func(store string, args ...string) *exec.Cmd {
		c := exec.CommandContext(ctx, "git", append([]string{"-C", repo, "cat-file", "--batch-check=%(objectname)"}, args...)...)
		c.Env = append(slices.Clip(env), "GIT_OBJECT_DIRECTORY="+store, "GIT_ALTERNATE_OBJECT_DIRECTORIES=")
		return c
	}
	pushed, known := catFile(quarantine, "--batch-all-objects"), catFile(filepath.Join(repo, "objects"))
	ids, err := pushed.StdoutPipe()
	if err != nil {
		return "", err
	}
	ask, err := known.StdinPipe()
	if err != nil {
		return "", err
	}
	answers, err := known.StdoutPipe()
	if err != nil {
		return "", err
	}
	if err := cmp.Or(pushed.Start(), known.Start()); err != nil {
		return "", err
	}
	asked := make(chan error, 1)
	go func() {
		w, sc := bufio.NewWriter(ask), bufio.NewScanner(ids)
		for sc.Scan() {
			if _, ok := slices.BinarySearch(shown, sc.Text()); !ok {
				w.WriteString(sc.Text() + "\n")
			}
		}
		asked <- cmp.Or(sc.Err(), w.Flush(), ask.Close())
	}()
	sc := bufio.NewScanner(answers)
	for sc.Scan() {
		if id, ok := strings.CutSuffix(sc.Text(), " missing"); ok {
			return id, nil
		}
	}
	return "", cmp.Or(sc.Err(), <-asked, pushed.Wait(), known.Wait())
}

// capDenial is the daily cap's CAP_REACHED{push_bytes_day}: the cap, and when it resets (the next 00:00 UTC).
func capDenial(limit int64, now time.Time) ops.Denial {
	reset := DayStart(now) + 24*time.Hour.Milliseconds()
	return ops.Deny(ops.CapReached, "push_bytes_day", ops.Slots{Op: "repo.push", By: "git", Limit: &limit, ResetsAt: &reset})
}

// Hook is `agentbox git-hook pre-receive`, the root-owned hook of every local push (§6.3). It refuses a push whose
// objects or ref names hold the task's canary (EXFIL_CANARY: rootd taints the task and alerts), a ref outside
// refs/heads/agent/<name>/ (REF_OUTSIDE_NAMESPACE), and a push over the agent's daily cap, measured from the
// quarantine before git stores a byte (CAP_REACHED{push_bytes_day}). Then rootd says whether the task is tainted: if
// so, it has tainted the refs, and the hook records them and the new commits as tainted. A refusal goes to the service
// first, for its DENY record (#863). Then the hook prints the two §5.6 lines under the record's id, which git shows as
// remote: lines, and exits 1, so git keeps none of the push. Anything the hook can't check refuses too, and so does an
// object that no branch would show (hidden).
func Hook(stdin io.Reader, stdout, stderr io.Writer, getenv func(string) string, now time.Time) int {
	fail := func(msg string) int {
		fmt.Fprintln(stderr, "agentbox: pre-receive: "+msg)
		return 1
	}
	var req HookRequest
	b, err := os.ReadFile(getenv(HookEnv))
	if err != nil || json.Unmarshal(b, &req) != nil || !reAgent.MatchString(req.Agent) || !ValidProject(req.Project) || req.DayCap < 0 {
		return fail("no push request from agentbox-git")
	}
	refuse := func(d ops.Denial, detail string) int {
		detail = trunc(detail, 1024)
		rep, err := lineCall(req.Deny, map[string]any{"denial": json.RawMessage(d.JSON()), "detail": detail}, 10*time.Second)
		if id, _ := rep["id"].(string); err == nil && ids.Is(ids.Denial, id) {
			d.ID = id // the record that counts this refusal
		} else if (Auditor{req.Audit}).Deny(d, req.Task, req.Agent, detail) != nil { // no service, or an older release's
			fmt.Fprintln(stderr, "agentbox: pre-receive: this refusal has no audit record")
		}
		stdout.Write(ops.GitBody(d))
		return 1
	}
	ups, err := ParseRefUpdates(stdin)
	if err != nil {
		return fail("its ref updates do not parse")
	}
	var news, refs []string
	var names strings.Builder
	for _, u := range ups {
		names.WriteString(u.Ref + "\n")
		if !zero(u.New) {
			news, refs = append(news, u.New), append(refs, u.Ref)
		}
	}
	repo, err := os.Getwd()
	if err != nil {
		return fail("no repo")
	}
	// the canary first: an attempt to send it out counts whatever else is wrong with the push
	scan, err := scanPush(repo, os.Environ(), news, req.Canary, []byte(names.String()))
	if err != nil {
		return fail("the pushed objects can't be read: " + err.Error())
	}
	rd := Rootd{req.Resolve}
	if scan.Canary {
		if _, err := rd.Call(map[string]any{"op": "canary.hit", "task": req.Task, "name": "repo.push"}, 30*time.Second); err != nil {
			fmt.Fprintln(stderr, "agentbox: pre-receive: rootd did not record the canary hit:", err)
		}
		return refuse(ops.Deny(ops.ExfilCanary, "", ops.Slots{Op: "repo.push", By: "git"}), "the task's canary in a local push")
	}
	for _, u := range ups {
		if !InNamespace(req.Agent, u.Ref) {
			return refuse(ops.Deny(ops.RefOutsideNamespace, "", ops.Slots{Op: "repo.push", By: "git", Subject: ops.Subject{Ref: u.Ref},
				Expect: "refs/heads/agent/<name>/*"}), "")
		}
	}
	unseen := func(msg string) int { // the denial has no room for the object's id
		fmt.Fprintln(stderr, "agentbox: pre-receive: "+msg)
		return refuse(ops.Deny(ops.InvalidArgs, "", ops.Slots{Op: "repo.push", By: "git", Subject: ops.Subject{Pointer: "/ref"},
			Expect: "a commit that holds all that the push brings"}), msg)
	}
	if scan.Odd != "" { // git refuses that branch too, but only after the hook, and then keeps what the push brought
		return unseen("the push has a branch at the " + scan.Odd + ", not at a commit")
	}
	quarantine := getenv("GIT_QUARANTINE_PATH")
	id, err := hidden(repo, quarantine, os.Environ(), scan.Shown)
	if err != nil {
		return fail("the pushed objects can't be listed: " + err.Error())
	}
	if id != "" {
		return unseen("the push holds " + id + ", which is in no commit of its branches")
	}
	size, err := DirSize(quarantine)
	if err != nil {
		return fail("the push can't be sized")
	}
	db, err := OpenStore(req.Store)
	if err != nil {
		return fail("no state store")
	}
	defer db.Close()
	used, err := usedToday(db, req.Agent, now)
	if err != nil {
		return fail("no day total")
	}
	if used+size > req.DayCap {
		return refuse(capDenial(req.DayCap, now), fmt.Sprintf("push of %d bytes, %d used today", size, used))
	}
	// the refs go to rootd reportRefs at a time, the first batch with the secrets, the shaped matches and the number of new
	// commits. A batch rootd answered clean goes again once a later one answers tainted: the task's taint only rises, so
	// rootd then taints its refs too
	var tainted bool
	var clean [][]string // the batches rootd answered clean
	report := func(batch, secrets []string, shaped []Shaped, commits int) int {
		rep, err := rd.Call(map[string]any{"op": "push.report", "task": req.Task, "repo": RepoName(req.Agent, req.Project), "refs": batch,
			"secrets": secrets, "shaped": shaped, "commits": commits}, 30*time.Second)
		if err != nil {
			switch {
			case rep != nil && rep["reason"] == "task_ended":
				return refuse(ops.Deny(ops.TaskEnded, "", ops.Slots{Op: "repo.push", By: "git"}), "")
			case rep != nil && rep["reason"] == "ref_taints":
				limit := int64(MaxRefTaints)
				return refuse(ops.Deny(ops.CapReached, "ref_updates", ops.Slots{Op: "repo.push", By: "git", Limit: &limit}),
					fmt.Sprintf("the task's pushes tainted %d refs", limit))
			}
			// without rootd's answer the push's taint is unknown: fail closed
			return refuse(ops.Deny(ops.AuditUnavailable, "", ops.Slots{Op: "repo.push", By: "git"}), "push.report: "+err.Error())
		}
		if rep["tainted"] == true {
			tainted = true
		} else {
			clean = append(clean, batch)
		}
		return 0
	}
	for i := 0; i == 0 || i < len(refs); i += reportRefs {
		secrets, shaped, commits := scan.Secrets, scan.Shaped, len(scan.Commits)
		if i > 0 {
			secrets, shaped, commits = nil, nil, 0
		}
		if rc := report(refs[i:min(i+reportRefs, len(refs))], secrets, shaped, commits); rc != 0 {
			return rc
		}
	}
	if tainted {
		for _, batch := range clean {
			if rc := report(batch, nil, nil, 0); rc != 0 {
				return rc
			}
		}
		if err := markTainted(db, RepoName(req.Agent, req.Project), req.Task, refs, scan.Commits, now.UnixMilli()); err != nil {
			return fail("the tainted refs were not recorded")
		}
	}
	if err := addToday(db, req.Agent, size, req.DayCap, now); errors.Is(err, errDayCap) {
		return refuse(capDenial(req.DayCap, now), "a concurrent push took the day total over the cap")
	} else if err != nil {
		return fail("the day total was not recorded")
	}
	return 0
}
