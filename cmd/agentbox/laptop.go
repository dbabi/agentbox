package main

import (
	"bufio"
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"syscall"
	"time"

	jsonv2 "github.com/go-json-experiment/json"
	"github.com/go-json-experiment/json/jsontext"

	"agentbox/internal/approval"
	"agentbox/internal/audit"
	"agentbox/internal/escape"
	"agentbox/internal/ids"
	"agentbox/internal/ops"
	"agentbox/internal/render"
	"agentbox/internal/sshsig"
)

// The laptop CLI (ARCHITECTURE.md §5.4 CLI, #352): agentbox approve and agentbox passkey confirm run where the
// approver key is. Each fetches P from the box over ssh, checks it and H itself, shows P only through internal/render,
// has the human type its critical values, signs H with ssh-keygen, saves the audit head and only then sends the
// signature. It runs no program but ssh and ssh-keygen. For a clear it also waits for the end (cleared, #910).

const (
	boxCLI   = "/var/lib/agentbox/current/bin/agentbox"
	maxReply = 4 << 20 // a pending.get line, its LF included
	deadline = 2 * time.Minute
	// fetchDeadline bounds audit export's stream (#133), a year of segments at most
	fetchDeadline = 30 * time.Minute
)

var (
	reDest = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9.@_-]{0,253}$`)
	// boxDir is rootd's runtime dir: where it exists, this is a box, which holds no approver key
	boxDir = "/run/agentbox-rootd"
	// sshPinned is what each box call pins over any ssh config: no forwarding of the agent, X11 or ports, no tty, no
	// local command, no remote command but the box CLI's words, stdin read and no fork (OpenSSH 8.7 or later)
	sshPinned = []string{"-T", "-o", "ForwardAgent=no", "-o", "ClearAllForwardings=yes", "-o", "ForwardX11=no", "-o", "PermitLocalCommand=no",
		"-o", "RemoteCommand=none", "-o", "SessionType=default", "-o", "StdinNull=no", "-o", "ForkAfterAuthentication=no"}
)

// refusal is a refusal by the laptop's checks or by the box: its word, then why. Neither holds a byte of P. The words
// are the registry's: ops.LaptopRefusals and approval_stale for the laptop's own, ops.HumanReplies for the box's.
type refusal struct{ word, why string }

func (r refusal) Error() string { return r.word + ": " + r.why }

// boxRefusal is a box reply's refusal: its reason as the word when the registry lists it as a human reply, else
// refused with the reason after it; its detail last. Both print escaped.
func boxRefusal(reason, detail string) error {
	w, why := reason, "the box refused it"
	if !slices.Contains(ops.HumanReplies, reason) {
		e, _ := escape.String(reason)
		w, why = "refused", why+": "+e
	}
	if detail != "" {
		e, _ := escape.String(detail)
		why += ": " + e
	}
	return refusal{w, why}
}

// usageError is a usage error with its message: main prints it and exits 2.
type usageError string

func (e usageError) Error() string        { return string(e) }
func (e usageError) Is(target error) bool { return target == errUsage }

// laptop is one run of the laptop CLI: the box, the ssh config and the approver key, and the human's terminal.
type laptop struct {
	box, config, key string
	in               io.Reader // what the human types: the pager's Enter, then the prompts
	out, errw        io.Writer
	ran              []clearRan // the last clear that ran of each agent: what is still tainted
}

// cmdApprove is agentbox approve [--box DEST] [--ssh-config FILE] [--key FILE] <pnd id>..., on the laptop: one after the other, up to
// the first that the human doesn't sign or the box doesn't take. A clear that was signed and had no effect stops nothing (#959).
func cmdApprove(args []string) error {
	l, all, err := laptopArgs("approve", ids.Pending, args)
	if err != nil {
		return err
	}
	var end error
	for _, id := range all {
		err := l.approve(id, nil)
		if err == nil {
			continue
		}
		end = err
		if _, said := err.(exitCode); !said {
			if len(all) > 1 {
				end = fmt.Errorf("%s: %w", id, err)
			}
			break
		}
	}
	return cmp.Or(end, l.stillTainted())
}

// laptopPasskeyConfirm is agentbox passkey confirm [--box DEST] [--ssh-config FILE] [--key FILE] <reg id>, on the
// laptop: the box's passkey confirm --json makes the human-started passkey.confirm P of the registration (§5.4 Passkey
// registration step 4), and approve's flow checks, shows and signs it.
func laptopPasskeyConfirm(args []string) error {
	l, regs, err := laptopArgs("passkey confirm", ids.Reg, args)
	if err != nil {
		return err
	}
	reg := regs[0]
	out, err := l.call(nil, "passkey", "confirm", "--json", "--reg-id", reg)
	if err != nil {
		return err
	}
	var r struct {
		OK      bool   `json:"ok"`
		Pending string `json:"pending"`
		H       string `json:"h"`
		Reason  string `json:"reason"`
		Error   string `json:"error"`
	}
	if err := decodeLine(out, &r, false); err != nil {
		return err
	}
	if !r.OK {
		return boxRefusal(r.Reason, r.Error)
	}
	if !ids.Is(ids.Pending, r.Pending) {
		return refusal{"bad_reply", "the box's passkey confirm names no pending id"}
	}
	return l.approve(r.Pending, func(p *approval.P, h string) error {
		if p == nil || p.Name != "passkey.confirm" || p.Args["regId"] != reg || p.Bound["regId"] != reg || h != r.H {
			return refusal{"approval_stale", "the pending op is not the confirmation of " + reg + " that the box made"}
		}
		return nil
	})
}

// laptopArgs reads the laptop CLI's flags and its ids, of kind: one, or of a pending op several. DEST comes from --box or
// AGENTBOX_BOX, the key from --key or AGENTBOX_KEY: nothing is guessed, and nothing signs without the prompts. Where rootd's
// runtime dir exists it refuses, unless AGENTBOX_TEST_APPROVE_ON_BOX=1 on a test box (#736): the box holds no approver key.
func laptopArgs(name, kind string, args []string) (*laptop, []string, error) {
	if _, err := os.Stat(boxDir); err == nil && (os.Getenv("AGENTBOX_TEST_APPROVE_ON_BOX") != "1" || !onTestBox()) {
		return nil, nil, fmt.Errorf("%s: this is a box (%s exists): run it on the machine that holds your approver key", name, boxDir)
	}
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	box := fs.String("box", os.Getenv("AGENTBOX_BOX"), "the box to ssh to: a host, or user@host, that your ssh config may name (default $AGENTBOX_BOX)")
	cfg := fs.String("ssh-config", "", "an ssh config file, for ssh -F")
	key := fs.String("key", os.Getenv("AGENTBOX_KEY"), "your approver key's file, for ssh-keygen -f (default $AGENTBOX_KEY)")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil, nil, err
		}
		return nil, nil, errUsage
	}
	several := kind == ids.Pending
	for i, id := range fs.Args() {
		switch {
		case !ids.Is(kind, id):
			return nil, nil, usageError(fmt.Sprintf("%s: an id must be %s_ and a ULID, and comes after the flags", name, kind))
		case slices.Contains(fs.Args()[:i], id):
			return nil, nil, usageError(name + ": an id is there twice")
		}
	}
	switch {
	case several && fs.NArg() == 0:
		return nil, nil, usageError(fmt.Sprintf("%s: give one or more %s_ ids, after the flags", name, kind))
	case !several && fs.NArg() != 1:
		return nil, nil, usageError(fmt.Sprintf("%s: give exactly one %s_ id, after the flags", name, kind))
	case !reDest.MatchString(*box):
		return nil, nil, usageError(name + ": --box or AGENTBOX_BOX must name the box: a letter or digit, then up to 253 letters, digits, '.', '@', '_' or '-'")
	case *key == "":
		return nil, nil, usageError(name + ": --key or AGENTBOX_KEY must name your approver key's file")
	}
	return &laptop{box: *box, config: *cfg, key: *key, in: os.Stdin, out: os.Stdout, errw: os.Stderr}, fs.Args(), nil
}

// approve approves pending row id (§5.4 CLI): it fetches the row, checks it, shows P and asks its prompts, signs H,
// appends the heads line and sends the signature; for an ask.batch, its BatchP and each member, one page each, and
// H under agentbox-approve-batch-v1 (#358). mine, for passkey confirm, checks that P (nil for a batch) is the one asked
// for.
func (l *laptop) approve(id string, mine func(p *approval.P, h string) error) error {
	out, err := l.call(nil, "pending", "get", "--json", "--id", id)
	if err != nil {
		return err
	}
	c, err := checkReply(out, id)
	if err == nil && mine != nil {
		err = mine(c.p, c.rep.H)
	}
	if err != nil {
		return err
	}
	rows, cols := 0, 0
	if f, ok := l.out.(*os.File); ok {
		rows, cols, _ = render.TermSize(f)
	}
	if err := render.Pager(l.out, l.in, c.doc, rows, cols); err == io.EOF { // a terminal gives more after a Ctrl+D, so typed can't tell
		return refusal{"typed_mismatch", "the input ended before the page did: nothing was signed"}
	} else if err != nil {
		return err
	}
	if err := typed(l.out, l.in, c.doc.Prompts); err != nil {
		return err
	}
	msg, err := approval.Message(c.rep.H)
	if err != nil {
		return err
	}
	sig, err := l.sign(msg, c.ns)
	if err != nil {
		return err
	}
	if err := saveHead(l.box, id, c.rep.H, c.head, time.Now()); err != nil {
		return fmt.Errorf("heads file: %v: nothing was sent", err)
	}
	out, err = l.call(sig, "pending", "approve", "--id", id)
	if err != nil {
		return err
	}
	var r struct {
		OK     bool   `json:"ok"`
		State  string `json:"state"`
		Reason string `json:"reason"`
		Error  string `json:"error"`
	}
	if err := decodeLine(out, &r, false); err != nil {
		return err
	}
	if !r.OK {
		return boxRefusal(r.Reason, r.Error)
	}
	if c.p != nil && c.p.Name == "taint.clear" {
		return l.cleared(id, c)
	}
	st, _ := escape.String(r.State)
	_, err = fmt.Fprintf(l.out, "%s: %s; ssh %s %s pending get --id %s shows how it ends\n", id, st, l.box, boxCLI, id)
	return err
}

// clearPolls are the waits before each question for how a clear ended, the last of them for all the others too, and clearWait
// is how long agentbox approve asks (#910). Vars: tests shorten them.
var clearPolls, clearWait = []time.Duration{time.Second, 2 * time.Second, 4 * time.Second, 8 * time.Second, 15 * time.Second}, 3 * time.Minute

// clearReasons say why a clear ended with no effect, and what the human does then. branchReasons go before them for a branch (#959).
var clearReasons = map[string]string{
	"BUSY":                   "a task, a session, a restore, a snapshot or another clear has the agent, the box runs an account step or a quota rescan, or rootd started again: end the task or session, or wait, then review again",
	"STALE:taint_moved":      "the workspace was tainted again after the review: review again",
	"STALE:cas_changed":      "a file changed after the review: review again",
	"NESTED_SUBVOLUME":       "the workspace holds a btrfs subvolume: delete it, then review again",
	"CACHE_PURGE_FAILED":     "the agent's Go cache wasn't emptied: check agentbox-proxy, then review again",
	"NOT_FOUND_OR_NOT_OWNED": "the agent or the reviewed snapshot is gone: review again",
	"AUDIT_UNAVAILABLE":      "auditd didn't answer: check agentbox-auditd, then review again",
	"EFFECT_FAILED":          "the workspace is still tainted: read rootd's journal, then review again",
}

var branchReasons = map[string]string{
	"BUSY":                   "a push to the branch's repo, or a merge or an import into it, took over a minute, or rootd started again: wait, then review again",
	"STALE:ref_moved":        "the branch moved after the review, or it is gone: review again",
	"STALE:taint_moved":      "the branch was tainted again after the review: review again",
	"BROKER_UNAVAILABLE:git": "agentbox-git didn't answer: check it, then review again",
	"EFFECT_FAILED":          "the branch is still tainted: read rootd's journal, then review again",
}

// cleared waits for the end of clear id, which the box has just approved, and says it in one line: the agent's next task is a clean
// one only if the clear ran. A box that doesn't answer is asked again.
func (l *laptop) cleared(id string, c checked) error {
	subject, _ := escape.String(fmt.Sprint(c.p.Args["subject"]))
	fmt.Fprintf(l.errw, "agentbox: approved; the box is clearing %s\n", subject)
	var rep getReply
	if !clearPoll(func(d time.Duration) bool {
		rep = getReply{}
		out, err := l.callWithin(d, nil, "pending", "get", "--json", "--id", id)
		return err == nil && decodeLine(out, &rep, true) == nil && rep.OK && rep.ID == id && rep.H == c.rep.H &&
			!slices.Contains([]string{"pending", "approved", "executing"}, rep.State)
	}) {
		fmt.Fprintf(l.out, "no answer in time; ssh %s %s pending get --id %s shows how it ends\n", l.box, boxCLI, id)
		return exitCode(1)
	}
	if rep.State == "executed" {
		l.ran = append(slices.DeleteFunc(l.ran, func(r clearRan) bool { return r.agent == c.p.Agent }), clearRan{c.p.Agent, rep})
		is := "is clean"
		switch {
		case slices.Contains(rep.Left, fmt.Sprint(c.p.Args["subject"])): // such as by a push that waited for the clear
			is = "was cleared, and tainted again since: review again"
		case rep.LeftMore > 0 || rep.LeftUnknown: // the list isn't whole
			is = "was cleared"
		}
		_, err := fmt.Fprintf(l.out, "done: %s %s\n", subject, is)
		return err
	}
	why := ""
	if isBranch(subject) {
		why = branchReasons[rep.Reason]
	}
	how, _ := escape.String(strings.TrimSuffix(rep.State+": "+rep.Reason, ": "))
	fmt.Fprintf(l.out, "%s: %s\n", how, cmp.Or(why, clearReasons[rep.Reason], "review again"))
	return exitCode(1)
}

// taintedAgent is the agent that a tainted subject belongs to.
var taintedAgent = regexp.MustCompile(`^(?:ref|workspace):([a-z][a-z0-9-]{0,31})[/#]`)

// clearRan is what the box said of a clear of agent once it had run.
type clearRan struct {
	agent string
	rep   getReply
}

// stillTainted says what can taint the next task of an agent although its clears ran (#959). A reply has each tainted workspace, but only
// the branches of its own agent. So the workspaces are as the last clear left them, and the branches of an agent as its own last one did.
// With nothing left it says nothing.
func (l *laptop) stillTainted() error {
	var left []string
	more, unknown := 0, false
	for i, r := range l.ran {
		more, unknown = more+r.rep.LeftMore, unknown || r.rep.LeftUnknown
		for _, s := range r.rep.Left {
			if isBranch(s) || i == len(l.ran)-1 {
				left = append(left, s)
			}
		}
	}
	var text strings.Builder
	if len(left) > 0 {
		text.WriteString("still tainted:\n")
	}
	const most = 5
	for _, s := range left[:min(most, len(left))] {
		s, _ = escape.String(s)
		text.WriteString("  " + s + "\n")
	}
	if n := len(left) + more - most; n > 0 {
		fmt.Fprintf(&text, "  and %d more\n", n)
	}
	if unknown {
		text.WriteString("the box couldn't tell for everything, so more can be tainted: see agentbox status there\n")
	}
	var agents []string
	for _, s := range left {
		if m := taintedAgent.FindStringSubmatch(s); m != nil && !slices.Contains(agents, m[1]) {
			agents = append(agents, m[1])
			text.WriteString("on the box: agentbox taint review " + m[1] + "\n")
		}
	}
	_, err := io.WriteString(l.out, text.String())
	return err
}

// clearPoll calls ended, which gets how long it may take, after each of clearPolls until it is true, or false once clearWait is over.
func clearPoll(ended func(d time.Duration) bool) bool {
	end := time.Now().Add(clearWait)
	for i := 0; ; i++ {
		d := clearPolls[min(i, len(clearPolls)-1)]
		if time.Until(end) <= d {
			return false
		}
		if time.Sleep(d); ended(min(deadline, time.Until(end))) {
			return true
		}
	}
}

// getReply is pending.get's reply (#347) as the box CLI's pending get --json writes it.
type getReply struct {
	OK             bool              `json:"ok"`
	ID             string            `json:"id"`
	State          string            `json:"state"`
	H              string            `json:"h"`
	P              string            `json:"p"`
	Plaintext      map[string]string `json:"plaintext"`
	RegistryDigest string            `json:"registryDigest"`
	Related        bool              `json:"related"`
	Reason         string            `json:"reason"`
	Next           string            `json:"next"`
	Members        jsontext.Value    `json:"members"` // a batch row's
	Label          jsontext.Value    `json:"label"`   // decide's, or null (#31)
	Tainted        bool              `json:"tainted"`
	Error          string            `json:"error"`
	Left           []string          `json:"left"` // of a clear that ran: what is still tainted (#959)
	LeftMore       int               `json:"leftMore"`
	LeftUnknown    bool              `json:"leftUnknown"`
}

// summary is the lines after a single's footer (render.Summary, #31): the reply's label, taken only as ops.ParseLabel
// takes it, or the tainted line.
func (rep getReply) summary() ([]string, error) {
	var l *ops.Label
	if len(rep.Label) > 0 && string(rep.Label) != "null" {
		v, err := ops.ParseLabel(rep.Label)
		if err != nil {
			return nil, refusal{"bad_reply", "the box's reply holds a label that is not one of the three words with a p from 0 to 1"}
		}
		l = &v
	}
	return render.Summary(l, rep.Tainted)
}

// wayOut is the line that agentbox approve adds to the page of a tainted task's push p (#951): how such asks end. It names the
// workspace of the task's own agent, at the epoch that p binds; at epoch 0 that one was never tainted, and the taint is a
// workspace's of a task further up its chain. The phone's page and the box's pending get don't have the line.
// shortcut: p doesn't say which of its subjects is tainted. A workspace that was cleared once, in a task whose parent alone got
// tainted since, is named too, and its review finds it clean. If that turns out common, have pending.get say which one it is.
func wayOut(p *approval.P) []string {
	for sub, epoch := range p.TaintEpochs {
		if strings.HasPrefix(sub, "workspace:"+p.Agent+"#") && epoch > 0 {
			return []string{sub + " is tainted, so no push policy covers this push. To clear it, on the box: agentbox taint review " + p.Agent}
		}
	}
	return nil
}

// checked is a pending.get reply that passed checkReply: its P, or an ask.batch's BatchP; the SSHSIG namespace its H
// is signed under; the audit head its heads line names; the Doc the human reads; and the reply.
type checked struct {
	p    *approval.P
	bp   *approval.BatchP
	ns   string
	head approval.Head
	doc  render.Doc
	rep  getReply
}

// checkReply is every check before anything is shown (§5.4 CLI rendering step 1): out is one JSON line of a
// pending.get reply for pending row id, in state pending, from a box with the CLI's own op registry; p hashes to h and
// is P's RFC 8785 JSON, or for an ask.batch the BatchP's, with each member as its reply lists it (replyOf); plaintext
// holds exactly the text of each of P's hash-class values, the one it names, a member's its own and a batch's none;
// and the op renders, a batch as its pages (render.Batch).
func checkReply(out []byte, id string) (checked, error) {
	var rep getReply
	if err := decodeLine(out, &rep, true); err != nil {
		return checked{rep: rep}, err
	}
	if !rep.OK {
		return checked{rep: rep}, boxRefusal(rep.Reason, rep.Error)
	}
	if rep.ID != id || rep.State != "pending" {
		st, _ := escape.String(rep.State)
		return checked{rep: rep}, refusal{"approval_stale", "the box's reply is not for " + id + " while it is pending: its state is " + st}
	}
	if rep.RegistryDigest != ops.Digest() {
		return checked{rep: rep}, refusal{"registry_mismatch", "the box runs another op registry than this CLI: install the CLI of the box's release"}
	}
	p, bp, ms, err := replyOf(rep)
	if err != nil {
		return checked{rep: rep}, err
	}
	if bp == nil {
		if err := texts(p, rep.Plaintext); err != nil {
			return checked{rep: rep}, err
		}
		o, _ := ops.Lookup(p.Name) // ParseP took the name
		doc, err := render.Single(o, p, rep.Plaintext, rep.Related)
		if err != nil {
			return checked{rep: rep}, refusal{"render_refused", err.Error()} // the error names a field, never a value
		}
		if doc.Summary, err = rep.summary(); err != nil {
			return checked{rep: rep}, err
		}
		if rep.Tainted && p.Name == "repo.push" {
			doc.Summary = append(doc.Summary, wayOut(p)...)
		}
		return checked{p: p, ns: approval.Namespace, head: p.AuditHead, doc: doc, rep: rep}, nil
	}
	if len(rep.Plaintext) > 0 {
		return checked{rep: rep}, refusal{"hash_mismatch", "the reply carries a text the batch's P doesn't hash"}
	}
	for _, m := range ms {
		if err := texts(m.P, m.Plaintext); err != nil {
			return checked{rep: rep}, err
		}
	}
	doc, err := render.Batch(bp, ms)
	if err != nil {
		return checked{rep: rep}, refusal{"render_refused", err.Error()}
	}
	return checked{bp: bp, ns: approval.BatchNamespace, head: bp.AuditHead, doc: doc, rep: rep}, nil
}

// texts checks plaintext against p: exactly the text of each of P's hash-class values, the one its {sha256, len}
// names.
func texts(p *approval.P, plaintext map[string]string) error {
	for _, m := range []map[string]any{p.Args, p.Bound} {
		for k, v := range m {
			h, ok := v.(approval.Hashed)
			t, has := plaintext[k]
			if ok && (!has || approval.HashHex([]byte(t)) != h.SHA256 || int64(len(t)) != h.Len) {
				return refusal{"hash_mismatch", "a text is not the one P hashes"}
			}
		}
	}
	for k := range plaintext {
		_, a := p.Args[k].(approval.Hashed)
		_, b := p.Bound[k].(approval.Hashed)
		if !a && !b {
			return refusal{"hash_mismatch", "the reply carries a text P doesn't hash"}
		}
	}
	return nil
}

// memberReply is one member of a batch's pending.get reply (#347).
type memberReply struct {
	Idx       int64             `json:"idx"`
	ID        string            `json:"id"`
	H         string            `json:"h"`
	P         string            `json:"p"`
	Plaintext map[string]string `json:"plaintext"`
	Related   bool              `json:"related"`
}

// replyOf is the reply's P once p hashes to h and is P's canonical JSON; or, for an ask.batch, its BatchP, the same
// way, and its members, which the reply must list: each at its idx with a pending id, at the h the BatchP lists there,
// with a p that hashes to it and is its P's canonical JSON.
func replyOf(rep getReply) (*approval.P, *approval.BatchP, []render.BatchMember, error) {
	if !approval.ValidH(rep.H) || approval.HashHex([]byte(rep.P)) != rep.H {
		return nil, nil, nil, refusal{"hash_mismatch", "the reply's p does not hash to its h"}
	}
	bp, err := approval.ParseBatchP([]byte(rep.P))
	if err != nil && rep.Members == nil {
		p, err := canonicalP(rep.P)
		return p, nil, nil, err
	}
	if err != nil || rep.Members == nil {
		return nil, nil, nil, refusal{"bad_reply", "the box's reply lists members with no batch, or a batch with no members"}
	}
	if c, err := bp.Canonical(); err != nil || string(c) != rep.P {
		return nil, nil, nil, refusal{"not_canonical", "the reply's p is not its BatchP's RFC 8785 JSON"}
	}
	var mr []memberReply
	if jsonv2.Unmarshal(rep.Members, &mr, jsonv2.RejectUnknownMembers(true)) != nil {
		return nil, nil, nil, refusal{"bad_reply", "the box's reply lists its members in a shape this CLI doesn't read"}
	}
	if len(mr) != len(bp.Members) {
		return nil, nil, nil, refusal{"hash_mismatch", "the reply's members are not the ones the batch lists"}
	}
	ms := make([]render.BatchMember, len(mr))
	for k, m := range mr {
		switch {
		case m.Idx != int64(k) || !ids.Is(ids.Pending, m.ID):
			return nil, nil, nil, refusal{"bad_reply", "the reply's members are not in order, each with a pending id"}
		case m.H != bp.Members[k].H || approval.HashHex([]byte(m.P)) != m.H:
			return nil, nil, nil, refusal{"hash_mismatch", "a member's p does not hash to the h the batch lists"}
		}
		p, err := canonicalP(m.P)
		if err != nil {
			return nil, nil, nil, err
		}
		ms[k] = render.BatchMember{P: p, Plaintext: m.Plaintext, Related: m.Related}
	}
	return nil, bp, ms, nil
}

// canonicalP is the P whose canonical JSON s is.
func canonicalP(s string) (*approval.P, error) {
	p, err := approval.ParseP([]byte(s))
	if err != nil {
		return nil, refusal{"not_canonical", "the reply's p is no P: " + err.Error()} // ParseP's error names a pointer, never a value
	}
	if c, err := p.Canonical(); err != nil || string(c) != s {
		return nil, refusal{"not_canonical", "the reply's p is not P's RFC 8785 JSON"}
	}
	return p, nil
}

// decodeLine reads out, exactly one JSON line of at most maxReply bytes with its LF, into v: with strict, every
// member must be one of v's. Names match exactly, once each.
func decodeLine(out []byte, v any, strict bool) error {
	line, rest, ok := bytes.Cut(out, []byte("\n"))
	if !ok || len(rest) > 0 || len(out) > maxReply || jsonv2.Unmarshal(line, v, jsonv2.RejectUnknownMembers(strict)) != nil {
		return refusal{"bad_reply", "the box's reply is not one JSON line of at most 4 MiB in the shape this CLI reads"}
	}
	return nil
}

// typed asks each prompt (§5.4 step 4). What the human types, without spaces, tabs and the line end around it, must be
// the value P holds, or nothing is signed. It only confirms P: no typed value is sent. It takes nothing after its last line, which a
// script has for the next op.
func typed(w io.Writer, in io.Reader, ps []render.Prompt) error {
	br := bufio.NewReaderSize(oneByte{in}, 4096)
	for _, p := range ps {
		if _, err := io.WriteString(w, p.Label+": "); err != nil {
			return err
		}
		line, err := br.ReadSlice('\n')
		if err != nil && !errors.Is(err, io.EOF) || strings.Trim(string(line), " \t\r\n") != p.Want {
			return refusal{"typed_mismatch", "that is not what the op holds: nothing was signed"}
		}
	}
	return nil
}

// oneByte reads a byte at a time, so a reader of lines takes no more than it gives.
type oneByte struct{ io.Reader }

func (r oneByte) Read(p []byte) (int, error) { return r.Reader.Read(p[:min(1, len(p))]) }

// call is callWithin deadline.
func (l *laptop) call(in []byte, words ...string) ([]byte, error) {
	return l.callWithin(deadline, in, words...)
}

// callWithin is one box call: ssh with the pinned options, [-F config], DEST and the box CLI's fixed words, with in on its
// standard input (nil: none), for at most d. It returns ssh's standard output, of which it keeps maxReply+1
// bytes; ssh's standard error prints through escape.String.
func (l *laptop) callWithin(d time.Duration, in []byte, words ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), d)
	defer cancel()
	cmd := l.ssh(ctx, words...)
	if in != nil {
		cmd.Stdin = bytes.NewReader(in)
	}
	out, errw := &capped{max: maxReply + 1}, &escLines{w: l.errw}
	cmd.Stdout, cmd.Stderr = out, errw
	err := cmd.Run()
	errw.flush()
	switch {
	case ctx.Err() != nil:
		return nil, fmt.Errorf("ssh %s: no answer within %v", l.box, d)
	case err != nil && out.Len() == 0:
		return nil, fmt.Errorf("ssh %s: %v (this needs OpenSSH 8.7 or later)", l.box, err)
	}
	return out.Bytes(), nil // a refusal's reply comes with the box CLI's exit status 1
}

// ssh is a box call's ssh: the pinned options, [-F config], DEST and the box CLI's fixed words.
func (l *laptop) ssh(ctx context.Context, words ...string) *exec.Cmd {
	args := slices.Clone(sshPinned)
	if l.config != "" {
		args = append(args, "-F", l.config)
	}
	cmd := exec.CommandContext(ctx, "ssh", append(append(args, l.box, boxCLI), words...)...)
	cmd.WaitDelay = time.Second // a ProxyCommand child that keeps ssh's stderr open
	return cmd
}

// fetch is call for a stream too big to hold, audit export's tar (#133): read gets ssh's standard output as it comes,
// for at most fetchDeadline, and ssh's standard input is empty. It fails unless read took the stream and ssh exited 0.
func (l *laptop) fetch(read func(io.Reader) error, words ...string) error {
	ctx, cancel := context.WithTimeout(context.Background(), fetchDeadline)
	defer cancel()
	cmd := l.ssh(ctx, words...)
	errw := &escLines{w: l.errw}
	cmd.Stderr = errw
	out, err := cmd.StdoutPipe()
	if err == nil {
		err = cmd.Start()
	}
	if err != nil {
		return fmt.Errorf("ssh %s: %v", l.box, err)
	}
	rerr := read(out)
	if rerr != nil {
		cancel() // ssh need not send the rest
	}
	werr := cmd.Wait()
	errw.flush()
	switch {
	case errors.Is(ctx.Err(), context.DeadlineExceeded):
		return fmt.Errorf("ssh %s: no whole answer within %v", l.box, fetchDeadline)
	case rerr != nil:
		return rerr
	case werr != nil:
		return fmt.Errorf("ssh %s: %v (this needs OpenSSH 8.7 or later)", l.box, werr)
	}
	return nil
}

// sign is ssh-keygen's SSHSIG over msg under namespace by the approver key (§5.4 step 2): at most 1 KiB, as rootd
// takes it.
func (l *laptop) sign(msg []byte, namespace string) ([]byte, error) {
	out, errw := &capped{max: sshsig.MaxArmored + 1}, &escLines{w: l.errw}
	cmd := exec.Command("ssh-keygen", "-Y", "sign", "-n", namespace, "-f", l.key)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = bytes.NewReader(msg), out, errw
	err := cmd.Run()
	errw.flush()
	switch {
	case err != nil:
		return nil, fmt.Errorf("ssh-keygen -Y sign: %v", err)
	case out.Len() == 0 || out.Len() > sshsig.MaxArmored:
		return nil, errors.New("ssh-keygen -Y sign wrote no signature, or one over 1 KiB")
	}
	return out.Bytes(), nil
}

// headLine is one line of ~/.agentbox/heads (#133): saveHead writes it, and audit verify --heads reads it.
type headLine struct {
	Box      string `json:"box"`
	ID       string `json:"id"`
	H        string `json:"h"`
	Segment  int64  `json:"segment"`
	Seq      int64  `json:"seq"`
	Hash     string `json:"hash"`
	SignedAt int64  `json:"signedAt"`
}

// saveHead appends the heads line of one signature, {box, id, h, segment, seq, hash, signedAt}, to ~/.agentbox/heads
// (0600, in a 0700 dir) with one O_APPEND write, then fsyncs it (§5.4, #133). The caller sends the signature only once
// it returns nil. head is P's auditHead, or for a batch signature the BatchP's (#358).
func saveHead(box, id, h string, head approval.Head, at time.Time) error {
	line, err := json.Marshal(headLine{box, id, h, head.Segment, head.Seq, head.Hash, at.UnixMilli()})
	if err != nil {
		return err
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return err
	}
	dir := filepath.Join(home, ".agentbox")
	if err := os.Mkdir(dir, 0o700); err != nil && !errors.Is(err, fs.ErrExist) {
		return err
	}
	if fi, err := os.Lstat(dir); err != nil || !fi.IsDir() || fi.Mode().Perm() != 0o700 {
		return fmt.Errorf("%s must be a directory of mode 0700", dir)
	}
	f, err := os.OpenFile(filepath.Join(dir, "heads"), os.O_WRONLY|os.O_APPEND|os.O_CREATE|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return err
	}
	fi, err := f.Stat()
	if err == nil && (!fi.Mode().IsRegular() || fi.Mode().Perm() != 0o600) {
		err = fmt.Errorf("%s must be a regular file of mode 0600", f.Name())
	}
	if err == nil {
		_, err = f.Write(append(line, '\n'))
	}
	if err == nil {
		err = f.Sync()
	}
	return errors.Join(err, f.Close())
}

// readHeads reads a heads file: each line as saveHead writes it, byte for byte, with valid values and its LF. Any
// other line fails, with its number: the file is the laptop's only record of what the box showed.
func readHeads(b []byte) ([]headLine, error) {
	var out []headLine
	for i := 1; len(b) > 0; i++ {
		line, rest, ok := bytes.Cut(b, []byte("\n"))
		var l headLine
		err := json.Unmarshal(line, &l)
		c, _ := json.Marshal(l)
		if !ok || err != nil || !bytes.Equal(c, line) || !reDest.MatchString(l.Box) || !ids.Is(ids.Pending, l.ID) || !approval.ValidH(l.H) ||
			!approval.ValidH(l.Hash) || l.Segment < 1 || l.Segment > ops.MaxInt || l.Seq < 1 || l.Seq > ops.MaxInt || l.SignedAt < 0 ||
			l.SignedAt > ops.MaxInt {
			return nil, fmt.Errorf("line %d is not a heads line as agentbox approve writes it", i)
		}
		out, b = append(out, l), rest
	}
	return out, nil
}

// verifyHeads is audit verify --heads FILE (#133): the chain from l's box over ssh (its audit export), or in dir when
// local, then each head FILE saved for the box. A saved head must name a record of the chain: its seq in its segment,
// whose line has its hash. A head past the chain's end, in a segment the chain no longer has, or at another record
// fails, and so does a file with no head for the box. A head proves only the history before it.
func verifyHeads(l laptop, file, dir string, local bool) error {
	b, err := os.ReadFile(file)
	if err != nil {
		return fmt.Errorf("audit verify: %v", err)
	}
	all, err := readHeads(b)
	if err != nil {
		return fmt.Errorf("audit verify: %s: %v", file, err)
	}
	var mine []headLine
	want := map[uint64]bool{}
	for _, h := range all {
		if h.Box == l.box {
			mine = append(mine, h)
			want[uint64(h.Seq)] = true
		}
	}
	if len(mine) == 0 {
		return fmt.Errorf("audit verify: FAILED: %s holds no head saved for %s", file, l.box)
	}
	type at struct {
		seg  uint64
		hash string
	}
	found, end := map[uint64]at{}, uint64(0)
	each := func(seg uint64, r audit.Record, hash string) {
		if want[r.Seq] {
			found[r.Seq] = at{seg, hash}
		}
		end = r.Seq
	}
	var rep []audit.SegReport
	if local {
		rep, err = audit.WalkDir(dir, each)
	} else {
		err = l.fetch(func(r io.Reader) (err error) { rep, err = audit.WalkExport(r, each); return err }, "audit", "export")
	}
	if err := verifyReport(rep, err); err != nil {
		return err
	}
	newest, bad, top := rep[len(rep)-1].Seg, 0, mine[0] // top: the newest head
	for _, h := range mine {
		if h.Seq > top.Seq {
			top = h
		}
		f, ok := found[uint64(h.Seq)]
		var why string
		switch {
		case ok && f.seg != uint64(h.Segment):
			why = "the chain holds that seq in " + audit.SegName(f.seg)
		case ok && f.hash != h.Hash:
			why = "the chain holds another record at that seq"
		case ok:
			continue
		case uint64(h.Segment) > newest:
			why = "the chain no longer has that segment"
		default:
			why = fmt.Sprintf("it is past the chain's end, seq %d", end)
		}
		bad++
		fmt.Printf("audit verify: the head saved for %s, seq %d in %s: %s\n", h.ID, h.Seq, audit.SegName(uint64(h.Segment)), why)
	}
	switch n, seg := len(mine), audit.SegName(uint64(top.Segment)); {
	case bad > 0 && n == 1:
		return fmt.Errorf("audit verify: heads: FAILED: the 1 head saved for %s", l.box)
	case bad > 0:
		return fmt.Errorf("audit verify: heads: FAILED: %d of the %d heads saved for %s", bad, n, l.box)
	case n == 1:
		fmt.Printf("audit verify: heads: OK: the chain holds the 1 head saved for %s, at seq %d in %s\n", l.box, top.Seq, seg)
	default:
		fmt.Printf("audit verify: heads: OK: the chain holds the %d heads saved for %s, the newest at seq %d in %s\n", n, l.box, top.Seq, seg)
	}
	return nil
}

// capped keeps the first max bytes written to it and drops the rest, so a box can't fill the laptop's memory.
type capped struct {
	bytes.Buffer
	max int
}

func (c *capped) Write(p []byte) (int, error) {
	c.Buffer.Write(p[:min(len(p), max(c.max-c.Len(), 0))])
	return len(p), nil
}

// escLines writes what is written to it to w a line at a time, each through escape.String and then LF, a long line
// in rows of 4096 bytes: ssh's and ssh-keygen's standard error carry the box's bytes. A CR before the LF is the line's
// end too, as ssh writes it.
type escLines struct {
	w    io.Writer
	part []byte
}

func (e *escLines) Write(p []byte) (int, error) {
	e.part = append(e.part, p...)
	for {
		i, skip := bytes.IndexByte(e.part, '\n'), 1
		switch {
		case i < 0 && len(e.part) < 4096:
			return len(p), nil
		case i < 0 || i > 4096:
			i, skip = 4096, 0
		}
		s, _ := escape.String(strings.TrimSuffix(string(e.part[:i]), "\r"))
		io.WriteString(e.w, s+"\n")
		e.part = e.part[i+skip:]
	}
}

// flush writes a last line that ended with no LF.
func (e *escLines) flush() {
	if len(e.part) > 0 {
		s, _ := escape.String(string(e.part))
		io.WriteString(e.w, s+"\n")
		e.part = nil
	}
}
