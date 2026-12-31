package main

import (
	"bytes"
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"golang.org/x/crypto/ssh"

	"agentbox/internal/approval"
	"agentbox/internal/escape"
	"agentbox/internal/jcs"
	"agentbox/internal/ops"
	"agentbox/internal/render"
	"agentbox/internal/rootd"
	"agentbox/internal/sshsig"
)

const (
	regID  = "reg_01M90Q8680Y1Y2C05BDH67YDC0"
	srcOid = "abcdef0123456789abcdef0123456789abcdef01"
	dstOid = "0123456789abcdef0123456789abcdef01234567"
)

// laptopArgv is agentbox approve's arguments against the fake box. The key and the ssh config are relative to the
// rig's dir, so the argvs are the goldens'.
var laptopArgv = []string{"approve", "--box", "box", "--ssh-config", "test.conf", "--key", "approver", pendingID}

// rig is the laptop CLI against a fake box. PATH holds only bin: ssh, a stand-in that logs its argv to box/log,
// answers from box/get, box/approve, box/confirm and box/export, writes box/stderr to its standard error, exits with
// box/rc and keeps pending approve's standard input in box/sig. After the approval pending get answers from box/after1,
// box/after2 and so on, if there are any (after), and an op may have get, sig and after of its own, in box/ID (row);
// ssh-keygen, which logs its argv and runs the real one; and git, less, more and vi, which log their names and fail.
// HOME and the working dir are dir, which holds the approver key. A clear is asked for at once.
type rig struct {
	t        *testing.T
	dir, box string
	pub      ssh.PublicKey // the approver key's
}

func newRig(t *testing.T) *rig {
	keygen, err := exec.LookPath("ssh-keygen")
	if err != nil {
		if os.Getenv("CI") != "" {
			t.Fatal("CI needs ssh-keygen")
		}
		t.Skip("ssh-keygen not installed")
	}
	dir := t.TempDir()
	r := &rig{t: t, dir: dir, box: filepath.Join(dir, "box")}
	bin := filepath.Join(dir, "bin")
	for _, d := range []string{bin, r.box} {
		if err := os.Mkdir(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if b, err := exec.Command(keygen, "-q", "-t", "ed25519", "-N", "", "-C", "approver", "-f", filepath.Join(dir, "approver")).CombinedOutput(); err != nil {
		t.Fatalf("ssh-keygen: %v\n%s", err, b)
	}
	pub, err := os.ReadFile(filepath.Join(dir, "approver.pub"))
	if err != nil {
		t.Fatal(err)
	}
	if r.pub, err = sshsig.ParseKey(strings.TrimSpace(string(pub))); err != nil {
		t.Fatal(err)
	}
	// shell builtins and /bin/cat only: PATH holds nothing but bin
	scripts := map[string]string{
		"ssh": `F=` + r.box + `
printf 'ssh %s\n' "$*" >> "$F/log"
for id; do :; done; D=$F; [ ! -d "$F/$id" ] || D=$F/$id
rc=0; [ ! -f "$F/rc" ] || read -r rc < "$F/rc"
[ ! -f "$F/stderr" ] || /bin/cat "$F/stderr" >&2
case "$*" in
*" pending get --json --id "*)
	if [ ! -f "$D/sig" ] || [ ! -f "$D/after1" ]; then
		[ ! -f "$D/get" ] || /bin/cat "$D/get"
	else
		n=0; [ ! -f "$D/n" ] || read -r n < "$D/n"
		[ ! -f "$D/after$((n+1))" ] || n=$((n+1))
		echo "$n" > "$D/n"
		[ -s "$D/after$n" ] || exit 255
		/bin/cat "$D/after$n"
	fi ;;
*" pending approve --id "*) /bin/cat > "$D/sig"; [ ! -f "$F/approve" ] || /bin/cat "$F/approve" ;;
*" passkey confirm --json --reg-id "*) [ ! -f "$F/confirm" ] || /bin/cat "$F/confirm" ;;
*" audit export") [ ! -f "$F/export" ] || /bin/cat "$F/export" ;;
esac
exit "$rc"`,
		"ssh-keygen": `printf 'ssh-keygen %s\n' "$*" >> ` + r.box + `/log
exec ` + keygen + ` "$@"`,
	}
	for _, n := range []string{"git", "less", "more", "vi"} {
		scripts[n] = `echo ` + n + ` >> ` + r.box + `/log; exit 1`
	}
	for n, s := range scripts {
		if err := os.WriteFile(filepath.Join(bin, n), []byte("#!/bin/sh\n"+s+"\n"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for k, v := range map[string]string{"PATH": bin, "HOME": dir, "PAGER": "less", "GIT_PAGER": "less", "EDITOR": "vi", "AGENTBOX_BOX": "",
		"AGENTBOX_KEY": "", "AGENTBOX_TEST_APPROVE_ON_BOX": ""} {
		t.Setenv(k, v)
	}
	t.Chdir(dir)
	saved := boxDir
	boxDir = filepath.Join(dir, "no-rootd")
	t.Cleanup(func() { boxDir = saved })
	polls := clearPolls
	clearPolls = []time.Duration{0}
	t.Cleanup(func() { clearPolls = polls })
	r.set("approve", `{"ok":true,"state":"approved"}`+"\n")
	return r
}

// after makes answers what pending get says once the box took an approval, in this order, and the last of them from then on. For an
// empty one ssh fails.
func (r *rig) after(answers ...string) {
	r.t.Helper()
	old, _ := filepath.Glob(filepath.Join(r.box, "after*"))
	for _, f := range old {
		os.Remove(f)
	}
	for i, a := range answers {
		r.set(fmt.Sprint("after", i+1), a)
	}
}

// row makes id a pending op of its own: what pending get says of it, and what once the box took its approval.
func (r *rig) row(id, get string, after ...string) {
	r.t.Helper()
	os.RemoveAll(filepath.Join(r.box, id))
	if err := os.Mkdir(filepath.Join(r.box, id), 0o755); err != nil {
		r.t.Fatal(err)
	}
	r.set(id+"/get", get)
	for i, a := range after {
		r.set(fmt.Sprint(id, "/after", i+1), a)
	}
}

// set writes the fake box's file name.
func (r *rig) set(name, content string) {
	r.t.Helper()
	if err := os.WriteFile(filepath.Join(r.box, name), []byte(content), 0o644); err != nil {
		r.t.Fatal(err)
	}
}

// read is the fake box's file name, "" if there is none.
func (r *rig) read(name string) string {
	b, _ := os.ReadFile(filepath.Join(r.box, name))
	return string(b)
}

// run runs agentbox with args and typed on its standard input. It returns what it wrote to standard output and
// standard error, the error main would print and exit on, and each program it ran, with its argv.
func (r *rig) run(typed string, args ...string) (stdout, stderr string, calls []string, err error) {
	r.t.Helper()
	for _, n := range []string{"log", "sig", "n"} {
		os.Remove(filepath.Join(r.box, n))
	}
	tmp := r.t.TempDir()
	var f [3]*os.File
	for i, n := range []string{"in", "out", "err"} {
		if f[i], err = os.Create(filepath.Join(tmp, n)); err != nil {
			r.t.Fatal(err)
		}
		defer f[i].Close()
	}
	f[0].WriteString(typed)
	f[0].Seek(0, 0)
	in, out, errw := os.Stdin, os.Stdout, os.Stderr
	os.Stdin, os.Stdout, os.Stderr = f[0], f[1], f[2]
	err = run(args)
	os.Stdin, os.Stdout, os.Stderr = in, out, errw
	o, _ := os.ReadFile(f[1].Name())
	e, _ := os.ReadFile(f[2].Name())
	return string(o), string(e), slices.DeleteFunc(strings.Split(r.read("log"), "\n"), func(s string) bool { return s == "" }), err
}

// heads is the heads file, "" if there is none.
func (r *rig) heads() string {
	b, _ := os.ReadFile(filepath.Join(r.dir, ".agentbox", "heads"))
	return string(b)
}

// getLine is rootd's pending.get reply for p and plaintext as its encoder writes it (no HTML escaping, then LF), after
// edit changes it.
func getLine(t testing.TB, p approval.P, plaintext map[string]string, edit func(map[string]any)) string {
	t.Helper()
	c, err := p.Canonical()
	if err != nil {
		t.Fatal(err)
	}
	rep := map[string]any{"ok": true, "id": pendingID, "state": "pending", "h": approval.HashHex(c), "p": string(c), "plaintext": plaintext,
		"registryDigest": ops.Digest(), "related": false, "reason": "", "next": ""}
	if edit != nil {
		edit(rep)
	}
	var b bytes.Buffer
	e := json.NewEncoder(&b)
	e.SetEscapeHTML(false)
	if err := e.Encode(rep); err != nil {
		t.Fatal(err)
	}
	return b.String()
}

func hOf(t testing.TB, p approval.P) string {
	c, err := p.Canonical()
	if err != nil {
		t.Fatal(err)
	}
	return approval.HashHex(c)
}

// osInstallP is a task's os.pkg.install of hello (#737): its closure hash starts c1c2c3c4.
func osInstallP() approval.P {
	return taskP("os.pkg.install", map[string]any{"packages": []any{"hello"}}, map[string]any{"closureHash": "c1c2c3c4" + strings.Repeat("0", 56),
		"entries": []any{map[string]any{"op": "Inst", "package": "hello", "arch": "arm64", "old": "", "version": "2.10-3", "suite": "ubuntu/resolute",
			"key": strings.Repeat("0F", 20)}},
		"debs":    []any{map[string]any{"file": "hello_2.10-3_arm64.deb", "size": json.Number("54012"), "algo": "sha256", "hash": strings.Repeat("e", 64)}},
		"baseGen": json.Number("3"), "baseDpkg": strings.Repeat("d", 64), "endStateDigest": strings.Repeat("e", 64),
		"lists": map[string]any{"ubuntu/resolute": strings.Repeat("1", 64)}, "snapshot": "20261216T030000Z"})
}

func mergeP() approval.P {
	return taskP("repo.merge", map[string]any{"p": "app", "srcOid": srcOid, "dstOid": dstOid},
		map[string]any{"project": "app", "srcOid": srcOid, "dstOid": dstOid, "taintsMain": ""})
}

// clearP is a workspace clear (#949) with n high-risk items, of which mismatch don't match what they should be, and
// its diff.
func clearP(n, mismatch string) (approval.P, map[string]string) {
	const diff = "change .claude/settings.json\nadd 40 entries: node_modules/left-pad/"
	p := humanStarted("taint.clear", map[string]any{"subject": "workspace:claude#2", "contentId": "snap_01M90Q8680Y1Y2C05BDH67YDC1"},
		map[string]any{"epoch": json.Number("7"), "base": "", "treeDigest": strings.Repeat("7", 64), "controlPaths": json.Number("1"),
			"controlDigest": strings.Repeat("8", 64), "added": json.Number("40"), "changed": json.Number("1"), "deleted": json.Number("0"),
			"notShown": json.Number("0"), "gitMoves": json.Number("0"), "commits": json.Number("0"), "report": strings.Repeat("9", 64),
			"highRisk": json.Number(n), "mismatch": json.Number(mismatch), "diff": hashed(diff)})
	p.Agent = "claude"
	return p, map[string]string{"diff": diff}
}

func prP() (approval.P, map[string]string) {
	return taskP("gh.pr.create", map[string]any{"remote": "origin", "head": "refs/heads/agent/claude/x", "base": "main", "title": hashed("fix it"),
		"body": hashed("the body")}, prBound), map[string]string{"title": "fix it", "body": "the body"}
}

func allowP(secrets string) approval.P {
	return taskP("net.allow_domain", map[string]any{"host": "x.example", "port": json.Number("443"), "reason": "the docs"},
		map[string]any{"host": "x.example", "port": json.Number("443"), "agent": "claude", "secrets": json.Number(secrets)})
}

// humanStarted is a human-started P (#347): the admin alone in its chain, with no task, trace or agent.
func humanStarted(name string, args, bound map[string]any) approval.P {
	p := taskP(name, args, bound)
	p.Agent, p.Task, p.Trace, p.Chain = "", "", "", []string{"human:boxadmin"}
	return p
}

func confirmP(reg string) approval.P {
	return humanStarted("passkey.confirm", map[string]any{"regId": reg}, map[string]any{"regId": reg, "credIdHash": strings.Repeat("9", 64),
		"coseKeyHash": strings.Repeat("a", 64), "createdAt": json.Number("1764950000000"), "aaguid": "ea9b8d66-4d01-1d21-3ce4-b6b48cb575d4"})
}

// shown is what the CLI shows of p before its first prompt: render.Single's Doc through render.Pager.
func shown(t *testing.T, p approval.P, plaintext map[string]string) (string, render.Doc) {
	t.Helper()
	o, _ := ops.Lookup(p.Name)
	d, err := render.Single(o, &p, plaintext, false)
	if err != nil {
		t.Fatal(err)
	}
	var b strings.Builder
	if err := render.Pager(&b, strings.NewReader(""), d, 0, 0); err != nil {
		t.Fatal(err)
	}
	return b.String(), d
}

func golden(t *testing.T, name string) []string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	return strings.Split(strings.TrimSuffix(string(b), "\n"), "\n")
}

func approved(id string) string {
	return id + ": approved; ssh box " + boxCLI + " pending get --id " + id + " shows how it ends\n"
}

// #352: agentbox approve fetches P with ssh, shows it only through render.Single and render.Pager, asks its prompt,
// signs H with the real ssh-keygen and sends the signature. The ssh argvs and ssh-keygen's match the golden, and the
// signature the box got verifies with internal/sshsig over H under agentbox-approve-v1, by the approver key.
func TestLaptopApprove(t *testing.T) {
	want := golden(t, "approve.argv")
	r := newRig(t)
	p := mergeP()
	r.set("get", getLine(t, p, map[string]string{}, nil))
	out, stderr, calls, err := r.run(srcOid[:8]+"\n", laptopArgv...)
	if err != nil {
		t.Fatalf("%v\nstdout:\n%s\nstderr:\n%s", err, out, stderr)
	}
	if !slices.Equal(calls, want) {
		t.Errorf("the calls:\n%s\nwant\n%s", strings.Join(calls, "\n"), strings.Join(want, "\n"))
	}
	doc, d := shown(t, p, map[string]string{})
	if w := doc + d.Prompts[0].Label + ": " + approved(pendingID); out != w {
		t.Errorf("stdout:\n%s\nwant\n%s", out, w)
	}
	if i, err := sshsig.Verify(r.read("sig"), approval.Namespace, []byte(hOf(t, p)), []ssh.PublicKey{r.pub}); err != nil || i != 0 {
		t.Errorf("the signature the box got does not verify over H: %d, %v\n%s", i, err, r.read("sig"))
	}
	// the box's own refusal of the signature exits 1 with its word
	r.set("approve", `{"ok":false,"reason":"unknown_signer"}`+"\n")
	r.set("rc", "1")
	if _, _, calls, err := r.run(srcOid[:8]+"\n", laptopArgv...); err == nil || !strings.HasPrefix(err.Error(), "unknown_signer: ") || exitStatus(err) != 1 ||
		errors.Is(err, errUsage) || len(calls) != 3 {
		t.Errorf("a refused signature: %v, calls %q", err, calls)
	}
}

// #31: agentbox approve shows decide's label after the footer, before the prompt, under its fixed heading; it signs
// the same H with it or without it. A label that is not one of the three words with a p from 0 to 1 is bad_reply, with
// nothing shown or signed.
func TestLaptopSummary(t *testing.T) {
	r := newRig(t)
	p := mergeP()
	r.set("get", getLine(t, p, map[string]string{}, func(m map[string]any) { m["label"] = map[string]any{"choice": "suspicious", "p": 0.91} }))
	out, stderr, _, err := r.run(srcOid[:8]+"\n", laptopArgv...)
	if err != nil {
		t.Fatalf("%v\n%s\n%s", err, out, stderr)
	}
	doc, d := shown(t, p, map[string]string{})
	if w := doc + render.SummaryHead + "\n  suspicious (91%)\n" + d.Prompts[0].Label + ": " + approved(pendingID); out != w {
		t.Errorf("stdout:\n%s\nwant\n%s", out, w)
	}
	if i, err := sshsig.Verify(r.read("sig"), approval.Namespace, []byte(hOf(t, p)), []ssh.PublicKey{r.pub}); err != nil || i != 0 {
		t.Errorf("the signature is not over H: %d, %v", i, err)
	}
	r.set("get", getLine(t, p, map[string]string{}, func(m map[string]any) { m["label"] = map[string]any{"choice": "suspicious", "p": 9} }))
	if out, _, calls, err := r.run(srcOid[:8]+"\n", laptopArgv...); err == nil || !strings.HasPrefix(err.Error(), "bad_reply: ") || out != "" || len(calls) != 1 {
		t.Errorf("a label with p 9: %v, %q, calls %q", err, out, calls)
	}
}

// #951: the page of a tainted task's push says after the footer which workspace is tainted, by the approval's own epochs, and
// which command clears it; no other page has that line. A task that another agent's task started also has that agent's
// workspace in its set. The line changes nothing that is signed: with it or without it, the signature is over the same H.
func TestLaptopPushReview(t *testing.T) {
	r := newRig(t)
	ps, _ := replyBatch()
	push := func(epochs map[string]int64) approval.P {
		p := ps[0]
		epochs["task:"+p.Task] = 1
		p.TaintEpochs = epochs
		return p
	}
	own := push(map[string]int64{"workspace:claude#3": 7})
	pr, plain := prP()
	pr.TaintEpochs = own.TaintEpochs
	const review = "workspace:claude#3 is tainted, so no push policy covers this push. To clear it, on the box: agentbox taint review claude\n"
	for _, c := range []struct {
		name    string
		p       approval.P
		plain   map[string]string
		tainted bool
		summary string
	}{
		{"a tainted task's push", own, map[string]string{}, true, render.TaintedLine + "\n" + review},
		{"a clean task's push", own, map[string]string{}, false, ""},
		{"a tainted task's gh.pr.create", pr, plain, true, render.TaintedLine + "\n"},
		{"a push of a task that codex started", push(map[string]int64{"workspace:claude#3": 1, "workspace:codex#4": 5, "task:task_01JF0000000000000000000001": 1}),
			map[string]string{}, true, render.TaintedLine + "\n" + review},
		{"  ... whose own workspace was never tainted", push(map[string]int64{"workspace:claude#3": 0, "workspace:codex#4": 5}), map[string]string{}, true,
			render.TaintedLine + "\n"},
	} {
		r.set("get", getLine(t, c.p, c.plain, func(m map[string]any) { m["label"], m["tainted"] = nil, c.tainted }))
		out, stderr, _, err := r.run("yes\n", laptopArgv...)
		if err != nil {
			t.Fatalf("%s: %v\n%s\n%s", c.name, err, out, stderr)
		}
		doc, d := shown(t, c.p, c.plain)
		if w := unwrap(doc) + c.summary + d.Prompts[0].Label + ": " + approved(pendingID); unwrap(out) != w {
			t.Errorf("%s: stdout:\n%s\nwant\n%s", c.name, out, w)
		}
		if i, err := sshsig.Verify(r.read("sig"), approval.Namespace, []byte(hOf(t, c.p)), []ssh.PublicKey{r.pub}); err != nil || i != 0 {
			t.Errorf("%s: the signature is not over H: %d, %v", c.name, i, err)
		}
	}
}

// unwrap undoes the pager's wrapping of its long lines.
func unwrap(s string) string { return strings.ReplaceAll(s, "\n  | ", "") }

// #352: the checks before anything is shown. Each edit of the reply is refused with its word; none runs ssh-keygen or
// a second ssh, shows anything or writes a heads line.
func TestLaptopRefusals(t *testing.T) {
	r := newRig(t)
	p, plain := prP()
	good := getLine(t, p, plain, nil)
	c, _ := p.Canonical()
	var spaced bytes.Buffer
	json.Indent(&spaced, c, "", " ")
	batch := approval.BatchP{Name: "ask.batch", Shape: "push+pr", Remote: "origin", Members: []approval.Member{{Idx: 0, Name: "repo.push", H: hOf(t, p)},
		{Idx: 1, Name: "gh.pr.create", H: hOf(t, p)}}, Agent: p.Agent, Task: p.Task, Chain: p.Chain, Trace: p.Trace, AuditHead: p.AuditHead,
		Nonce: p.Nonce, ExpiresAt: p.ExpiresAt}
	bc, err := batch.Canonical()
	if err != nil {
		t.Fatal(err)
	}
	flip := func(s string, at int) string { b := []byte(s); b[at] ^= 1; return string(b) }
	digit := func(s string) string { // s with another last hex digit
		if s[63] == '0' {
			return s[:63] + "1"
		}
		return s[:63] + "0"
	}
	for _, c := range []struct {
		name, reply, word string
	}{
		{"one changed byte of p", getLine(t, p, plain, func(m map[string]any) { m["p"] = strings.Replace(m["p"].(string), `"base":"main"`, `"base":"maim"`, 1) }), "hash_mismatch"},
		{"one changed byte of h", getLine(t, p, plain, func(m map[string]any) { m["h"] = flip(m["h"].(string), 5) }), "hash_mismatch"},
		{"an h that is no H", getLine(t, p, plain, func(m map[string]any) { m["h"] = strings.ToUpper(m["h"].(string)) }), "hash_mismatch"},
		{"one changed byte of a plaintext", getLine(t, p, map[string]string{"title": "fix it", "body": "the bodz"}, nil), "hash_mismatch"},
		{"a plaintext of another length", getLine(t, p, map[string]string{"title": "fix it", "body": "the body "}, nil), "hash_mismatch"},
		{"a missing plaintext", getLine(t, p, map[string]string{"title": "fix it"}, nil), "hash_mismatch"},
		{"an extra plaintext", getLine(t, p, map[string]string{"title": "fix it", "body": "the body", "base": "main"}, nil), "hash_mismatch"},
		{"another digest", getLine(t, p, plain, func(m map[string]any) { m["registryDigest"] = strings.Repeat("0", 64) }), "registry_mismatch"},
		{"a digest with one other digit", getLine(t, p, plain, func(m map[string]any) { m["registryDigest"] = digit(ops.Digest()) }), "registry_mismatch"},
		{"a re-spaced p with a matching h", getLine(t, p, plain, func(m map[string]any) { m["p"], m["h"] = spaced.String(), approval.HashHex(spaced.Bytes()) }), "not_canonical"},
		{"two lines", good + good, "bad_reply"},
		{"no line end", strings.TrimSuffix(good, "\n"), "bad_reply"},
		{"a line over 4 MiB", getLine(t, p, plain, func(m map[string]any) { m["next"] = strings.Repeat("x", maxReply) }), "bad_reply"},
		{"a member the reply has not", getLine(t, p, plain, func(m map[string]any) { m["extra"] = 1 }), "bad_reply"},
		{"a name in another case", getLine(t, p, plain, func(m map[string]any) { m["H"] = m["h"]; delete(m, "h") }), "bad_reply"},
		{"a name twice", strings.Replace(good, `{"h":`, `{"h":"`+strings.Repeat("0", 64)+`","h":`, 1), "bad_reply"},
		{"no JSON", "nope\n", "bad_reply"},
		{"another id", getLine(t, p, plain, func(m map[string]any) { m["id"] = "pnd_01M90Q8680Y1Y2C05BDH67YDC0" }), "approval_stale"},
		{"another state", getLine(t, p, plain, func(m map[string]any) { m["state"] = "approved" }), "approval_stale"},
		{"an expired row", getLine(t, p, plain, func(m map[string]any) { m["state"], m["reason"] = "expired", "ASK_EXPIRED" }), "approval_stale"},
		{"members with a single's P", getLine(t, p, plain, func(m map[string]any) { m["members"] = []any{} }), "bad_reply"},
		{"an ask.batch's P with no members", getLine(t, p, map[string]string{}, func(m map[string]any) { m["p"], m["h"] = string(bc), approval.HashHex(bc) }), "bad_reply"},
		{"a P no template places", getLine(t, taskP("procedural.set", map[string]any{"body": hashed("x")}, map[string]any{}), map[string]string{"body": "x"}, nil), "render_refused"},
		{"the box's not_found", `{"ok":false,"reason":"not_found"}` + "\n", "not_found"},
		{"a reason the registry lists no reply for", `{"ok":false,"reason":"quota_fence","error":"wait"}` + "\n", "refused"},
	} {
		if !slices.Contains(ops.LaptopRefusals, c.word) && !slices.Contains(ops.HumanReplies, c.word) {
			t.Errorf("%s: %s is no word of the registry's", c.name, c.word)
		}
		r.set("get", c.reply)
		out, stderr, calls, err := r.run("yes\n", laptopArgv...)
		if err == nil || !strings.HasPrefix(err.Error(), c.word+": ") || exitStatus(err) != 1 || errors.Is(err, errUsage) {
			t.Errorf("%s: %v, want %s", c.name, err, c.word)
		}
		if len(calls) != 1 || !strings.HasPrefix(calls[0], "ssh ") || out != "" || r.heads() != "" {
			t.Errorf("%s: calls %q, stdout %q, stderr %q, heads %q", c.name, calls, out, stderr, r.heads())
		}
	}
	// the unedited reply passes
	r.set("get", good)
	if _, _, calls, err := r.run("yes\n", laptopArgv...); err != nil || len(calls) != 3 {
		t.Errorf("the reply as rootd sent it: %v, calls %q", err, calls)
	}
}

// #352: each Doc.Prompts entry must be typed as P holds it, around it only spaces, tabs and the line end, or nothing
// is signed. An op whose prompt needs a typed value takes no yes, and no typed value reaches the box.
func TestLaptopPrompts(t *testing.T) {
	r := newRig(t)
	add := humanStarted("approver.add", map[string]any{"name": "alice", "sshPub": "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIDtqJ7zOtqQtYqOo0CpvDXNlMhV3HeJDpjrASKGLWdop"},
		map[string]any{"name": "alice", "sshPub": "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIDtqJ7zOtqQtYqOo0CpvDXNlMhV3HeJDpjrASKGLWdop",
			"fingerprint": "SHA256:tAXFyTXI8xtDaujAEcwJslAYc9/6FKcUkd2Lw0xDhPo"})
	pr, plain := prP()
	normal, diff := clearP("0", "0")
	counted, _ := clearP("3", "0")
	risky, _ := clearP("51", "1")
	for _, c := range []struct {
		name  string
		p     approval.P
		plain map[string]string
		typed string
		ok    bool
	}{
		{"repo.merge, the OID's first 8 hex digits", mergeP(), nil, srcOid[:8] + "\n", true},
		{"  ... with spaces, tabs and CRLF around them", mergeP(), nil, " \t" + srcOid[:8] + " \t\r\n", true},
		{"  ... at the end of the input, with no line end", mergeP(), nil, srcOid[:8], true},
		{"  ... 7 digits", mergeP(), nil, srcOid[:7] + "\n", false},
		{"  ... 9 digits", mergeP(), nil, srcOid[:9] + "\n", false},
		{"  ... another OID's", mergeP(), nil, dstOid[:8] + "\n", false},
		{"  ... in upper case", mergeP(), nil, strings.ToUpper(srcOid[:8]) + "\n", false},
		{"  ... yes", mergeP(), nil, "yes\n", false},
		{"  ... nothing", mergeP(), nil, "", false},
		{"net.allow_domain with no workspace credentials: the host:port", allowP("0"), nil, "x.example:443\n", true},
		{"net.allow_domain with 2: the host:port, then the count", allowP("2"), nil, "x.example:443\n2\n", true},
		{"  ... another count", allowP("2"), nil, "x.example:443\n3\n", false},
		{"  ... only the host:port", allowP("2"), nil, "x.example:443\n", false},
		{"  ... another port", allowP("2"), nil, "x.example:80\n2\n", false},
		{"approver.add: the fingerprint's last 8 characters", add, nil, "Lw0xDhPo\n", true},
		{"  ... in another case", add, nil, "lw0xdhpo\n", false},
		// code-34, os-62 (#737): an os op's closure prefix, as P binds it
		{"os.pkg.install: the closure hash's first 8 hex digits", osInstallP(), nil, "c1c2c3c4\n", true},
		{"  ... a wrong closure prefix", osInstallP(), nil, "c1c2c3c5\n", false},
		{"  ... 7 digits", osInstallP(), nil, "c1c2c3c\n", false},
		{"  ... yes", osInstallP(), nil, "yes\n", false},
		{"gh.pr.create: yes", pr, plain, "yes\n", true},
		{"  ... y", pr, plain, "y\n", false},
		{"  ... YES", pr, plain, "YES\n", false},
		{"  ... yes and more", pr, plain, "yes please\n", false},
		// #949: a clear asks for the high-risk items, then for those that don't match, and for yes when there are none
		{"taint.clear with no high-risk item: yes", normal, diff, "yes\n", true},
		{"  ... 0", normal, diff, "0\n", false},
		// #955: so it takes no yes once an installed package changed
		{"taint.clear with 3 high-risk items: 3", counted, diff, "3\n", true},
		{"  ... 2", counted, diff, "2\n", false},
		{"  ... 03", counted, diff, "03\n", false},
		{"  ... yes", counted, diff, "yes\n", false},
		{"  ... an empty line", counted, diff, "\n", false},
		{"  ... nothing", counted, diff, "", false},
		{"taint.clear with 51 high-risk items, 1 of which doesn't match: 51, then 1", risky, diff, "51\n1\n", true},
		{"  ... 51, then 2", risky, diff, "51\n2\n", false},
		{"  ... only 51", risky, diff, "51\n", false},
		{"  ... 1, then 51", risky, diff, "1\n51\n", false},
		{"  ... 50, then 1", risky, diff, "50\n1\n", false},
		{"  ... 051, then 1", risky, diff, "051\n1\n", false},
		{"  ... yes, then yes", risky, diff, "yes\nyes\n", false},
	} {
		if c.plain == nil {
			c.plain = map[string]string{}
		}
		r.set("get", getLine(t, c.p, c.plain, nil))
		if r.after(); c.p.Name == "taint.clear" {
			r.after(endedRow(t, c.p, "executed", ""))
		}
		heads := r.heads()
		out, _, calls, err := r.run(c.typed, laptopArgv...)
		if c.ok != (err == nil) {
			t.Errorf("%s: %v", c.name, err)
			continue
		}
		if !c.ok {
			if !strings.HasPrefix(err.Error(), "typed_mismatch: ") || len(calls) != 1 || r.read("sig") != "" || r.heads() != heads {
				t.Errorf("%s: %v, calls %q", c.name, err, calls)
			}
			continue
		}
		_, d := shown(t, c.p, c.plain)
		for _, pr := range d.Prompts {
			if !strings.Contains(out, pr.Label+": ") {
				t.Errorf("%s: no prompt %q in\n%s", c.name, pr.Label, out)
			}
		}
		if c.p.Name == "taint.clear" { // #955: the report and its number are on the page
			for _, k := range []string{"report", "highRisk"} {
				if line := fmt.Sprintf("\nbound %s: %v\n", k, c.p.Bound[k]); !strings.Contains(out, line) {
					t.Errorf("%s: no line %q in\n%s", c.name, line, out)
				}
			}
		}
		// no typed value is sent: pending approve's fixed words, and on its stdin only the signature over H
		if i, err := sshsig.Verify(r.read("sig"), approval.Namespace, []byte(hOf(t, c.p)), []ssh.PublicKey{r.pub}); len(calls) != 3+map[bool]int{true: 1}[c.p.Name == "taint.clear"] ||
			calls[2] != "ssh "+strings.Join(sshPinned, " ")+" -F test.conf box "+boxCLI+" pending approve --id "+pendingID || i != 0 || err != nil {
			t.Errorf("%s: calls %q, %v", c.name, calls, err)
		}
	}
}

// endedRow is what pending get says of the row of p that ended in state for reason: its texts are gone.
func endedRow(t testing.TB, p approval.P, state, reason string) string {
	return getLine(t, p, map[string]string{}, func(m map[string]any) { m["state"], m["reason"] = state, reason })
}

// #910: agentbox approve waits for the end of a clear and says it in one line, with the exit status: that the workspace is clean, or why
// not and what to do. It asks until the row ended. An answer about another row, or about another P, says nothing about this one,
// and neither does a box that can't be reached. Then it stops, and names the command that shows the end.
func TestLaptopCleared(t *testing.T) {
	r := newRig(t)
	p, plain := clearP("0", "0")
	r.set("get", getLine(t, p, plain, nil))
	other, _ := clearP("3", "0")
	done := "done: workspace:claude#2 is clean\n"
	runs := []string{endedRow(t, p, "approved", ""), endedRow(t, p, "executing", "")}
	ask := "ssh " + strings.Join(sshPinned, " ") + " -F test.conf box " + boxCLI + " pending get --json --id " + pendingID
	for _, c := range []struct {
		name    string
		answers []string
		line    string
		asked   int
	}{
		{"at once", []string{endedRow(t, p, "executed", "")}, done, 1},
		{"after a while", append(slices.Clone(runs), endedRow(t, p, "executed", "")), done, 3},
		{"once the box answers again", []string{"", "nonsense\n", runs[1] + runs[1], `{"ok":false,"reason":"not_found"}` + "\n", endedRow(t, p, "executed", "")}, done, 5},
		{"another row, and another clear under the same id", []string{strings.Replace(endedRow(t, p, "executed", ""), pendingID, "pnd_01M90Q8680Y1Y2C05BDH67YDC9", 1), endedRow(t, other, "executed", ""),
			endedRow(t, p, "failed", "EFFECT_FAILED")}, "failed: EFFECT_FAILED: the workspace is still tainted: read rootd's journal, then review again\n", 3},
		{"an answer that isn't ok, and one that says less than the one before", []string{strings.Replace(endedRow(t, p, "executed", ""), `"ok":true`, `"ok":false`, 1), runs[1],
			`{"state":"executed"}` + "\n", endedRow(t, p, "refused", "STALE:cas_changed")}, "refused: STALE:cas_changed: a file changed after the review: review again\n", 4},
		{"BUSY", append(slices.Clone(runs), endedRow(t, p, "refused", "BUSY")),
			"refused: BUSY: a task, a session, a restore, a snapshot or another clear has the agent, the box runs an account step or a quota rescan, or rootd started again: end the task or session, or wait, then review again\n", 3},
		{"an approver that was removed", []string{endedRow(t, p, "denied", "STALE:signer_revoked")}, "denied: STALE:signer_revoked: review again\n", 1},
		{"an approval that expired", []string{endedRow(t, p, "expired", "ASK_EXPIRED")}, "expired: ASK_EXPIRED: review again\n", 1},
		{"an end with no reason", []string{endedRow(t, p, "refused", "")}, "refused: review again\n", 1},
		{"a reason that is no word", []string{endedRow(t, p, "refused", "\x1b[2Jdone: \u202e")}, "refused: \\u{001B}[2Jdone: \\u{202E}: review again\n", 1},
	} {
		r.after(c.answers...)
		out, stderr, calls, err := r.run("yes\n", laptopArgv...)
		if status := exitStatusOf(err); !strings.HasSuffix(out, ": "+c.line) || strings.Count(out, "\n"+strings.SplitAfter(c.line, ":")[0]) > 0 || status != map[bool]int{false: 1}[c.line == done] {
			t.Errorf("%s: exit %d, it says\n%s\nwant\n%s", c.name, status, out, c.line)
		}
		if len(calls) != 3+c.asked || slices.ContainsFunc(calls[3:], func(s string) bool { return s != ask }) {
			t.Errorf("%s: the calls:\n%s", c.name, strings.Join(calls, "\n"))
		}
		if !strings.Contains(stderr, "agentbox: approved; the box is clearing workspace:claude#2\n") {
			t.Errorf("%s: nobody knows what it waits for: %q", c.name, stderr)
		}
	}

	was := clearWait
	t.Cleanup(func() { clearWait = was })
	clearWait = 300 * time.Millisecond
	r.after(runs[1])
	out, _, _, err := r.run("yes\n", laptopArgv...)
	if want := ": no answer in time; ssh box " + boxCLI + " pending get --id " + pendingID + " shows how it ends\n"; !strings.HasSuffix(out, want) || exitStatusOf(err) != 1 {
		t.Errorf("a clear that doesn't end: %v, it says\n%s\nwant\n%s", err, out, want)
	}
}

// #963: the review of a workspace lists its notes, and its end says that the clear ends them and how to read them. That is for information:
// with no changed control path, the only thing that a person types for the review and its approval together is one yes, also with three
// notes, and the page that the approver signs is the one of a workspace with none.
func TestReviewNotesApprove(t *testing.T) {
	r := newRig(t)
	const rule, sums = "\n----------------------------------------\n", "changed control paths: 0; high-risk items: 0; content not shown: 0\ntainted branches: 0\n"
	const how = ": agentbox memory review --bound --agent claude --text\n"
	note := func(n int, state string) string {
		return fmt.Sprintf("fact_01JF%022d %s body %s 312 bytes title %s 24 bytes\n", n, state, strings.Repeat("4f", 32), strings.Repeat("9c", 32))
	}
	three := note(3, "active") + note(2, "forgotten") + note(1, "active")
	p, plain := clearP("0", "0")
	p.Args = map[string]any{"subject": "workspace:claude#3", "contentId": "snap_01KFMRX0000000000000000000"}
	p.Bound["controlPaths"], p.Bound["controlDigest"] = json.Number("0"), ""
	doc, d := shown(t, p, plain)
	if len(d.Prompts) != 1 || strings.Contains(doc, "note") || strings.Contains(doc, "fact") {
		t.Errorf("the approval asks %+v:\n%s", d.Prompts, doc)
	}
	for _, c := range []struct{ part, foot string }{
		{"== facts bound to this epoch: 0 ==\n", ""},
		{"== facts bound to this epoch: unknown: agentboxd doesn't answer ==\n", ""},
		{"== facts bound to this epoch: 1 ==\n" + note(1, "forgotten"), "this clear ends this note; to read it" + how},
		{"== facts bound to this epoch: 3 ==\n" + three, "this clear ends these 3 notes; to read them" + how},
	} {
		got := reviewBox(t, `{"added":1,"changed":0,"deleted":0,"notShown":0,"controlPaths":0,"controlDigest":"","highRisk":0}`,
			[]render.Part{{Name: rootd.NotesPart, Text: c.part}, {Name: "files", Text: "== files ==\nadd mode 0644, 0 bytes: x\nfact_1\n"}})
		out, _, _, err := r.run("", "taint", "review", "claude")
		want := "workspace:claude#3 is tainted since 2026-12-24T08:00:00Z (source: registry.npmjs.org:443), epoch 7\n" +
			"reviewed snapshot snap_01KFMRX0000000000000000000, base snap_01KF4DS0000000000000000000 (cleared 2026-12-17T09:12:44Z)\n" +
			"changed: 1 added, 0 changed, 0 deleted; content not shown: 0\ntainted branches: 0\n" + c.part + "== files ==\nadd mode 0644, 0 bytes: x\nfact_1" +
			rule + "workspace:claude#3, snapshot snap_01KFMRX0000000000000000000, epoch 7\n" + sums + c.foot +
			"pending " + reviewPending + ", expires 2026-12-24T10:15:00Z\n" + reviewPending + " waits for an approver's signature: on the laptop, run agentbox approve " + reviewPending + "\n"
		if unwrap(out) != want || err != nil {
			t.Errorf("the review: %v\n%s\nwant\n%s", err, unwrap(out), want)
		}
		if sent := got(); !slices.Equal(sent, []string{askLeft, `{"op":"taint.review","subject":"claude"}`, `{"pend":true}`}) {
			t.Errorf("rootd got %q", sent)
		}

		r.set("get", getLine(t, p, plain, nil))
		r.after(endedRow(t, p, "executed", ""))
		out, _, _, err = r.run("yes\n", laptopArgv...)
		if want := doc + d.Prompts[0].Label + ": done: workspace:claude#3 is clean\n"; out != want || err != nil {
			t.Errorf("the approval: %v\n%s\nwant\n%s", err, out, want)
		}
		if i, err := sshsig.Verify(r.read("sig"), approval.Namespace, []byte(hOf(t, p)), []ssh.PublicKey{r.pub}); err != nil || i != 0 {
			t.Errorf("the signature is not over H: %d, %v", i, err)
		}
	}
}

// exitStatusOf is the status that main exits with after err.
func exitStatusOf(err error) int {
	var code exitCode
	switch {
	case errors.As(err, &code):
		return int(code)
	case err != nil:
		return exitStatus(err)
	}
	return 0
}

// #910: agentbox approve asks for the end of a clear after 1, 2, 4 and 8 s, then every 15 s, for at most 3 minutes, and each reason
// that rootd ends one with has its sentence.
func TestLaptopClearedWaits(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		start := time.Now()
		var at []time.Duration
		over := clearPoll(func(d time.Duration) bool {
			at = append(at, time.Since(start))
			if left := clearWait - time.Since(start); d != min(deadline, left) || d <= 0 {
				t.Errorf("after %v an answer may take %v", time.Since(start), d)
			}
			return false
		})
		want := []time.Duration{time.Second, 3 * time.Second, 7 * time.Second, 15 * time.Second}
		for d := 30 * time.Second; d < 3*time.Minute; d += 15 * time.Second {
			want = append(want, d)
		}
		if over || !slices.Equal(at, want) || time.Since(start) > 3*time.Minute {
			t.Errorf("%v, asked after %v, want %v; %v in all", over, at, want, time.Since(start))
		}
	})
	reasons := []string{"AUDIT_UNAVAILABLE", "BUSY", "CACHE_PURGE_FAILED", "EFFECT_FAILED", "NESTED_SUBVOLUME", "NOT_FOUND_OR_NOT_OWNED", "STALE:cas_changed", "STALE:taint_moved"}
	if got := slices.Sorted(maps.Keys(clearReasons)); !slices.Equal(got, reasons) {
		t.Errorf("the reasons %q, want %q", got, reasons)
	}
	reasons = []string{"BROKER_UNAVAILABLE:git", "BUSY", "EFFECT_FAILED", "STALE:ref_moved", "STALE:taint_moved"} // and of the above, those that hold for a branch too
	if got := slices.Sorted(maps.Keys(branchReasons)); !slices.Equal(got, reasons) {
		t.Errorf("the reasons for a branch %q, want %q", got, reasons)
	}
}

// #959: agentbox approve takes several ids and has each op shown and signed on its own, in their order. It stops at the first that the
// human doesn't sign or the box doesn't have, and names it. A clear that had no effect stops nothing, but the exit status is 1. One whose
// branch is tainted again by now says so, and "is clean" needs the whole list. At its end it says what is still tainted, and which commands
// go on with that: the workspaces as the box had them after the last clear that ran, and the branches of each agent as it had them after
// the last one of that agent.
func TestLaptopApproveAll(t *testing.T) {
	r := newRig(t)
	const a, b, c = "pnd_01M90Q8680Y1Y2C05BDH67YDCA", "pnd_01M90Q8680Y1Y2C05BDH67YDCB", "pnd_01M90Q8680Y1Y2C05BDH67YDCC"
	const d, e = "pnd_01M90Q8680Y1Y2C05BDH67YDCD", "pnd_01M90Q8680Y1Y2C05BDH67YDCE"
	const x, y, ws, theirs = "ref:claude/app:refs/heads/agent/claude/x", "ref:claude/app:refs/heads/agent/claude/y", "workspace:claude#2", "workspace:codex#4"
	const theirX, theirY = "ref:codex/app:refs/heads/agent/codex/x", "ref:codex/app:refs/heads/agent/codex/y"
	of := map[string]string{a: x, b: y, c: ws, d: theirs, e: theirX}
	says := func(id, state, reason string, more map[string]any) string { // what the box has of id
		p, plain := clearP("0", "0")
		p.Args["subject"] = of[id]
		if id == d || id == e {
			p.Agent = "codex"
		}
		if isBranch(of[id]) {
			p.Args["contentId"] = strings.Repeat("a", 40)
		}
		if state != "pending" {
			clear(plain)
		}
		return getLine(t, p, plain, func(m map[string]any) {
			m["id"], m["state"], m["reason"] = id, state, reason
			maps.Copy(m, more)
		})
	}
	ran := func(id string, left ...string) string {
		return says(id, "executed", "", map[string]any{"left": append([]string{}, left...)})
	}
	const doneX, doneY, doneWS = "done: " + x + " is clean\n", "done: " + y + " is clean\n", "done: " + ws + " is clean\n"
	const clearedX, clearedWS = "done: " + x + " was cleared\n", "done: " + ws + " was cleared\n"
	const claude, codex, pi = "on the box: agentbox taint review claude\n", "on the box: agentbox taint review codex\n", "on the box: agentbox taint review pi\n"
	const unknown = "the box couldn't tell for everything, so more can be tainted: see agentbox status there\n"
	const not = ": typed_mismatch: that is not what the op holds: nothing was signed"
	left := func(subjects ...string) string { return "still tainted:\n  " + strings.Join(subjects, "\n  ") + "\n" }
	many := []string{y, "workspace:\x1b[2J", "ref:claude/a:refs/heads/main", "ref:claude/b:refs/heads/main", "ref:claude/c:refs/heads/main", theirs, "workspace:pi#6"}
	fifty := func(agent string) (l []string) { // as many as the box names
		for i := range 50 {
			l = append(l, fmt.Sprintf("ref:%s/app:refs/heads/agent/%[1]s/%02d", agent, i))
		}
		return l
	}
	runs := map[string][]string{"two agents": {a, d}, "two agents by turns": {a, e, b}, "many of two agents": {a, d}} // else a, b and c
	for _, k := range []struct {
		name, typed string
		box         map[string]string // what it says once a clear ended, or before that ("before "+id): else each ran, and codex's workspace is left
		out         string            // without the pages
		err         string            // "": none
		calls       string            // a: pending get of a, A: pending approve
	}{
		{"all of them", "yes\nyes\nyes\n", nil, doneX + doneY + doneWS + left(theirs) + codex, "", "aAabBbcCc"},
		{"no at the third", "yes\nyes\nno\n", nil, doneX + doneY + left(ws, theirs) + claude + codex, c + not, "aAabBbc"},
		{"no at the first", "no\nyes\nyes\n", nil, "", a + not, "a"},
		{"the input ends", "yes\n", nil, doneX + left(y, ws, theirs) + claude + codex, b + not, "aAab"},
		{"nothing is left", "yes\nyes\nyes\n", map[string]string{c: ran(c)}, doneX + doneY + doneWS, "", "aAabBbcCc"},
		{"one had no effect", "yes\nyes\nyes\n", map[string]string{b: says(b, "refused", "STALE:ref_moved", nil), c: ran(c, y)},
			doneX + "refused: STALE:ref_moved: the branch moved after the review, or it is gone: review again\n" + doneWS + left(y) + claude, "exit status 1", "aAabBbcCc"},
		{"none had", "yes\nyes\nyes\n", map[string]string{a: says(a, "refused", "BUSY", nil), b: says(b, "failed", "AUDIT_UNAVAILABLE", nil), c: says(c, "refused", "BUSY", nil)},
			"refused: BUSY: a push to the branch's repo, or a merge or an import into it, took over a minute, or rootd started again: wait, then review again\n" +
				"failed: AUDIT_UNAVAILABLE: auditd didn't answer: check agentbox-auditd, then review again\n" +
				"refused: BUSY: a task, a session, a restore, a snapshot or another clear has the agent, the box runs an account step or a quota rescan, or rootd started again: end the task or session, or wait, then review again\n", "exit status 1", "aAabBbcCc"},
		{"many are left, and more can be", "yes\nyes\nyes\n", map[string]string{c: says(c, "executed", "", map[string]any{"left": many, "leftMore": 300, "leftUnknown": true})},
			doneX + doneY + clearedWS + strings.Replace(left(many[:5]...), "\x1b", `\u{001B}`, 1) + "  and 302 more\n" + unknown + claude + codex + pi, "", "aAabBbcCc"},
		{"nothing is known", "yes\nyes\nyes\n", map[string]string{c: says(c, "executed", "", map[string]any{"left": []string{}, "leftUnknown": true})},
			doneX + doneY + clearedWS + unknown, "", "aAabBbcCc"},
		{"one is tainted again", "yes\nyes\nyes\n", map[string]string{b: says(b, "executed", "", map[string]any{"left": []string{y, ws, theirs}, "leftUnknown": true}), c: ran(c, y, theirs)},
			doneX + "done: " + y + " was cleared, and tainted again since: review again\n" + doneWS + left(y, theirs) + claude + codex, "", "aAabBbcCc"},
		{"two agents", "yes\nyes\n", nil, doneX + "done: " + theirs + " is clean\n" + left(y, ws) + claude, "", "aAadDd"},
		{"two agents by turns", "yes\nyes\nyes\n", map[string]string{e: says(e, "executed", "", map[string]any{"left": []string{theirY, theirs, ws}, "leftUnknown": true})},
			doneX + "done: " + theirX + " was cleared\n" + doneY + left(theirY, ws, theirs) + unknown + codex + claude, "", "aAaeEebBb"},
		{"many of two agents", "yes\nyes\n", map[string]string{a: says(a, "executed", "", map[string]any{"left": append(fifty("claude"), ws, theirs), "leftMore": 1}),
			d: says(d, "executed", "", map[string]any{"left": append(fifty("codex"), ws), "leftMore": 2})},
			clearedX + "done: " + theirs + " was cleared\n" + left(fifty("claude")[:5]...) + "  and 99 more\n" + claude + codex, "", "aAadDd"},
		{"the second is gone", "yes\nyes\nyes\n", map[string]string{"before " + b: `{"ok":false,"reason":"not_found"}` + "\n"}, doneX + left(y, ws, theirs) + claude + codex, b + ": not_found", "aAab"},
	} {
		box := map[string]string{a: ran(a, y, ws, theirs), b: ran(b, ws, theirs), c: ran(c, theirs), d: ran(d, ws)}
		maps.Copy(box, k.box)
		for id := range of {
			r.row(id, cmp.Or(box["before "+id], says(id, "pending", "", nil)), box[id])
		}
		all := runs[k.name]
		if all == nil {
			all = []string{a, b, c}
		}
		out, _, log, err := r.run(k.typed, append([]string{"approve", "--box", "box", "--ssh-config", "test.conf", "--key", "approver"}, all...)...)
		if k.err == "" && err != nil || k.err != "" && (!strings.HasPrefix(fmt.Sprint(err), k.err) || exitStatusOf(err) != 1) {
			t.Errorf("%s: %v, want %q", k.name, err, k.err)
		}
		says, calls := "", ""
		for l := range strings.Lines(out) {
			l = strings.TrimPrefix(l, "Type yes to approve: ")
			if slices.ContainsFunc([]string{"done: ", "refused: ", "failed: ", "still ", "  ref:", "  workspace:", "  and ", "the box ", "on the box: "}, func(p string) bool { return strings.HasPrefix(l, p) }) {
				says += l
			}
		}
		for _, l := range log {
			if id := l[len(l)-1:]; strings.Contains(l, " pending get ") {
				calls += strings.ToLower(id)
			} else if strings.Contains(l, " pending approve ") {
				calls += id
			}
		}
		if says != k.out || calls != k.calls {
			t.Errorf("%s: the calls %s, want %s; it says\n%s\nwant\n%s", k.name, calls, k.calls, says, k.out)
		}
		if k.err == "" && !strings.HasSuffix(out, k.out[strings.LastIndex(k.out, "done: "):]) {
			t.Errorf("%s: what is left is not the end of\n%s", k.name, out)
		}
	}
}

// #352: the CLI's arguments. DEST comes from --box or AGENTBOX_BOX and must be a host name or user@host; the key comes
// from --key or AGENTBOX_KEY; ids of the command's kind after the flags, each once, and one for passkey; no --yes. A usage error exits 2 and runs
// nothing; a refusal exits 1.
func TestLaptopArgs(t *testing.T) {
	r := newRig(t)
	r.set("get", getLine(t, mergeP(), map[string]string{}, nil))
	for _, args := range [][]string{
		{"approve"},
		{"approve", "--box", "box", "--key", "approver"},
		{"approve", "--box", "box", "--key", "approver", pendingID, pendingID},
		{"approve", "--box", "box", "--key", "approver", pendingID, regID},
		{"approve", "--box", "box", "--key", "approver", pendingID, "pnd_01M90Q8680Y1Y2C05BDH67YDC9", pendingID},
		{"approve", "--box", "box", "--key", "approver", pendingID, "--ssh-config", "x"},
		{"approve", "--box", "box", "--key", "approver", "--yes", pendingID},
		{"approve", "--box", "box", "--key", "approver", "pnd_01M90Q8680Y1Y2C05BDH67YDBz"},
		{"approve", "--box", "box", "--key", "approver", regID},
		{"approve", "--box", "box", "--key", "approver", "task_01JF0000000000000000000000"},
		{"approve", "--key", "approver", pendingID},
		{"approve", "--box", "box", pendingID},
		{"approve", "--box", "box", "--key", "", pendingID},
		{"approve", "--box", "-oProxyCommand=touch /tmp/x", "--key", "approver", pendingID},
		{"approve", "--box", "box:22", "--key", "approver", pendingID},
		{"approve", "--box", "a b", "--key", "approver", pendingID},
		{"approve", "--box", ".box", "--key", "approver", pendingID},
		{"approve", "--box", "box\n", "--key", "approver", pendingID},
		{"approve", "--box", "a" + strings.Repeat("b", 254), "--key", "approver", pendingID},
		{"passkey"},
		{"passkey", "confirm", "--box", "box", "--key", "approver", pendingID},
		{"passkey", "confirm", "--box", "box", "--key", "approver"},
		{"passkey", "confirm", "--box", "box", "--key", "approver", regID, "reg_01M90Q8680Y1Y2C05BDH67YDC9"},
	} {
		if _, _, calls, err := r.run("", args...); !errors.Is(err, errUsage) || len(calls) != 0 {
			t.Errorf("%q: %v, calls %q", args, err, calls)
		}
	}
	// what each run gives ssh and ssh-keygen: DEST from the flag, then the environment; -F only with --ssh-config
	for _, c := range []struct {
		env              map[string]string
		args             []string
		dest, key, flagF string
	}{
		{nil, []string{"--box", "boxadmin@box-1.example", "--key", "approver"}, "boxadmin@box-1.example", "approver", ""},
		{nil, []string{"--box", "b", "--key", "approver", "--ssh-config", "c.conf"}, "b", "approver", "-F c.conf "},
		{map[string]string{"AGENTBOX_BOX": "envbox", "AGENTBOX_KEY": "approver"}, nil, "envbox", "approver", ""},
		{map[string]string{"AGENTBOX_BOX": "envbox", "AGENTBOX_KEY": "nokey"}, []string{"--box", "flagbox", "--key", "approver"}, "flagbox", "approver", ""},
		{nil, []string{"--box", "a" + strings.Repeat("b", 253), "--key", "approver"}, "a" + strings.Repeat("b", 253), "approver", ""},
	} {
		for k, v := range c.env {
			t.Setenv(k, v)
		}
		_, _, calls, err := r.run(srcOid[:8]+"\n", append(append([]string{"approve"}, c.args...), pendingID)...)
		for k := range c.env {
			t.Setenv(k, "")
		}
		pin := "ssh " + strings.Join(sshPinned, " ") + " " + c.flagF + c.dest + " " + boxCLI + " pending "
		if err != nil || len(calls) != 3 || !strings.HasPrefix(calls[0], pin+"get ") || calls[1] != "ssh-keygen -Y sign -n agentbox-approve-v1 -f "+c.key ||
			!strings.HasPrefix(calls[2], pin+"approve ") {
			t.Errorf("%q %v: %v, calls %q", c.args, c.env, err, calls)
		}
	}
	// a key ssh-keygen can't read signs nothing and sends nothing: exit 1
	heads := r.heads()
	_, stderr, calls, err := r.run(srcOid[:8]+"\n", "approve", "--box", "box", "--key", "nokey", pendingID)
	if err == nil || errors.Is(err, errUsage) || exitStatus(err) != 1 || len(calls) != 2 || r.heads() != heads {
		t.Errorf("a missing key: %v, calls %q, stderr %q", err, calls, stderr)
	}
	// ssh that fails with no answer: exit 1, its stderr shown
	r.set("rc", "255")
	r.set("get", "")
	r.set("stderr", "ssh: connect to host box port 22: Connection refused\n")
	if _, stderr, calls, err := r.run("", laptopArgv...); err == nil || !strings.Contains(err.Error(), "OpenSSH 8.7") || exitStatus(err) != 1 ||
		len(calls) != 1 || stderr != "ssh: connect to host box port 22: Connection refused\n" {
		t.Errorf("ssh fails: %v, calls %q, stderr %q", err, calls, stderr)
	}
}

// #352: where /run/agentbox-rootd exists, agentbox approve and passkey confirm refuse and run nothing, unless
// AGENTBOX_TEST_APPROVE_ON_BOX=1: the box holds no approver key. #736: like every test hook, it needs the test-box file.
func TestLaptopOnBox(t *testing.T) {
	r := newRig(t)
	r.set("get", getLine(t, mergeP(), map[string]string{}, nil))
	boxDir = r.box // it exists
	saved := testBox
	t.Cleanup(func() { testBox = saved })
	testBox = filepath.Join(t.TempDir(), "test-box")
	for _, v := range []string{"", "0", "true", "yes", " 1", "1"} { // 1 too: no test-box file yet
		t.Setenv("AGENTBOX_TEST_APPROVE_ON_BOX", v)
		for _, args := range [][]string{laptopArgv, {"passkey", "confirm", "--box", "box", "--key", "approver", regID}, {"approve", "--nope"}} {
			_, _, calls, err := r.run(srcOid[:8]+"\n", args...)
			if err == nil || errors.Is(err, errUsage) || exitStatus(err) != 1 || !strings.Contains(err.Error(), "this is a box") || len(calls) != 0 {
				t.Errorf("AGENTBOX_TEST_APPROVE_ON_BOX=%q %q: %v, calls %q", v, args, err, calls)
			}
		}
	}
	if err := os.WriteFile(testBox, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, _, calls, err := r.run(srcOid[:8]+"\n", laptopArgv...); err != nil || len(calls) != 3 {
		t.Errorf("AGENTBOX_TEST_APPROVE_ON_BOX=1 on a test box: %v, calls %q", err, calls)
	}
}

// #352: everything the CLI writes to its standard output and standard error, and the error main prints, holds only
// printable characters and LF: P's agent text through render, and ssh's standard error, which carries the box's bytes,
// the box's refusal words and its detail through escape.String.
func TestLaptopEscapes(t *testing.T) {
	r := newRig(t)
	bad := "x\x1b[2J\x1b]52;c;ZXZpbA==\x07\u009b\u202e\u2066\u200b\u2028\ufeff\U000E0001\u0336\u3164\u2800\ufe0f\t\r\x00"
	r.set("stderr", "Warning: "+bad+"\nno line end "+bad)
	p := taskP("gh.pr.create", map[string]any{"remote": "origin", "head": "refs/heads/agent/claude/x", "base": "main", "title": hashed(bad),
		"body": hashed(bad + "\n" + bad)}, prBound)
	plain := map[string]string{"title": bad, "body": bad + "\n" + bad}
	clean := func(name, s string) {
		for _, c := range s {
			if c != '\n' && !escape.Passes(c) {
				t.Errorf("%s: %U in\n%s", name, c, s)
				return
			}
		}
	}
	for _, c := range []struct{ name, reply, approve string }{
		{"an approval", getLine(t, p, plain, nil), `{"ok":true,"state":"approved"}` + "\n"},
		{"the box's refusal of the signature", getLine(t, p, plain, nil), `{"ok":false,"reason":"` + "bad\\u001b[2J\\u009b" + `","error":"` + "\\u202e\\t" + `"}` + "\n"},
		{"the box's refusal of the fetch", `{"ok":false,"reason":"x\u001b[2J\u009b\u202e","error":"\u2066\t"}` + "\n", ""},
		{"an edited p", getLine(t, p, plain, func(m map[string]any) { m["p"] = bad }), ""},
		{"another state", getLine(t, p, plain, func(m map[string]any) { m["state"] = bad }), ""},
	} {
		r.set("get", c.reply)
		r.set("approve", c.approve)
		out, stderr, _, err := r.run("yes\n", laptopArgv...)
		clean(c.name+": stdout", out)
		clean(c.name+": stderr", stderr)
		if err != nil {
			clean(c.name+": the error", printable(err.Error()))
		}
		if c.name == "an approval" && (err != nil || !strings.Contains(stderr, `Warning: x\u{001B}[2J`) || !strings.Contains(stderr, "no line end x") ||
			!strings.Contains(out, "untrusted text")) {
			t.Errorf("%s: %v\nstdout:\n%s\nstderr:\n%s", c.name, err, out, stderr)
		}
	}
}

// #352: the CLI runs no program but ssh and ssh-keygen: with PAGER, GIT_PAGER and EDITOR set and stand-ins for git,
// less, more and vi first on PATH, an approval, a refusal and a prompt mismatch run none of them.
func TestLaptopExecs(t *testing.T) {
	r := newRig(t)
	pr, plain := prP()
	for _, c := range []struct{ reply, typed string }{
		{getLine(t, pr, plain, nil), "yes\n"},
		{getLine(t, mergeP(), map[string]string{}, nil), srcOid[:8] + "\n"},
		{getLine(t, mergeP(), map[string]string{}, nil), "yes\n"},
		{getLine(t, mergeP(), map[string]string{}, func(m map[string]any) { m["h"] = strings.Repeat("0", 64) }), ""},
	} {
		r.set("get", c.reply)
		r.run(c.typed, laptopArgv...)
		calls := r.read("log")
		for _, l := range strings.Split(strings.TrimSpace(calls), "\n") {
			if prog, _, _ := strings.Cut(l, " "); prog != "ssh" && prog != "ssh-keygen" {
				t.Errorf("it ran %s:\n%s", prog, calls)
			}
		}
	}
	if _, err := os.Stat(filepath.Join(r.box, "log")); err != nil {
		t.Fatal("nothing ran")
	}
}

// #352: before the signature is sent, the CLI appends {box, id, h, segment, seq, hash, signedAt} from P's auditHead
// to ~/.agentbox/heads (0600 in 0700), one line per signature. A P whose head is malformed is refused before
// ssh-keygen, and a heads file it can't write sends nothing.
func TestLaptopHeads(t *testing.T) {
	r := newRig(t)
	p := mergeP()
	r.set("get", getLine(t, p, map[string]string{}, nil))
	line := func(at int64) string {
		return fmt.Sprintf(`{"box":"box","id":"%s","h":"%s","segment":1,"seq":2,"hash":"%s","signedAt":%d}`+"\n", pendingID, hOf(t, p),
			strings.Repeat("5", 64), at)
	}
	var lines []string
	for range 2 {
		before := time.Now().UnixMilli()
		if _, _, _, err := r.run(srcOid[:8]+"\n", laptopArgv...); err != nil {
			t.Fatal(err)
		}
		after := time.Now().UnixMilli()
		h := r.heads()
		var got struct{ SignedAt int64 }
		last := h[strings.LastIndex(strings.TrimSuffix(h, "\n"), "\n")+1:]
		if err := json.Unmarshal([]byte(last), &got); err != nil || got.SignedAt < before || got.SignedAt > after {
			t.Fatalf("heads %q: %v", h, err)
		}
		if lines = append(lines, line(got.SignedAt)); h != strings.Join(lines, "") {
			t.Errorf("heads:\n%s\nwant\n%s", h, strings.Join(lines, ""))
		}
	}
	for path, want := range map[string]os.FileMode{filepath.Join(r.dir, ".agentbox"): os.ModeDir | 0o700, filepath.Join(r.dir, ".agentbox", "heads"): 0o600} {
		if fi, err := os.Lstat(path); err != nil || fi.Mode() != want {
			t.Errorf("%s: %v, %v", path, fi.Mode(), err)
		}
	}
	// a malformed head: seq 0, its h matching its bytes, is no P, refused before ssh-keygen
	q := p
	q.AuditHead.Seq = 0
	b, _ := json.Marshal(q)
	bad, err := jcs.Canonical(b)
	if err != nil {
		t.Fatal(err)
	}
	r.set("get", getLine(t, p, map[string]string{}, func(m map[string]any) { m["p"], m["h"] = string(bad), approval.HashHex(bad) }))
	before := r.heads()
	if _, _, calls, err := r.run(srcOid[:8]+"\n", laptopArgv...); err == nil || !strings.HasPrefix(err.Error(), "not_canonical: ") || len(calls) != 1 || r.heads() != before {
		t.Errorf("a malformed head: %v, calls %q", err, calls)
	}
	// a heads file it can't write: the signature is made, nothing is sent, exit 1
	r.set("get", getLine(t, p, map[string]string{}, nil))
	heads := filepath.Join(r.dir, ".agentbox", "heads")
	for name, setup := range map[string]func(){
		"a read-only file":   func() { os.Chmod(heads, 0o400) },
		"a group-read file":  func() { os.Chmod(heads, 0o640) },
		"a dir 0755":         func() { os.Chmod(filepath.Dir(heads), 0o755) },
		"a symlink":          func() { os.Rename(heads, heads+".real"); os.Symlink(heads+".real", heads) },
		"a dir in its place": func() { os.Remove(heads); os.Mkdir(heads, 0o700) },
		"a file in the dir's place": func() {
			os.RemoveAll(filepath.Dir(heads))
			os.WriteFile(filepath.Dir(heads), nil, 0o600)
		},
	} {
		os.RemoveAll(filepath.Dir(heads))
		os.Mkdir(filepath.Dir(heads), 0o700)
		os.WriteFile(heads, []byte(line(1)), 0o600)
		setup()
		_, _, calls, err := r.run(srcOid[:8]+"\n", laptopArgv...)
		if err == nil || !strings.Contains(err.Error(), "nothing was sent") || exitStatus(err) != 1 || len(calls) != 2 || !strings.HasPrefix(calls[1], "ssh-keygen ") {
			t.Errorf("%s: %v, calls %q", name, err, calls)
		}
		os.Chmod(filepath.Dir(heads), 0o700)
		os.Chmod(heads, 0o600)
	}
}

// #352: agentbox passkey confirm asks the box's passkey confirm for the registration's P, then approves it as approve
// does: the argvs match the golden, the AAGUID and the registration time show, and the signature verifies over its H.
// A P that is not that registration's, or not the H the box's confirm answered, is refused.
func TestLaptopPasskeyConfirm(t *testing.T) {
	want := golden(t, "passkey-confirm.argv")
	r := newRig(t)
	p := confirmP(regID)
	r.set("get", getLine(t, p, map[string]string{}, nil))
	r.set("confirm", `{"ok":true,"pending":"`+pendingID+`","h":"`+hOf(t, p)+`"}`+"\n")
	args := []string{"passkey", "confirm", "--box", "box", "--ssh-config", "test.conf", "--key", "approver", regID}
	out, stderr, calls, err := r.run("yes\n", args...)
	if err != nil {
		t.Fatalf("%v\n%s\n%s", err, out, stderr)
	}
	if !slices.Equal(calls, want) {
		t.Errorf("the calls:\n%s\nwant\n%s", strings.Join(calls, "\n"), strings.Join(want, "\n"))
	}
	doc, _ := shown(t, p, map[string]string{})
	if !strings.HasPrefix(out, doc) || !strings.Contains(doc, "\nbound aaguid: ea9b8d66-4d01-1d21-3ce4-b6b48cb575d4\n") ||
		!strings.Contains(doc, "\nbound createdAt: 1764950000000\n") || !strings.HasSuffix(out, approved(pendingID)) {
		t.Errorf("stdout:\n%s", out)
	}
	if i, err := sshsig.Verify(r.read("sig"), approval.Namespace, []byte(hOf(t, p)), []ssh.PublicKey{r.pub}); err != nil || i != 0 {
		t.Errorf("the signature does not verify: %v", err)
	}
	other := confirmP("reg_01M90Q8680Y1Y2C05BDH67YDC1")
	for _, c := range []struct{ name, confirm, get, word string }{
		{"another registration's P", `{"ok":true,"pending":"` + pendingID + `","h":"` + hOf(t, other) + `"}` + "\n", getLine(t, other, map[string]string{}, nil), "approval_stale"},
		{"another H than the confirm's", `{"ok":true,"pending":"` + pendingID + `","h":"` + strings.Repeat("0", 64) + `"}` + "\n", getLine(t, p, map[string]string{}, nil), "approval_stale"},
		{"another op", `{"ok":true,"pending":"` + pendingID + `","h":"` + hOf(t, mergeP()) + `"}` + "\n", getLine(t, mergeP(), map[string]string{}, nil), "approval_stale"},
		{"no pending id", `{"ok":true,"pending":"task_01JF0000000000000000000000","h":"` + hOf(t, p) + `"}` + "\n", "", "bad_reply"},
		{"the box's no_window", `{"ok":false,"reason":"no_window"}` + "\n", "", "no_window"},
		{"two lines", `{"ok":true}` + "\n" + `{"ok":true}` + "\n", "", "bad_reply"},
	} {
		r.set("confirm", c.confirm)
		r.set("get", c.get)
		_, _, calls, err := r.run("yes\n", args...)
		if err == nil || !strings.HasPrefix(err.Error(), c.word+": ") || slices.ContainsFunc(calls, func(s string) bool { return strings.Contains(s, "ssh-keygen") || strings.Contains(s, " approve ") }) {
			t.Errorf("%s: %v, calls %q", c.name, err, calls)
		}
	}
}

// FuzzPendingReply: checkReply on any bytes never panics, refuses with one of its words, and passes only a reply for
// the asked id, pending, with the CLI's registry digest, whose p hashes to h and is P's canonical JSON, whose plaintext
// holds exactly P's texts, and whose Doc renders with only printable lines and at least one prompt.
func FuzzPendingReply(f *testing.F) {
	pr, plain := prP()
	risky, diff := clearP("51", "1")
	for _, s := range []string{
		getLine(f, mergeP(), map[string]string{}, nil),
		getLine(f, risky, diff, nil),
		getLine(f, pr, plain, nil),
		getLine(f, allowP("2"), map[string]string{}, nil),
		getLine(f, confirmP(regID), map[string]string{}, nil),
		getLine(f, pr, map[string]string{"title": "fix it", "body": "the body", "base": "main"}, nil),
		getLine(f, pr, plain, func(m map[string]any) { m["members"] = []any{} }),
		`{"ok":false,"reason":"not_found"}` + "\n",
		"{}\n",
	} {
		f.Add([]byte(s))
	}
	words := append(slices.Clone(ops.LaptopRefusals), "approval_stale")
	f.Fuzz(func(t *testing.T, out []byte) {
		ck, err := checkReply(out, pendingID)
		rep, d := ck.rep, ck.doc
		if err != nil {
			var r refusal
			if !errors.As(err, &r) || !slices.Contains(words, r.word) && (rep.OK || !slices.Contains(ops.HumanReplies, r.word)) {
				t.Fatalf("not a refusal with one of the registry's words: %v", err)
			}
			return
		}
		if ck.bp != nil { // a batch: its BatchP's own bytes, a page for each member it lists, its namespace and no text of its own
			c, cerr := ck.bp.Canonical()
			if cerr != nil || string(c) != rep.P || approval.HashHex(c) != rep.H || len(d.Pages) != len(ck.bp.Members) || ck.ns != approval.BatchNamespace ||
				len(rep.Plaintext) != 0 || ck.head != ck.bp.AuditHead || len(d.Prompts) == 0 {
				t.Fatalf("passed a batch it must refuse: %q", out)
			}
			return
		}
		p := ck.p
		c, cerr := p.Canonical()
		if bytes.Count(out, []byte("\n")) != 1 || out[len(out)-1] != '\n' || len(out) > maxReply || rep.ID != pendingID || rep.State != "pending" ||
			rep.RegistryDigest != ops.Digest() || approval.HashHex([]byte(rep.P)) != rep.H || cerr != nil || string(c) != rep.P || len(d.Prompts) == 0 {
			t.Fatalf("passed a reply it must refuse: %q", out)
		}
		texts := 0
		for _, m := range []map[string]any{p.Args, p.Bound} {
			for k, v := range m {
				if h, ok := v.(approval.Hashed); ok {
					texts++
					if s := rep.Plaintext[k]; approval.HashHex([]byte(s)) != h.SHA256 || int64(len(s)) != h.Len {
						t.Fatalf("a text that is not the one P hashes passed: %q", out)
					}
				}
			}
		}
		if texts < len(rep.Plaintext) {
			t.Fatalf("a text P doesn't hash passed: %q", out)
		}
		for _, l := range slices.Concat(d.Header, d.Fields, d.Text, d.Footer) {
			if _, flagged := escape.String(l); flagged || strings.Contains(l, "\n") {
				t.Fatalf("a Doc line that is not printable: %q", l)
			}
		}
	})
}

// #360 TestUndoReplySize, the laptop's half: an undo's P whose diff is 1 MiB of names of '<', or of backslashes,
// which JSON doubles, makes a pending.get line under the 4 MiB the CLI reads, and agentbox approve checks it, shows its
// diff through the pager and signs it.
func TestUndoReplySize(t *testing.T) {
	r := newRig(t)
	for _, ch := range []string{"<", `\`} {
		var b strings.Builder
		for i := 0; b.Len() < 1<<20-300; i++ {
			fmt.Fprintf(&b, "delete %s%05d\n", strings.Repeat(ch, 240), i)
		}
		diff := b.String() + "and 9 more lines, not shown: the diff stops at 1 MiB"
		p := humanStarted("workspace.restore", map[string]any{"id": "snap_01M90Q8680Y1Y2C05BDH67YDC1"}, map[string]any{"agent": "claude",
			"createdBy": "task_01M90Q8680Y1Y2C05BDH67YDC2", "kind": "task-start", "snapshotTaint": json.Number("0"), "afterTaint": json.Number("0"),
			"preRestore": "snap_01M90Q8680Y1Y2C05BDH67YDC3", "treeDigest": strings.Repeat("7", 64), "currentDigest": strings.Repeat("8", 64),
			"controlPaths": json.Number("0"), "deletes": json.Number("4400"), "adds": json.Number("0"), "changes": json.Number("0"), "diff": hashed(diff)})
		p.Agent = "claude"
		line := getLine(t, p, map[string]string{"diff": diff}, nil)
		r.set("get", line)
		out, _, _, err := r.run("yes\n", laptopArgv...)
		if len(line) >= maxReply || len(diff) > 1<<20 || err != nil || !strings.Contains(out, `    "delete `+strings.Repeat(ch, 64)) ||
			!strings.Contains(out, `    "and 9 more lines, not shown: the diff stops at 1 MiB"`) || r.read("sig") == "" {
			t.Errorf("%s names: a %d-byte line: %v", ch, len(line), err)
		}
	}
}

// batchLine is rootd's pending.get reply for a batch of ps, with the members' texts plain, as rootd builds it (#358):
// each member's P in its place, and the BatchP over their H values.
func batchLine(t *testing.T, shape string, ps []approval.P, plain []map[string]string, edit func(m map[string]any)) (string, approval.BatchP) {
	t.Helper()
	bp := approval.BatchP{Name: "ask.batch", Shape: shape, Remote: "origin", Agent: "claude", Task: ps[0].Task, Chain: ps[0].Chain, Trace: ps[0].Trace,
		AuditHead: approval.Head{Segment: 3, Seq: 9, Hash: strings.Repeat("7", 64)}, Nonce: strings.Repeat("cd", 16), ExpiresAt: ps[0].ExpiresAt}
	var ms []any
	for k := range ps {
		ps[k].Batch = &approval.Batch{ID: pendingID, Idx: int64(k), N: int64(len(ps))}
		c, err := ps[k].Canonical()
		if err != nil {
			t.Fatal(err)
		}
		bp.Members = append(bp.Members, approval.Member{Idx: int64(k), Name: ps[k].Name, H: approval.HashHex(c)})
		ms = append(ms, map[string]any{"idx": k, "id": fmt.Sprintf("pnd_01M90Q8680Y1Y2C05BDH67YDD%d", k), "h": approval.HashHex(c), "p": string(c),
			"plaintext": plain[k], "related": false})
	}
	c, err := bp.Canonical()
	if err != nil {
		t.Fatal(err)
	}
	return getLine(t, ps[0], map[string]string{}, func(m map[string]any) {
		m["p"], m["h"], m["members"] = string(c), approval.HashHex(c), ms
		if edit != nil {
			edit(m)
		}
	}), bp
}

// replyBatch is a push and two replies to PR 7 on a private remote; prBatch a push and its PR.
func replyBatch() ([]approval.P, []map[string]string) {
	bound := map[string]any{"remote": "origin", "remoteUrl": "https://github.com/acme/app", "visibility": "private", "ghNodeId": "R_1", "project": "app"}
	with := func(kv ...any) map[string]any {
		m := maps.Clone(bound)
		for i := 0; i < len(kv); i += 2 {
			m[kv[i].(string)] = kv[i+1]
		}
		return m
	}
	push := taskP("repo.push", map[string]any{"remote": "origin", "ref": "refs/heads/agent/claude/x", "oid": strings.Repeat("a", 40)},
		with("ref", "refs/heads/agent/claude/x", "oid", strings.Repeat("a", 40)))
	reply := func(body string) approval.P {
		return taskP("gh.pr.comment", map[string]any{"remote": "origin", "number": json.Number("7"), "body": hashed(body)},
			with("number", json.Number("7"), "marker", pendingID, "bodySha256", strings.Repeat("6", 64)))
	}
	return []approval.P{push, reply("one"), reply("two")}, []map[string]string{{}, {"body": "one"}, {"body": "two"}}
}

func prBatch() ([]approval.P, []map[string]string) {
	ps, plain := replyBatch()
	pr, prPlain := prP()
	pr.Bound["visibility"] = "private"
	return []approval.P{ps[0], pr}, []map[string]string{plain[0], prPlain}
}

// #358: agentbox approve of an ask.batch checks its BatchP and every member, shows the batch through render.Batch and
// render.Pager, asks the member count and, for push+reply, the PR number every reply binds, signs the batch's H under
// agentbox-approve-batch-v1, and writes one heads line from the BatchP's auditHead before it sends the signature. A wrong
// count or PR number signs nothing, and no typed value reaches the box.
func TestLaptopBatch(t *testing.T) {
	r := newRig(t)
	for _, c := range []struct {
		shape, typed string
		make         func() ([]approval.P, []map[string]string)
	}{{"push+reply", "3\n 7 \n", replyBatch}, {"push+pr", "2\n", prBatch}} {
		os.Remove(filepath.Join(r.dir, ".agentbox", "heads"))
		ps, plain := c.make()
		line, bp := batchLine(t, c.shape, ps, plain, nil)
		r.set("get", line)
		out, stderr, calls, err := r.run(c.typed, laptopArgv...)
		if err != nil {
			t.Fatalf("%s: %v\n%s\n%s", c.shape, err, out, stderr)
		}
		bc, _ := bp.Canonical()
		h := approval.HashHex(bc)
		if len(calls) != 3 || !strings.Contains(calls[1], "-Y sign -n agentbox-approve-batch-v1 ") || !strings.HasSuffix(out, approved(pendingID)) {
			t.Errorf("%s: calls %q, stdout\n%s", c.shape, calls, out)
		}
		if i, err := sshsig.Verify(r.read("sig"), approval.BatchNamespace, []byte(h), []ssh.PublicKey{r.pub}); err != nil || i != 0 {
			t.Errorf("%s: the signature does not verify over the batch's H: %v", c.shape, err)
		}
		var head struct {
			ID, H   string
			Segment int64
			Seq     int64
			Hash    string
		}
		if err := json.Unmarshal([]byte(r.heads()), &head); err != nil || head.ID != pendingID || head.H != h || head.Segment != 3 || head.Seq != 9 ||
			head.Hash != strings.Repeat("7", 64) || strings.Count(r.heads(), "\n") != 1 {
			t.Errorf("%s: heads %q", c.shape, r.heads())
		}
		var ms []render.BatchMember
		for k := range ps {
			ms = append(ms, render.BatchMember{P: &ps[k], Plaintext: plain[k]})
		}
		d, err := render.Batch(&bp, ms)
		if err != nil {
			t.Fatal(err)
		}
		var b strings.Builder
		render.Pager(&b, strings.NewReader(""), d, 0, 0)
		want := b.String()
		for _, p := range d.Prompts {
			want += p.Label + ": "
		}
		if out != want+approved(pendingID) || strings.Contains(r.read("sig"), " 7 ") {
			t.Errorf("%s: stdout\n%s\nwant\n%s", c.shape, out, want+approved(pendingID))
		}
	}
	// a wrong answer to either prompt signs nothing
	ps, plain := replyBatch()
	line, _ := batchLine(t, "push+reply", ps, plain, nil)
	r.set("get", line)
	before := r.heads()
	for _, typed := range []string{"2\n7\n", "3\n8\n", "3\n", "yes\n7\n"} {
		if _, _, calls, err := r.run(typed, laptopArgv...); err == nil || !strings.HasPrefix(err.Error(), "typed_mismatch: ") || len(calls) != 1 || r.heads() != before {
			t.Errorf("typed %q: %v, calls %q", typed, err, calls)
		}
	}
	// each edit of a batch's reply is refused before anything is shown
	edit := func(f func(m map[string]any)) string {
		ps, plain := replyBatch()
		l, _ := batchLine(t, "push+reply", ps, plain, f)
		return l
	}
	member := func(m map[string]any, k int) map[string]any { return m["members"].([]any)[k].(map[string]any) }
	for _, c := range []struct{ name, reply, word string }{
		{"a member's p not at its h", edit(func(m map[string]any) { x := member(m, 1); x["p"] = member(m, 2)["p"] }), "hash_mismatch"},
		{"a member at another h", edit(func(m map[string]any) { x := member(m, 1); x["h"], x["p"] = member(m, 2)["h"], member(m, 2)["p"] }), "hash_mismatch"},
		{"a member's text changed", edit(func(m map[string]any) { member(m, 1)["plaintext"] = map[string]string{"body": "evil"} }), "hash_mismatch"},
		{"a text on the batch row", edit(func(m map[string]any) { m["plaintext"] = map[string]string{"body": "one"} }), "hash_mismatch"},
		{"a member gone", edit(func(m map[string]any) { m["members"] = m["members"].([]any)[:2] }), "hash_mismatch"},
		{"members out of order", edit(func(m map[string]any) { member(m, 1)["idx"] = 2 }), "bad_reply"},
		{"a member with no pending id", edit(func(m map[string]any) { member(m, 1)["id"] = "task_01JF0000000000000000000000" }), "bad_reply"},
		{"a member key the reply has not", edit(func(m map[string]any) { member(m, 1)["state"] = "pending" }), "bad_reply"},
		{"a re-spaced batch p with a matching h", edit(func(m map[string]any) {
			var b bytes.Buffer
			json.Indent(&b, []byte(m["p"].(string)), "", " ")
			m["p"], m["h"] = b.String(), approval.HashHex(b.Bytes())
		}), "not_canonical"},
	} {
		r.set("get", c.reply)
		out, _, calls, err := r.run("3\n7\n", laptopArgv...)
		if err == nil || !strings.HasPrefix(err.Error(), c.word+": ") || len(calls) != 1 || out != "" {
			t.Errorf("%s: %v, calls %q, stdout %q", c.name, err, calls, out)
		}
	}
	// a member of another task is a batch render.Batch refuses
	ps, plain = replyBatch()
	ps[2].Task = "task_01JF0000000000000000000009"
	line, _ = batchLine(t, "push+reply", ps, plain, nil)
	r.set("get", line)
	if _, _, calls, err := r.run("3\n7\n", laptopArgv...); err == nil || !strings.HasPrefix(err.Error(), "render_refused: ") || len(calls) != 1 {
		t.Errorf("a member of another task: %v, calls %q", err, calls)
	}
}
