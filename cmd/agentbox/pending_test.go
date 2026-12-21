package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"agentbox/internal/approval"
	"agentbox/internal/ops"
	"agentbox/internal/render"
)

const pendingID = "pnd_01M90Q8680Y1Y2C05BDH67YDBZ"

// pendingReply is rootd's pending.get reply for p with plaintext, h the SHA-256 of p's bytes unless h is set.
func pendingReply(t *testing.T, p approval.P, plaintext map[string]string, h string) string {
	t.Helper()
	c, err := p.Canonical()
	if err != nil {
		t.Fatal(err)
	}
	if h == "" {
		h = approval.HashHex(c)
	}
	b, _ := json.Marshal(map[string]any{"ok": true, "id": pendingID, "state": "pending", "h": h, "p": string(c), "plaintext": plaintext,
		"registryDigest": ops.Digest(), "related": false, "reason": "", "next": ""})
	return string(b)
}

func hashed(t string) approval.Hashed {
	s := sha256.Sum256([]byte(t))
	return approval.Hashed{SHA256: hex.EncodeToString(s[:]), Len: int64(len(t))}
}

// taskP is a task's P for op name with args and bound.
func taskP(name string, args, bound map[string]any) approval.P {
	return approval.P{Name: name, Args: args, Bound: bound, Agent: "claude", Task: "task_01JF0000000000000000000000",
		Trace: "trace_01JF0000000000000000000000", Chain: []string{"human:boxadmin", "agent:claude"}, TaintEpochs: map[string]int64{},
		FloorVersion: "0.6.0", PolicyDigest: strings.Repeat("4", 64), UpdatePolicyDigest: approval.HashHex(nil),
		AuditHead: approval.Head{Segment: 1, Seq: 2, Hash: strings.Repeat("5", 64)}, Nonce: strings.Repeat("ab", 16), ExpiresAt: 1800000000000}
}

var prBound = map[string]any{"remote": "origin", "remoteUrl": "https://github.com/acme/app", "visibility": "public", "ghNodeId": "R_1",
	"project": "app", "ref": "refs/heads/agent/claude/x", "base": "main", "oid": strings.Repeat("a", 40), "marker": pendingID,
	"bodySha256": strings.Repeat("6", 64)}

// #352: the box's pending get renders P through internal/render, after the row's state, then prints H: the free text
// only under untrusted text, escaped, and a hash-class one from the reply's plaintext. A final row keeps no text, so
// its P renders only if it hashes none; an open row whose P doesn't render is refused.
func TestPendingGetRenders(t *testing.T) {
	pr := taskP("gh.pr.create", map[string]any{"remote": "origin", "head": "refs/heads/agent/claude/x", "base": "main", "title": hashed("t\u202e"),
		"body": hashed("b")}, prBound)
	allow := taskP("net.allow_domain", map[string]any{"host": "x.example", "port": json.Number("443"), "reason": "need \x1b[2Jit"},
		map[string]any{"host": "x.example", "port": json.Number("443"), "agent": "claude", "secrets": json.Number("0")})
	for _, c := range []struct {
		name      string
		p         approval.P
		state     string
		plaintext map[string]string
		shown, ok bool
	}{
		{"a pending net.allow_domain", allow, "pending", map[string]string{}, true, true},
		{"a pending gh.pr.create", pr, "pending", map[string]string{"title": "t\u202e", "body": "b"}, true, true},
		{"an executed net.allow_domain", allow, "executed", map[string]string{}, true, true},
		{"an executed gh.pr.create, its texts gone", pr, "executed", map[string]string{}, false, true},
		{"a pending gh.pr.create with its texts gone", pr, "pending", map[string]string{}, false, false},
	} {
		h := hOf(t, c.p)
		fakeAdmin(t, strings.TrimSuffix(getLine(t, c.p, c.plaintext, func(m map[string]any) { m["state"] = c.state }), "\n"))
		out, err := stdout(t, func() error { return run([]string{"pending", "get", "--id", pendingID}) })
		if c.ok != (err == nil) {
			t.Errorf("%s: %v", c.name, err)
		}
		head, tail := pendingID+`: state "`+c.state+`", reason "", next ""`+"\n", "H \""+h+"\"\n"
		want := head + tail // an open row that doesn't render: its error
		switch {
		case c.shown:
			doc, _ := shown(t, c.p, c.plaintext)
			want = head + doc + tail
		case c.ok:
			want = head + "not shown: the texts it hashed are gone (render: /plaintext/title: missing)\n" + tail
		}
		if string(out) != want {
			t.Errorf("%s:\n%s\nwant\n%s", c.name, out, want)
		}
	}
}

// #347: the box CLI's pending get refuses a reply whose p doesn't hash to its h, and a text that isn't the one P
// hashes or that P doesn't hash at all, and prints none of it.
func TestPendingGetRefuses(t *testing.T) {
	p := taskP("gh.pr.create", map[string]any{"remote": "origin", "head": "refs/heads/agent/claude/x", "base": "main", "title": hashed("t"),
		"body": hashed("b")}, prBound)
	for why, reply := range map[string]string{
		"p does not hash to h": pendingReply(t, p, map[string]string{"title": "t", "body": "b"}, strings.Repeat("0", 64)),
		"an edited text":       pendingReply(t, p, map[string]string{"title": "t", "body": "evil"}, ""),
		"a text P lacks":       pendingReply(t, p, map[string]string{"title": "t", "body": "b", "remote": "x"}, ""),
		"p is no P":            `{"ok":true,"id":"` + pendingID + `","state":"pending","h":"` + approval.HashHex([]byte(`{}`)) + `","p":"{}","plaintext":{}}`,
		"a text of a keep-class arg": pendingReply(t, taskP("net.allow_domain", map[string]any{"host": "x.example", "port": json.Number("443"), "reason": "r"},
			map[string]any{"host": "x.example", "port": json.Number("443"), "agent": "claude", "secrets": json.Number("0")}), map[string]string{"reason": "evil"}, ""),
	} {
		fakeAdmin(t, reply)
		out, err := stdout(t, func() error { return run([]string{"pending", "get", "--id", pendingID}) })
		if err == nil || strings.Contains(string(out), "untrusted text") || strings.Contains(string(out), "evil") {
			t.Errorf("%s: %v\n%s", why, err, out)
		}
	}
}

// #24: pending get --json writes rootd's reply line into a pipe byte for byte, the agent's controls in it too, and
// printable() of it to a terminal. Ids are checked against pnd_<ULID> before any call.
func TestPendingGetJSON(t *testing.T) {
	// rootd's encoder escapes C0 controls; a C1 control, U+009B here, goes raw
	line := `{"h":"` + strings.Repeat("a", 64) + `","id":"` + pendingID + `","ok":true,"plaintext":{"body":"x\u001b[2J` + "\u009b" + `"}}`
	got := fakeAdmin(t, line)
	out, err := stdout(t, func() error { return run([]string{"pending", "get", "--id", pendingID, "--json"}) })
	if err != nil || string(out) != line+"\n" {
		t.Errorf("into a pipe: %q, %v", out, err)
	}
	var b strings.Builder
	if err := pendingJSON(pendingID, &b, true); err != nil || b.String() != printable(line+"\n") || strings.Contains(b.String(), "\u009b") {
		t.Errorf("to a terminal: %q, %v", b.String(), err)
	}
	n := len(got())
	for _, args := range [][]string{{"get", "--id", "pnd_x"}, {"get", "--id", "task_01JF0000000000000000000000", "--json"},
		{"approve", "--id", "pnd_01M90Q8680Y1Y2C05BDH67YDBz"}, {"deny", "--id", ""}} {
		if _, err := stdout(t, func() error { return run(append([]string{"pending"}, args...)) }); err == nil || !strings.Contains(err.Error(), "pnd_ and a ULID") {
			t.Errorf("%q: %v", args, err)
		}
	}
	if len(got()) != n {
		t.Errorf("a bad id reached rootd: %q", got()[n:])
	}
}

// #24: pending approve sends the signature from standard input, as ssh-keygen -Y sign wrote it, and refuses none or
// one over 1 KiB before any call.
func TestPendingApproveStdin(t *testing.T) {
	got := fakeAdmin(t, `{"ok":true,"state":"approved"}`)
	sig := "-----BEGIN SSH SIGNATURE-----\nU1NIU0lH\n-----END SSH SIGNATURE-----\n"
	for _, c := range []struct {
		in string
		ok bool
	}{{sig, true}, {"", false}, {strings.Repeat("A", 1025), false}, {strings.Repeat("A", 1024), true}} {
		f := filepath.Join(t.TempDir(), "sig")
		os.WriteFile(f, []byte(c.in), 0o600)
		in, _ := os.Open(f)
		saved := os.Stdin
		os.Stdin = in
		n := len(got())
		out, err := stdout(t, func() error { return run([]string{"pending", "approve", "--id", pendingID}) })
		os.Stdin = saved
		in.Close()
		sent := got()[n:]
		if c.ok != (err == nil) || c.ok != (len(sent) == 1) {
			t.Errorf("%d bytes: %q, %v, sent %q", len(c.in), out, err, sent)
			continue
		}
		if c.ok {
			b, _ := json.Marshal(map[string]any{"id": pendingID, "op": "pending.approve", "sig": c.in})
			if sent[0] != string(b) || string(out) != `{"ok":true,"state":"approved"}`+"\n" {
				t.Errorf("sent %q, printed %q", sent[0], out)
			}
		}
	}
}

// #24: agentbox approver add, remove and list are their rootd-admin.sock calls; add sends the key line without the
// newline $(cat key.pub) or a file keeps.
func TestApproverCLI(t *testing.T) {
	got := fakeAdmin(t, `{"ok":true}`)
	key := "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIIlizSIN3DQV78VPNjVvvwjgf+P5HqbPYCYu3BOMdjAE alice@laptop"
	for _, args := range [][]string{{"add", "--name", "alice", "--pub", key + "\n"}, {"remove", "--name", "alice"}, {"list"}} {
		if _, err := stdout(t, func() error { return run(append([]string{"approver"}, args...)) }); err != nil {
			t.Errorf("approver %q: %v", args, err)
		}
	}
	want := []string{`{"args":{"name":"alice","sshPub":"` + key + `"},"op":"approver.add"}`, `{"args":{"name":"alice"},"op":"approver.remove"}`,
		`{"op":"approver.list"}`}
	if !slices.Equal(got(), want) {
		t.Errorf("rootd got %q, want %q", got(), want)
	}
	for _, args := range [][]string{{"add", "--name", "alice"}, {"add", "--pub", key}, {"remove"}, {"nope"}} {
		if _, err := stdout(t, func() error { return run(append([]string{"approver"}, args...)) }); err == nil {
			t.Errorf("approver %q: no error", args)
		}
	}
}

// #351: op resolve sends op.resolve's args as rootd takes them, and refuses a non-pending id or another outcome with no
// call to rootd.
func TestOpResolveCLI(t *testing.T) {
	got := fakeAdmin(t, `{"ok":true,"id":"`+pendingID+`","state":"executed","denied":[]}`)
	if _, err := stdout(t, func() error { return run([]string{"op", "resolve", "--id", pendingID, "--outcome", "executed"}) }); err != nil {
		t.Fatal(err)
	}
	if l := got(); len(l) != 1 || l[0] != `{"args":{"id":"`+pendingID+`","outcome":"executed"},"op":"op.resolve"}` {
		t.Fatalf("the request: %q", l)
	}
	for _, args := range [][]string{{"op", "resolve", "--id", pendingID, "--outcome", "done"}, {"op", "resolve", "--id", "op_1", "--outcome", "failed"},
		{"op", "resolve", "--outcome", "failed"}, {"op", "settle"}} {
		if _, err := stdout(t, func() error { return run(args) }); err == nil {
			t.Errorf("%q: no error", args)
		}
	}
	if l := got(); len(l) != 1 {
		t.Errorf("a refused op resolve called rootd: %q", l)
	}
}

// #303: agentbox remote push-policy sends push.policy.set with the remote and allow or off, and refuses anything else
// before it calls rootd.
func TestRemotePushPolicyCLI(t *testing.T) {
	got := fakeAdmin(t, `{"ok":true,"pending":"`+pendingID+`","h":"`+strings.Repeat("a", 64)+`"}`)
	for _, p := range []string{"allow", "off"} {
		if _, err := stdout(t, func() error { return run([]string{"remote", "push-policy", "--id", "origin", "--policy", p}) }); err != nil {
			t.Fatal(err)
		}
	}
	if l := got(); len(l) != 2 || l[0] != `{"args":{"policy":"allow","remote":"origin"},"op":"push.policy.set"}` ||
		l[1] != `{"args":{"policy":"off","remote":"origin"},"op":"push.policy.set"}` {
		t.Fatalf("the requests: %q", l)
	}
	for _, args := range [][]string{{"remote", "push-policy", "--id", "origin", "--policy", "on"}, {"remote", "push-policy", "--id", "origin"},
		{"remote", "push-policy", "--policy", "allow"}, {"remote", "push-policy", "origin"}} {
		if _, err := stdout(t, func() error { return run(args) }); err == nil {
			t.Errorf("%q: no error", args)
		}
	}
	if l := got(); len(l) != 2 {
		t.Errorf("a refused push-policy called rootd: %q", l)
	}
}

// #358, D-G8's CLI half: pending deny sends the id alone, or a batch's --strike K,... as idx values from 0 (the pages
// from 1, less 1) or --all; it refuses both, and a page that is no page number, before any call. A batch's deny with
// neither is rootd's refusal, which the CLI prints and exits non-zero on.
func TestPendingDenyCLI(t *testing.T) {
	got := fakeAdmin(t, `{"ok":true,"id":"`+pendingID+`","state":"denied"}`)
	for _, args := range [][]string{{}, {"--strike", "2"}, {"--strike", "1,3"}, {"--all"}} {
		if _, err := stdout(t, func() error { return run(append([]string{"pending", "deny", "--id", pendingID}, args...)) }); err != nil {
			t.Fatalf("%q: %v", args, err)
		}
	}
	want := []string{`{"id":"` + pendingID + `","op":"pending.deny"}`, `{"id":"` + pendingID + `","op":"pending.deny","strike":[1]}`,
		`{"id":"` + pendingID + `","op":"pending.deny","strike":[0,2]}`, `{"all":true,"id":"` + pendingID + `","op":"pending.deny"}`}
	if !slices.Equal(got(), want) {
		t.Fatalf("rootd got %q, want %q", got(), want)
	}
	for _, args := range [][]string{{"--strike", "0"}, {"--strike", "-1"}, {"--strike", "1,,2"}, {"--strike", "01"}, {"--strike", "x"},
		{"--strike", "2", "--all"}} {
		if _, err := stdout(t, func() error { return run(append([]string{"pending", "deny", "--id", pendingID}, args...)) }); err == nil {
			t.Errorf("%q: no error", args)
		}
	}
	if l := got(); len(l) != 4 {
		t.Errorf("a refused deny called rootd: %q", l[4:])
	}
	fakeAdmin(t, `{"ok":false,"reason":"bad_request","error":"`+pendingID+` is a batch: deny it with --strike K,... (the pages to strike) or --all"}`)
	if out, err := stdout(t, func() error { return run([]string{"pending", "deny", "--id", pendingID}) }); err == nil || !strings.Contains(string(out), "--strike K,...") {
		t.Errorf("a batch's deny with neither flag: %q, %v", out, err)
	}
}

// #358: the box's pending get shows an ask.batch through render.Batch, one page per member, then its H; once final,
// with its members' texts gone, it says it can't show it, and an open batch whose member doesn't hold is refused.
func TestPendingGetBatch(t *testing.T) {
	ps, plain := replyBatch()
	line, bp := batchLine(t, "push+reply", ps, plain, nil)
	c, _ := bp.Canonical()
	h := approval.HashHex(c)
	fakeAdmin(t, strings.TrimSuffix(line, "\n"))
	out, err := stdout(t, func() error { return run([]string{"pending", "get", "--id", pendingID}) })
	var ms []render.BatchMember
	for k := range ps {
		ms = append(ms, render.BatchMember{P: &ps[k], Plaintext: plain[k]})
	}
	d, _ := render.Batch(&bp, ms)
	var b strings.Builder
	render.Pager(&b, strings.NewReader(""), d, 0, 0)
	head := pendingID + `: state "pending", reason "", next ""` + "\n"
	if err != nil || string(out) != head+b.String()+"H \""+h+"\"\n" || !strings.Contains(string(out), "[3/3] gh.pr.comment, expires ") {
		t.Fatalf("a pending batch: %v\n%s", err, out)
	}
	ps, _ = replyBatch()
	line, _ = batchLine(t, "push+reply", ps, []map[string]string{{}, {}, {}}, func(m map[string]any) { m["state"] = "executed" })
	fakeAdmin(t, strings.TrimSuffix(line, "\n"))
	if out, err := stdout(t, func() error { return run([]string{"pending", "get", "--id", pendingID}) }); err != nil ||
		!strings.Contains(string(out), "not shown: the texts it hashed are gone (render: /members/1/plaintext/body: missing)") {
		t.Errorf("an executed batch: %v\n%s", err, out)
	}
	ps, plain = replyBatch()
	line, _ = batchLine(t, "push+reply", ps, plain, func(m map[string]any) {
		x := m["members"].([]any)[1].(map[string]any)
		x["p"] = m["members"].([]any)[2].(map[string]any)["p"]
	})
	fakeAdmin(t, strings.TrimSuffix(line, "\n"))
	if out, err := stdout(t, func() error { return run([]string{"pending", "get", "--id", pendingID}) }); err == nil || strings.Contains(string(out), "untrusted text") {
		t.Errorf("a member that doesn't hold: %v\n%s", err, out)
	}
}

// #31: the box's pending get prints decide's label after the footer, under its fixed heading, and a tainted task's
// ask the tainted line; a reply whose label is not one of the three words with a p from 0 to 1 is refused, and none of
// it is shown.
func TestPendingGetSummary(t *testing.T) {
	p := allowP("0")
	head, tail := pendingID+`: state "pending", reason "", next ""`+"\n", "H \""+hOf(t, p)+"\"\n"
	doc, _ := shown(t, p, map[string]string{})
	for _, c := range []struct {
		name    string
		label   any
		tainted bool
		summary string
	}{
		{"a label", map[string]any{"choice": "unusual", "p": 0.42}, false, render.SummaryHead + "\n  unusual (42%)\n"},
		{"a tainted task's ask", nil, true, render.TaintedLine + "\n"},
		{"neither", nil, false, ""},
	} {
		fakeAdmin(t, strings.TrimSuffix(getLine(t, p, map[string]string{}, func(m map[string]any) { m["label"], m["tainted"] = c.label, c.tainted }), "\n"))
		out, err := stdout(t, func() error { return run([]string{"pending", "get", "--id", pendingID}) })
		if want := head + doc + c.summary + tail; err != nil || string(out) != want {
			t.Errorf("%s: %v\n%s\nwant\n%s", c.name, err, out, want)
		}
	}
	fakeAdmin(t, strings.TrimSuffix(getLine(t, p, map[string]string{}, func(m map[string]any) { m["label"] = map[string]any{"choice": "fine", "p": 0.4} }), "\n"))
	if out, err := stdout(t, func() error { return run([]string{"pending", "get", "--id", pendingID}) }); err == nil || strings.Contains(string(out), "fine") {
		t.Errorf("a label of another word: %v\n%s", err, out)
	}
}
