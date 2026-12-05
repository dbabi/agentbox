package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"agentbox/internal/approval"
	"agentbox/internal/ops"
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

// #341, #347: pending get shows the op's free text under untrusted text, escaped, and no other arg there: a keep-class
// one from P (net.allow_domain's reason, which a list of title and body missed), a hash-class one from the reply's
// plaintext, each checked against P. Bound fields come first, one line each.
func TestPendingGetFreeText(t *testing.T) {
	for _, c := range []struct {
		p         approval.P
		plaintext map[string]string
		want      string
	}{
		{taskP("net.allow_domain", map[string]any{"host": "x.example", "port": json.Number("443"), "reason": "need \x1b[2Jit"},
			map[string]any{"host": "x.example", "port": json.Number("443"), "agent": "claude", "secrets": json.Number("0")}), map[string]string{},
			`  reason (11 bytes, 11 code points): "need \x1b[2Jit"`},
		{taskP("gh.pr.create", map[string]any{"remote": "origin", "head": "refs/heads/agent/claude/x", "base": "main", "title": hashed("t\u202e"),
			"body": hashed("b")}, prBound), map[string]string{"title": "t\u202e", "body": "b"},
			"  title (4 bytes, 2 code points): \"t\\u202e\"\n  body (1 bytes, 1 code points): \"b\""},
	} {
		fakeAdmin(t, pendingReply(t, c.p, c.plaintext, ""))
		out, err := stdout(t, func() error { return run([]string{"pending", "get", "--id", pendingID}) })
		if err != nil {
			t.Fatal(err)
		}
		head, text, _ := strings.Cut(string(out), "untrusted text:\n")
		text, _, _ = strings.Cut(text, "\nH ")
		if text != c.want {
			t.Errorf("%s: untrusted text\n%s\nwant\n%s", c.p.Name, text, c.want)
		}
		if c.p.Name == "gh.pr.create" && (!strings.Contains(head, "DELIVERS TO A PUBLIC REMOTE\n") || !strings.Contains(head, "bound oid: \""+strings.Repeat("a", 40)+"\"\n") ||
			strings.Contains(head, "t\u202e")) {
			t.Errorf("%s: fields\n%s", c.p.Name, head)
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
// newline $(cat key.pub) or a file keeps. On the box, agentbox approve prints the signing steps, calls nothing and fails.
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
	r, w, _ := os.Pipe()
	saved := os.Stderr
	os.Stderr = w
	err := run([]string{"approve", pendingID})
	os.Stderr = saved
	w.Close()
	steps, _ := io.ReadAll(r)
	if err == nil || exitStatus(err) != 1 || string(steps) != approveSteps || len(got()) != len(want) {
		t.Errorf("approve on the box: %v, printed %q, calls %q", err, steps, got())
	}
}
