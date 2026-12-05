package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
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
