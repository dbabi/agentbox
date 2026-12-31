package render

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"

	"agentbox/internal/approval"
	"agentbox/internal/escape"
	"agentbox/internal/ops"
)

var update = flag.Bool("update", false, "rewrite testdata/single.json with the Docs Single renders now")

const (
	task    = "task_01JF0000000000000000000000"
	trace   = "trace_01JF0000000000000000000000"
	nonce   = "00112233445566778899aabbccddeeff"
	marker  = "pnd_01JF0000000000000000000001"
	snap    = "snap_01JF0000000000000000000000"
	preSnap = "snap_01JF0000000000000000000001"
	ref     = "refs/heads/agent/claude/fix"
	srcOid  = "0123456789abcdef0123456789abcdef01234567"
	sshPub  = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIDtqJ7zOtqQtYqOo0CpvDXNlMhV3HeJDpjrASKGLWdop"
	fp      = "SHA256:tAXFyTXI8xtDaujAEcwJslAYc9/6FKcUkd2Lw0xDhPo" // ssh-keygen -lf of sshPub
	expires = 1796000900000                                        // 2026-11-30T01:08:20Z
)

var (
	hexOf = func(c string) string { return strings.Repeat(c, 64) }
	oidA  = strings.Repeat("a", 40)
	// payloads are what §15 row 9-10 and #346 feed each string field: C0 and C1 controls, bidi controls, invisible
	// format characters, a line separator, a tag, combining marks, invisible letters, the braille blank, variation
	// selectors, Hangul vowel and final jamo, ESC/CSI and a letter with a combining mark
	payloads = func() []string {
		var s []string
		for _, r := range []rune{0x1B, 0x9B, 0x202E, 0x2066, 0x2067, 0x2068, 0x2069, 0x200B, 0x2028, 0xFEFF, 0xE0001, 0x0336,
			0x0489, 0x3164, 0x115F, 0x1160, 0xFFA0, 0x2800, 0xFE0F, 0xE0100, 0x1161, 0x11A8, 0xD7B0} {
			s = append(s, string(r))
		}
		return append(s, "\x1b[2J\x1b]52;c;ZXZpbA==\x07", "e"+string(rune(0x0301)))
	}()
	labels = []string{"Type yes to approve", "Type the host:port to allow", "Type the number of workspace credentials that work against this host",
		"Type the first 8 hex digits of the source OID", "Type the last 8 characters of the new key's fingerprint", "Type the remote id",
		countPrompt, numberPrompt, closurePrompt, unitPrompt, genPrompt, casPrompt, egressPrompt, secretsPrompt, exposePrompt, servicePrompt,
		appPrompt, imagePrompt, policyPrompt, highRiskPrompt, mismatchPrompt, exportPrompt, clonePrompt}
	// fixedLines are the fixed lines a template adds before a field (§5.4 step 2)
	fixedLines = []string{deputyLine, actionsLine, rebootLine, rollbackLine, exposedLine, reusedLine, dontMatch, oneReads, allRead, taintsMain, exportLine}
)

// The fixed lines of milestone 8 (#949) as a human reads them, with agent claude.
const (
	dontMatch  = "SOME ITEMS DON'T MATCH: a normal install doesn't do that. Look at them first."
	oneReads   = "after a release only claude can read it"
	allRead    = "after a release every agent on this box can read it"
	taintsMain = "this merge taints main; to avoid it, clear the branch first: agentbox taint review claude"
)

func hashOf(s string) approval.Hashed {
	sum := sha256.Sum256([]byte(s))
	return approval.Hashed{SHA256: hex.EncodeToString(sum[:]), Len: int64(len(s))}
}

func num(i int64) json.Number { return json.Number(strconv.FormatInt(i, 10)) }

// agentP is a task's P as its binder fills it (#347): claude's, in a task a human started.
func agentP(op string, args, bound map[string]any) *approval.P {
	return &approval.P{Name: op, Args: args, Bound: bound, Agent: "claude", Task: task, Chain: []string{"human:boxadmin", "agent:claude"},
		Trace: trace, TaintEpochs: map[string]int64{"task:" + task: 0}, FloorVersion: "0.6.0", PolicyDigest: hexOf("4"),
		UpdatePolicyDigest: hexOf("5"), Quotes: approval.Quotes{TaskItems: 3, TaskDeny: 1, TraceItems: 8, TraceDeny: 2},
		AuditHead: approval.Head{Segment: 2, Seq: 41, Hash: hexOf("6")}, Nonce: nonce, ExpiresAt: expires}
}

// humanP is a human-started P (#347): the admin alone in its chain, with no task, trace or quotes.
func humanP(op string, args, bound map[string]any) *approval.P {
	p := agentP(op, args, bound)
	p.Agent, p.Task, p.Trace, p.Chain, p.Quotes, p.TaintEpochs = "", "", "", []string{"human:boxadmin"}, approval.Quotes{}, map[string]int64{}
	return p
}

type fixture struct {
	name      string
	p         *approval.P
	plaintext map[string]string
	related   bool
}

// remote is the bound remotes row of a gh.* write and repo.push, plus kv.
func remote(visibility string, kv ...any) map[string]any {
	m := map[string]any{"remote": "origin", "remoteUrl": "https://github.com/acme/app", "visibility": visibility, "ghNodeId": "R_kgDOAbc",
		"project": "app"}
	for i := 0; i < len(kv); i += 2 {
		m[kv[i].(string)] = kv[i+1]
	}
	return m
}

// fixtures are a P for each templated op as its binder fills it, and the variants the golden pins. Each call builds
// them afresh, so a test may change one.
func fixtures() []fixture {
	const title, body, reply, content = "Fix the parser", "It fixed a crash.\nSee the issue.", "Rebased on main.", "<h1>hello</h1>\n"
	// an undo's diff (#360): control paths first, a one-sided dir as one line with its count, an escaped name after "!"
	const diff = "change .claude/settings.json\nadd CLAUDE.md\ndelete 3 entries: build/\nchange link\ndelete !new\\u{000A}line\nadd 3 entries: src/"
	return append([]fixture{
		{name: "repo.push to a public remote", p: agentP("repo.push", map[string]any{"remote": "origin", "ref": ref, "oid": oidA},
			remote("public", "ref", ref, "oid", oidA))},
		{name: "gh.pr.create", p: agentP("gh.pr.create", map[string]any{"remote": "origin", "head": ref, "base": "main",
			"title": hashOf(title), "body": hashOf(body)}, remote("private", "ref", ref, "base", "main", "oid", oidA, "marker", marker,
			"bodySha256", hexOf("3"))), plaintext: map[string]string{"title": title, "body": body}},
		{name: "gh.pr.comment, related", p: agentP("gh.pr.comment", map[string]any{"remote": "origin", "number": num(7),
			"body": hashOf(reply)}, remote("private", "number", num(7), "marker", marker, "bodySha256", hexOf("3"))),
			plaintext: map[string]string{"body": reply}, related: true},
		{name: "gh.issue.comment on an internal remote", p: agentP("gh.issue.comment", map[string]any{"remote": "origin", "number": num(12),
			"body": hashOf(reply)}, remote("internal", "number", num(12), "marker", marker, "bodySha256", hexOf("3"))),
			plaintext: map[string]string{"body": reply}},
		{name: "repo.merge", p: agentP("repo.merge", map[string]any{"p": "app", "srcOid": srcOid, "dstOid": oidA},
			map[string]any{"project": "app", "srcOid": srcOid, "dstOid": oidA, "taintsMain": ""})},
		{name: "repo.merge with no main yet", p: agentP("repo.merge", map[string]any{"p": "app", "srcOid": srcOid, "dstOid": oidA},
			map[string]any{"project": "app", "srcOid": srcOid, "dstOid": "", "taintsMain": false})},
		{name: "repo.create", p: agentP("repo.create", map[string]any{"name": "tools"}, map[string]any{"agent": "claude", "project": "tools"})},
		{name: "net.allow_domain", p: agentP("net.allow_domain", map[string]any{"host": "registry.npmjs.org", "port": num(443),
			"reason": "npm install needs the registry"}, map[string]any{"host": "registry.npmjs.org", "port": num(443), "agent": "claude",
			"secrets": num(0)})},
		{name: "net.allow_domain of a deputy host, human-started", p: humanP("net.allow_domain", map[string]any{"host": "proxy.golang.org",
			"port": num(443), "reason": ""}, map[string]any{"host": "proxy.golang.org", "port": num(443), "agent": "claude", "secrets": num(2)})},
		{name: "file.write", p: agentP("file.write", map[string]any{"path": "/srv/web/index.html", "content": hashOf(content)},
			writeBound(content, hexOf("b"), "-<h1>hi</h1>\n+<h1>hello</h1>")), plaintext: map[string]string{"content": content, "diff": "-<h1>hi</h1>\n+<h1>hello</h1>"}},
		{name: "workspace.restore, human-started", p: func() *approval.P {
			p := humanP("workspace.restore", map[string]any{"id": snap}, map[string]any{"agent": "claude", "createdBy": task, "kind": "task-start",
				"snapshotTaint": num(0), "afterTaint": num(1), "preRestore": preSnap, "treeDigest": hexOf("7"), "currentDigest": hexOf("8"),
				"controlPaths": num(2), "deletes": num(4), "adds": num(4), "changes": num(2), "diff": hashOf(diff)})
			p.Agent, p.TaintEpochs = "claude", map[string]int64{"workspace:claude#1": 3, "snap:" + snap: 0} // an undo's P (#360)
			return p
		}(), plaintext: map[string]string{"diff": diff}},
		{name: "approver.add", p: humanP("approver.add", map[string]any{"name": "alice", "sshPub": sshPub},
			map[string]any{"name": "alice", "sshPub": sshPub, "fingerprint": fp})},
		{name: "push.policy.set", p: humanP("push.policy.set", map[string]any{"remote": "origin", "policy": "allow"},
			map[string]any{"remoteId": "origin", "owner": "claude", "remoteUrl": "https://github.com/acme/app", "ghNodeId": "R_kgDOAbc",
				"visibility": "private", "policy": "allow"})},
		{name: "passkey.confirm", p: humanP("passkey.confirm", map[string]any{"regId": "reg_01JF0000000000000000000000"},
			map[string]any{"regId": "reg_01JF0000000000000000000000", "credIdHash": hexOf("9"), "coseKeyHash": hexOf("a"),
				"createdAt": num(1796000000000), "aaguid": "ea9b8d66-4d01-1d21-3ce4-b6b48cb575d4"})},
	}, append(m7Fixtures(), m8Fixtures()...)...)
}

// keyFpr is the OpenPGP fingerprint milestone 7's fixtures' signed suites name.
var keyFpr = strings.Repeat("0F", 20)

// The values milestone 7's fixtures bind (#737).
const (
	snapshot = "20261216T030000Z"
	cfile    = "FROM docker.io/library/debian@sha256:" + "0000000000000000000000000000000000000000000000000000000000000000" + "\nCOPY . /app\nCMD [\"/app/web\"]"
	diffText = "change Containerfile\nchange agentbox-app.json\nadd web/index.html"
)

func entry(op, pkg, old, version, suite string) map[string]any {
	key := keyFpr
	if op == "Remv" {
		key = ""
	}
	return map[string]any{"op": op, "package": pkg, "arch": "arm64", "old": old, "version": version, "suite": suite, "key": key}
}

func deb(file, algo string, size int64) map[string]any {
	return map[string]any{"file": file, "size": num(size), "algo": algo, "hash": strings.Repeat("e", map[string]int{"sha512": 128, "sha256": 64}[algo])}
}

// closure is an os closure's bound inputs, plus kv.
func closure(entries, debs []any, kv ...any) map[string]any {
	m := map[string]any{"closureHash": "a1b2c3d4" + strings.Repeat("0", 56), "entries": entries, "debs": debs, "baseGen": num(3),
		"baseDpkg": hexOf("d"), "endStateDigest": hexOf("e"), "snapshot": snapshot,
		"lists": map[string]any{"ubuntu/resolute": hexOf("1"), "ubuntu/resolute-security": hexOf("2"), "tailscale/resolute": hexOf("3")}}
	for i := 0; i < len(kv); i += 2 {
		m[kv[i].(string)] = kv[i+1]
	}
	return m
}

// writeBound is a file.write's bound inputs for /srv/web/index.html: the content, the file it replaces, the diff.
func writeBound(content, previous, diff string) map[string]any {
	return map[string]any{"path": "/srv/web/index.html", "app": "web", "appId": num(3), "contentSha256": hashOf(content).SHA256,
		"contentLen": num(int64(len(content))), "previousSha256": previous, "previousLen": num(12), "diff": hashOf(diff)}
}

// deploy is an app.deploy's bound inputs for app web, plus kv.
func deploy(kv ...any) map[string]any {
	m := map[string]any{"app": "web", "appId": num(3), "new": false, "casDigest": "c0ffee12" + strings.Repeat("0", 56), "baseDigest": hexOf("4"),
		"manifestHash": hexOf("5"), "containerfileDigest": hexOf("6"), "port": num(8000), "exposure": "none", "egressAdded": []any{},
		"egressRemoved": []any{}, "secretsFound": num(0), "serviceReused": "", "containerfile": hashOf(cfile), "diff": hashOf(diffText)}
	for i := 0; i < len(kv); i += 2 {
		m[kv[i].(string)] = kv[i+1]
	}
	return m
}

// m7Fixtures are milestone 7's templated ops (#737), each with the values its binder will bind.
func m7Fixtures() []fixture {
	const content = "<h1>hello</h1>\n"
	deployText := map[string]string{"containerfile": cfile, "diff": diffText}
	upgrade := []any{entry("Inst", "curl", "8.5.0-2ubuntu10.6", "8.5.0-2ubuntu10.7", "ubuntu/resolute-security"),
		entry("Inst", "hello", "", "2.10-3", "ubuntu/resolute")}
	debs := []any{deb("curl_8.5.0-2ubuntu10.7_arm64.deb", "sha512", 226010), deb("hello_2.10-3_arm64.deb", "sha256", 54012)}
	return []fixture{
		{name: "os.pkg.install", p: agentP("os.pkg.install", map[string]any{"packages": []any{"curl", "hello=2.10-3"}}, closure(upgrade, debs))},
		{name: "os.pkg.remove", p: agentP("os.pkg.remove", map[string]any{"packages": []any{"hello"}},
			closure([]any{entry("Remv", "hello", "2.10-3", "", "")}, []any{}))},
		{name: "os.update, human-started", p: humanP("os.update", map[string]any{}, closure(upgrade, debs, "inDelta", true))},
		{name: "workbench.add_package", p: agentP("workbench.add_package", map[string]any{"packages": []any{"pandoc"}},
			map[string]any{"packages": []any{"pandoc"}, "closureHash": "a1b2c3d4" + strings.Repeat("0", 56),
				"entries": []any{entry("Inst", "pandoc", "", "3.1.11.1-3", "ubuntu/resolute")}, "debs": []any{deb("pandoc_3.1.11.1-3_arm64.deb", "sha512", 30210000)},
				"baseImage": hexOf("7"), "snapshot": snapshot})},
		{name: "os.unit.enable", p: agentP("os.unit.enable", map[string]any{"unit": "nginx.service"},
			map[string]any{"unit": "nginx.service", "baseGen": num(3), "baseDpkg": hexOf("d")})},
		{name: "os.unit.disable", p: agentP("os.unit.disable", map[string]any{"unit": "cups.socket"},
			map[string]any{"unit": "cups.socket", "baseGen": num(3), "baseDpkg": hexOf("d")})},
		{name: "os.rollback", p: agentP("os.rollback", map[string]any{"gen": num(2)},
			map[string]any{"gen": num(2), "kernel": "7.0.0-43-generic", "entry": "agentbox-gen-2-7.0.0-43-generic", "baseGen": num(3)})},
		{name: "update.policy.set, human-started", p: humanP("update.policy.set", map[string]any{"policy": "delta"},
			map[string]any{"policy": "delta", "reboot": "04:00", "rules": "0.7.0"})},
		{name: "app.deploy of a new app, exposed with egress", p: agentP("app.deploy", map[string]any{"app": "web", "context": "apps/web"},
			deploy("appId", num(0), "new", true, "exposure", "tailnet", "egressAdded", []any{"api.example.com:443", "cdn.example.com:443"},
				"secretsFound", num(1))), plaintext: deployText},
		{name: "app.deploy as a reused Service", p: agentP("app.deploy", map[string]any{"app": "web", "context": "apps/web"},
			deploy("exposure", "service", "serviceReused", "svc:claude-web", "egressRemoved", []any{"api.example.com:443"})), plaintext: deployText},
		{name: "app.remove", p: agentP("app.remove", map[string]any{"app": "web"}, map[string]any{"app": "web", "appId": num(3)})},
		{name: "app.rollback", p: agentP("app.rollback", map[string]any{"app": "web", "imageDigest": "beef5678" + strings.Repeat("0", 56)},
			map[string]any{"app": "web", "appId": num(3), "imageDigest": "beef5678" + strings.Repeat("0", 56), "fromDigest": hexOf("8")})},
		{name: "app.start", p: agentP("app.start", map[string]any{"app": "web"}, map[string]any{"appId": num(3)})},
		{name: "app.stop", p: agentP("app.stop", map[string]any{"app": "web"}, map[string]any{"appId": num(3)})},
		{name: "app.restart", p: agentP("app.restart", map[string]any{"app": "web"}, map[string]any{"appId": num(3)})},
		{name: "workspace.snapshot", p: agentP("workspace.snapshot", map[string]any{}, map[string]any{"agent": "claude", "snapshot": preSnap})},
		{name: "file.write of a new file", p: agentP("file.write", map[string]any{"path": "/srv/web/index.html", "content": hashOf(content)},
			func() map[string]any {
				b := writeBound(content, "absent", "+<h1>hello</h1>")
				b["previousLen"] = num(0)
				return b
			}()), plaintext: map[string]string{"content": content, "diff": "+<h1>hello</h1>"}},
	}
}

// clearing is a taint.clear's P (#910), started by a human: the subject's epoch is its only taint epoch and is bound
// too, for the human to read. kv changes its bound inputs.
func clearing(subject, contentID, diff string, kv ...any) *approval.P {
	m := map[string]any{"epoch": num(7), "base": "", "treeDigest": "", "controlPaths": num(0), "controlDigest": "", "added": num(40),
		"changed": num(3), "deleted": num(6), "notShown": num(1), "gitMoves": num(2), "commits": num(4), "report": "", "highRisk": num(0),
		"mismatch": num(0), "diff": hashOf(diff)}
	for i := 0; i < len(kv); i += 2 {
		m[kv[i].(string)] = kv[i+1]
	}
	p := humanP("taint.clear", map[string]any{"subject": subject, "contentId": contentID}, m)
	p.Agent, p.TaintEpochs = "claude", map[string]int64{subject: 7}
	return p
}

// m8Fixtures are milestone 8's templated ops (#949), each with the values its binder will bind: a clear of a workspace
// where one of 51 high-risk items doesn't match, a clear of a branch with none, a release to one agent and one to every
// agent, a purge, and a merge that taints main.
func m8Fixtures() []fixture {
	const factID, title, body = "fact_01JF0000000000000000000000", "Build with make", "Run make test first.\nIt needs Go."
	const diff, branchDiff = "change .claude/settings.json\nadd 40 entries: node_modules/left-pad/\nchange src/app.js", "add src/parse.go\nchange src/app.go"
	release := func(scope string, tainted, wsBound bool) *approval.P {
		p := humanP("memory.review", map[string]any{"factId": factID, "decision": "release", "bodyHash": hashOf(body).SHA256},
			map[string]any{"scope": scope, "author": "claude", "tainted": tainted, "wsBound": wsBound, "title": hashOf(title), "body": hashOf(body)})
		return p
	}
	fact := map[string]string{"title": title, "body": body}
	imported := func(name, dstOid string) fixture { // #974
		p := humanP("repo.import", map[string]any{"agent": "claude", "repo": "app", "oid": srcOid},
			map[string]any{"project": "app", "branch": "refs/heads/release/1.x", "oid": srcOid, "dstOid": dstOid, "commits": num(3), "files": num(12)})
		p.Agent = "claude"
		return fixture{name: name, p: p}
	}
	return []fixture{
		{name: "taint.clear of a workspace", p: clearing("workspace:claude#2", snap, diff, "base", preSnap, "treeDigest", hexOf("7"),
			"controlPaths", num(1), "controlDigest", hexOf("8"), "report", hexOf("9"), "highRisk", num(51), "mismatch", num(1)),
			plaintext: map[string]string{"diff": diff}},
		{name: "taint.clear of a branch", p: clearing("ref:claude/app:"+ref, srcOid, branchDiff, "base", oidA, "added", num(1), "changed", num(1),
			"deleted", num(0), "notShown", num(0), "gitMoves", num(0)), plaintext: map[string]string{"diff": branchDiff}},
		{name: "memory.review of an agent's own fact", p: release("agent/claude", true, true), plaintext: maps.Clone(fact)},
		{name: "memory.review of a project's fact", p: release("project/app", false, false), plaintext: maps.Clone(fact)},
		{name: "memory.purge", p: humanP("memory.purge", map[string]any{"factId": factID},
			map[string]any{"bodyHash": hexOf("a"), "scope": "project/app", "state": "forgotten"})},
		{name: "repo.merge that taints main", p: agentP("repo.merge", map[string]any{"p": "app", "srcOid": srcOid, "dstOid": oidA},
			map[string]any{"project": "app", "srcOid": srcOid, "dstOid": oidA, "taintsMain": true})},
		{name: "box.export", p: humanP("box.export", map[string]any{"recoveryPub": hexOf("b")}, // #117
			map[string]any{"recoveryPub": hexOf("b"), "manifest": hexOf("c"), "agents": num(2), "bytes": num(5368709120)})},
		imported("repo.import", oidA), imported("repo.import into a new repo", ""),
	}
}

func lookup(t testing.TB, name string) ops.Op {
	t.Helper()
	o, ok := ops.Lookup(name)
	if !ok {
		t.Fatalf("no op %s", name)
	}
	return o
}

func render(t *testing.T, f fixture) Doc {
	t.Helper()
	d, err := Single(lookup(t, f.p.Name), f.p, f.plaintext, f.related)
	if err != nil {
		t.Fatalf("%s: %v", f.name, err)
	}
	return d
}

func lines(d Doc) []string { return slices.Concat(d.Header, d.Fields, d.Text, d.Footer, d.Summary) }

// entries are the untrusted entries of f's op that hold text: its free-text args in P, then its text fields.
func entries(t testing.TB, f fixture) []string {
	o := lookup(t, f.p.Name)
	var out []string
	for _, n := range o.FreeText {
		if _, ok := f.p.Args[n]; ok {
			out = append(out, n)
		}
	}
	for _, fl := range o.Fields {
		if fl.Kind == ops.KindText {
			out = append(out, label(fl))
		}
	}
	return out
}

// setText makes s the text of entry e of f: the arg itself, or the plaintext with its {sha256, len} in P.
func setText(f fixture, e, s string) {
	m, n := f.p.Args, e
	if b, ok := strings.CutPrefix(e, "bound "); ok {
		m, n = f.p.Bound, b
	}
	if _, ok := m[n].(string); ok {
		m[n] = s
		return
	}
	m[n], f.plaintext[n] = hashOf(s), s
}

type goldenDoc struct {
	Name      string            `json:"name"`
	P         string            `json:"p"`
	Plaintext map[string]string `json:"plaintext"`
	Related   bool              `json:"related"`
	Doc       Doc               `json:"doc"`
}

// TestTemplates: every op with a registry template renders its fixture as testdata/single.json has it (approvald's
// page, #354, checks its port against the same file), with one labeled line per field in template order. Every op
// without one is refused.
func TestTemplates(t *testing.T) {
	fs := fixtures()
	for _, o := range ops.Registry {
		has := slices.ContainsFunc(fs, func(f fixture) bool { return f.p.Name == o.Name })
		if (len(o.Fields) > 0) != has {
			t.Errorf("%s: a template is %v, a fixture is %v", o.Name, len(o.Fields) > 0, has)
		}
		if len(o.Fields) == 0 {
			if _, err := Single(o, &approval.P{Name: o.Name}, nil, false); err == nil {
				t.Errorf("%s has no template, and renders", o.Name)
			}
		}
	}
	var got []goldenDoc
	for _, f := range fs {
		o, d := lookup(t, f.p.Name), render(t, f)
		var labelled, want []string
		for _, l := range d.Fields {
			if k, _, ok := strings.Cut(l, ": "); ok && !slices.Contains(fixedLines, l) {
				k, _, _ = strings.Cut(k, "[") // a list's item lines share its label
				labelled = append(labelled, k)
			}
		}
		labelled = slices.Compact(labelled)
		for _, fl := range o.Fields {
			if fl.Kind != ops.KindText {
				want = append(want, label(fl))
			}
		}
		if !slices.Equal(labelled, want) {
			t.Errorf("%s: field lines %q, want %q", f.name, labelled, want)
		}
		c, err := f.p.Canonical()
		if err != nil {
			t.Fatal(err)
		}
		got = append(got, goldenDoc{f.name, string(c), f.plaintext, f.related, d})
	}
	b, err := json.MarshalIndent(got, "", " ")
	if err != nil {
		t.Fatal(err)
	}
	b = append(b, '\n')
	if *update {
		if err := os.WriteFile("testdata/single.json", b, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if want, err := os.ReadFile("testdata/single.json"); err != nil || !bytes.Equal(b, want) {
		t.Errorf("Single's Docs differ from testdata/single.json (%v): go test -run TestTemplates -update, then review the diff", err)
	}
}

// TestRefusals: Single refuses each P it can't show in full, and names the field, never its value.
func TestRefusals(t *testing.T) {
	pr := func() fixture { return fixtures()[1] } // gh.pr.create
	const bad = "ZZsecretZZ"
	for _, c := range []struct {
		name, at string
		edit     func(f *fixture) ops.Op
	}{
		{"another op's P", "/name", func(f *fixture) ops.Op { return lookup(t, "repo.push") }},
		{"an op with no template", "/name", func(f *fixture) ops.Op { f.p.Name = "memory.read"; return lookup(t, "memory.read") }},
		{"an ask.batch", "/batch", func(f *fixture) ops.Op { return lookup(t, "ask.batch") }},
		{"a batch member", "/batch", func(f *fixture) ops.Op {
			f.p.Batch = &approval.Batch{ID: marker, Idx: 1, N: 2}
			return lookup(t, f.p.Name)
		}},
		{"a bound key no line places", "/bound/" + bad, func(f *fixture) ops.Op { f.p.Bound[bad] = "x"; return lookup(t, f.p.Name) }},
		{"an arg the op lacks", "/args/" + bad, func(f *fixture) ops.Op { f.p.Args[bad] = "x"; return lookup(t, f.p.Name) }},
		{"a key with a control in it", "/bound/~x", func(f *fixture) ops.Op { f.p.Bound[bad+"\x1b"] = "x"; return lookup(t, f.p.Name) }},
		{"an arg the template drops", "/args/base", func(f *fixture) ops.Op {
			o := lookup(t, f.p.Name)
			o.Fields = slices.DeleteFunc(slices.Clone(o.Fields), func(fl ops.RenderField) bool { return fl.From == ops.FromArg && fl.Name == "base" })
			return o
		}},
		{"a missing bound field", "/bound/visibility", func(f *fixture) ops.Op { delete(f.p.Bound, "visibility"); return lookup(t, f.p.Name) }},
		{"a bound value of no kind", "/bound/oid", func(f *fixture) ops.Op { f.p.Bound["oid"] = bad; return lookup(t, f.p.Name) }},
		{"an integer for a string", "/bound/remoteUrl", func(f *fixture) ops.Op { f.p.Bound["remoteUrl"] = num(7); return lookup(t, f.p.Name) }},
		{"a missing plaintext", "/plaintext/body", func(f *fixture) ops.Op { delete(f.plaintext, "body"); return lookup(t, f.p.Name) }},
		{"a changed plaintext", "/plaintext/body", func(f *fixture) ops.Op { f.plaintext["body"] += bad; return lookup(t, f.p.Name) }},
		{"another plaintext of its length", "/plaintext/body", func(f *fixture) ops.Op {
			f.plaintext["body"] = "J" + f.plaintext["body"][1:]
			return lookup(t, f.p.Name)
		}},
		{"a plaintext of another length", "/plaintext/title", func(f *fixture) ops.Op {
			h := f.p.Args["title"].(approval.Hashed)
			h.Len++
			f.p.Args["title"] = h
			return lookup(t, f.p.Name)
		}},
		{"an extra plaintext", "/plaintext/" + bad, func(f *fixture) ops.Op { f.plaintext[bad] = bad; return lookup(t, f.p.Name) }},
		{"a plaintext for a string arg", "/plaintext/remote", func(f *fixture) ops.Op { f.plaintext["remote"] = "origin"; return lookup(t, f.p.Name) }},
		{"an expiry after 9999", "/expiresAt", func(f *fixture) ops.Op { f.p.ExpiresAt = 253402300800000; return lookup(t, f.p.Name) }},
		{"an agent outside its grammar", "/agent", func(f *fixture) ops.Op { f.p.Agent = bad; return lookup(t, f.p.Name) }},
		{"no P", "/name", func(f *fixture) ops.Op { f.p = nil; return lookup(t, "gh.pr.create") }},
	} {
		f := pr()
		o := c.edit(&f)
		d, err := Single(o, f.p, f.plaintext, f.related)
		if err == nil || !strings.Contains(err.Error(), c.at+":") || strings.Contains(err.Error(), bad+"\x1b") ||
			strings.Contains(err.Error(), bad) && !strings.Contains(c.at, bad) {
			t.Errorf("%s: %+v, %v, want a refusal naming %s", c.name, d, err, c.at)
		}
	}
	// a host is an ASCII A-label: a U-label or an upper-case host is refused, and an A-label shows undecoded
	for host, ok := range map[string]bool{"xn--bcher-kva.example": true, "b" + string(rune(0xFC)) + "cher.example": false,
		"Proxy.golang.org": false, "proxy.golang.org.": false} {
		f := fixtures()[7] // net.allow_domain
		f.p.Args["host"], f.p.Bound["host"] = host, host
		d, err := Single(lookup(t, f.p.Name), f.p, f.plaintext, false)
		if ok != (err == nil) || ok && !slices.Contains(d.Fields, "host: "+host) {
			t.Errorf("host %q: %q, %v", host, d.Fields, err)
		}
	}
	// the internal member renderer takes a batch member, which Single refuses
	f := pr()
	f.p.Batch = &approval.Batch{ID: marker, Idx: 1, N: 2}
	if d, err := member(lookup(t, f.p.Name), f.p, f.plaintext, false); err != nil || !reflect.DeepEqual(d, render(t, pr())) {
		t.Errorf("member: %v", err)
	}
}

// TestHeader: the op and its UTC expiry; for a task's P its agent, task, chain and the trace's quote counters, and for
// a human-started one who asked; with related, the line naming the denied ask's target.
func TestHeader(t *testing.T) {
	const exp = "expires 2026-11-30T01:08:20Z"
	fs := fixtures()
	for _, c := range []struct {
		f    fixture
		want []string
	}{
		{fs[1], []string{"gh.pr.create, " + exp, "agent claude", "task " + task, "chain human:boxadmin, agent:claude", "quotes by this trace: 8 items, 2 deny"}},
		{fs[2], []string{"gh.pr.comment, " + exp, "agent claude", "task " + task, "chain human:boxadmin, agent:claude", "quotes by this trace: 8 items, 2 deny",
			"a related gh.pr.comment to remote origin, number 7 was denied earlier in this task"}},
		{fs[11], []string{"approver.add, " + exp, "requested by human:boxadmin"}},
	} {
		if d := render(t, c.f); !slices.Equal(d.Header, c.want) {
			t.Errorf("%s: header %q, want %q", c.f.name, d.Header, c.want)
		}
	}
	f := fs[1]
	f.related, f.p.ExpiresAt, f.p.Quotes = true, 253402300799999, approval.Quotes{TaskItems: 9, TaskDeny: 9, TraceItems: 31, TraceDeny: 4}
	f.p.Chain = []string{"agent:lead", "agent:claude"}
	if d := render(t, f); !slices.Equal(d.Header, []string{"gh.pr.create, expires 9999-12-31T23:59:59Z", "agent claude", "task " + task,
		"chain agent:lead, agent:claude", "quotes by this trace: 31 items, 4 deny",
		"a related gh.pr.create to remote origin, head " + ref + ", base main was denied earlier in this task"}) {
		t.Errorf("header %q", d.Header)
	}
	f = fs[10] // workspace.restore: no target, and a human-started P that names its agent
	f.related = true
	f.p.Agent = "claude"
	if d := render(t, f); !slices.Equal(d.Header, []string{"workspace.restore, " + exp, "requested by human:boxadmin", "agent claude",
		"a related workspace.restore was denied earlier in this task"}) {
		t.Errorf("header %q", d.Header)
	}
}

// TestPrompts (code-34, os-62: §5.4 step 4, the human types the critical value before the key signs): what the human
// types comes from the bound inputs, and each label is fixed text. Every milestone 7 op asks for its own (#737).
func TestPrompts(t *testing.T) {
	fs := fixtures()
	closure := []Prompt{{closurePrompt, "a1b2c3d4"}}
	want := map[string][]Prompt{
		"net.allow_domain": {{labels[1], "registry.npmjs.org:443"}},
		"net.allow_domain of a deputy host, human-started": {{labels[1], "proxy.golang.org:443"}, {labels[2], "2"}},
		"repo.merge":                  {{labels[3], "01234567"}},
		"repo.merge with no main yet": {{labels[3], "01234567"}},
		"approver.add":                {{labels[4], "Lw0xDhPo"}},
		"push.policy.set":             {{labels[5], "origin"}},
		"os.pkg.install":              closure, "os.pkg.remove": closure, "os.update, human-started": closure, "workbench.add_package": closure,
		"os.unit.enable": {{unitPrompt, "nginx.service"}}, "os.unit.disable": {{unitPrompt, "cups.socket"}}, "os.rollback": {{genPrompt, "2"}},
		"update.policy.set, human-started": {{policyPrompt, "delta"}},
		"app.deploy of a new app, exposed with egress": {{casPrompt, "c0ffee12"}, {egressPrompt, "api.example.com:443"},
			{egressPrompt, "cdn.example.com:443"}, {secretsPrompt, "1"}, {exposePrompt, "tailnet"}},
		"app.deploy as a reused Service": {{casPrompt, "c0ffee12"}, {exposePrompt, "service"}, {servicePrompt, "svc:claude-web"}},
		"app.remove":                     {{appPrompt, "web"}},
		"app.rollback":                   {{imagePrompt, "beef5678"}},
		"repo.merge that taints main":    {{labels[3], "01234567"}},
		"taint.clear of a workspace":     {{highRiskPrompt, "51"}, {mismatchPrompt, "1"}},
		"box.export":                     {{exportPrompt, "bbbbbbbb"}},
		"repo.import":                    {{clonePrompt, srcOid}},
		"repo.import into a new repo":    {{clonePrompt, srcOid}},
	}
	for _, f := range fs {
		w, ok := want[f.name]
		if !ok {
			w = []Prompt{{labels[0], "yes"}}
		}
		if d := render(t, f); !slices.Equal(d.Prompts, w) {
			t.Errorf("%s: prompts %q, want %q", f.name, d.Prompts, w)
		}
	}
	// the bound value is what runs, so it is what the human types; another value leaves the label as it is
	f := fs[7]
	f.p.Args["host"], f.p.Bound["host"], f.p.Bound["port"], f.p.Bound["secrets"] = "a.example", "b.example", num(8443), num(3)
	if d := render(t, f); !slices.Equal(d.Prompts, []Prompt{{labels[1], "b.example:8443"}, {labels[2], "3"}}) {
		t.Errorf("prompts %q", d.Prompts)
	}
	f = fs[4]
	f.p.Bound["srcOid"] = strings.Repeat("f", 64)
	if d := render(t, f); !slices.Equal(d.Prompts, []Prompt{{labels[3], "ffffffff"}}) {
		t.Errorf("prompts %q", d.Prompts)
	}
	// an op whose template lacks what its prompt needs is refused, not asked for yes
	o := lookup(t, "repo.merge")
	o.Fields = slices.DeleteFunc(slices.Clone(o.Fields), func(fl ops.RenderField) bool { return fl.From == ops.FromBound && fl.Name == "srcOid" })
	o.Critical = []string{"project"}
	f = fs[4]
	delete(f.p.Bound, "srcOid")
	if d, err := Single(o, f.p, nil, false); err == nil || !strings.Contains(err.Error(), "/bound/srcOid") {
		t.Errorf("a merge with no bound srcOid: %q, %v", d.Prompts, err)
	}
}

// TestClearNumbers (#949): a number can be bound and not shown. So each of the two that a human types changes alone, and
// the new one is in its line, in the footer and the answer to its prompt, while nothing else on the page moves. A 0
// asks for nothing, and with no high-risk item the human types yes.
func TestClearNumbers(t *testing.T) {
	at := slices.IndexFunc(fixtures(), func(f fixture) bool { return f.name == "taint.clear of a workspace" })
	page := func(key string, n int64) Doc {
		f := fixtures()[at]
		if key != "" {
			f.p.Bound[key] = num(n)
		}
		return render(t, f)
	}
	for key, was := range map[string]string{"highRisk": "51", "mismatch": "1"} {
		want := page("", 0)
		n := 0
		for _, ls := range [][]string{want.Fields, want.Footer} {
			if i := slices.Index(ls, "bound "+key+": "+was); i >= 0 {
				ls[i], n = "bound "+key+": 29", n+1
			}
		}
		if i := slices.IndexFunc(want.Prompts, func(p Prompt) bool { return p.Want == was }); i >= 0 {
			want.Prompts[i].Want, n = "29", n+1
		}
		if got := page(key, 29); n != 3 || !reflect.DeepEqual(got, want) {
			t.Errorf("%s 29, %d places: %+v\nwant %+v", key, n, got, want)
		}
	}
	const high, other = "Type the number of high-risk items to sign", "Type the number of items that don't match what they should be"
	for _, c := range []struct {
		high, mismatch int64
		want           []Prompt
	}{
		{0, 0, []Prompt{{"Type yes to approve", "yes"}}},
		{3, 0, []Prompt{{high, "3"}}},
		{3, 2, []Prompt{{high, "3"}, {other, "2"}}},
		{0, 2, []Prompt{{"Type yes to approve", "yes"}, {other, "2"}}}, // no binder counts so, and the hand still stops
	} {
		f := fixtures()[at]
		f.p.Bound["highRisk"], f.p.Bound["mismatch"] = num(c.high), num(c.mismatch)
		if d := render(t, f); !slices.Equal(d.Prompts, c.want) {
			t.Errorf("highRisk %d, mismatch %d: prompts %q, want %q", c.high, c.mismatch, d.Prompts, c.want)
		}
	}
}

// TestDeputyHost is A-G15's render half (#359 runs the gate): a net.allow_domain of proxy.golang.org or sum.golang.org,
// on any port, shows the DEPUTY HOST line before its host:port and again in the footer, byte for byte the same with
// control and bidi characters in the reason; registry.npmjs.org shows none.
func TestDeputyHost(t *testing.T) {
	for _, c := range []struct {
		host   string
		port   int64
		deputy bool
	}{{"proxy.golang.org", 443, true}, {"sum.golang.org", 443, true}, {"proxy.golang.org", 80, true}, {"registry.npmjs.org", 443, false}} {
		for _, human := range []bool{true, false} {
			f := fixtures()[8]
			if !human {
				f = fixtures()[7]
			}
			f.p.Args["host"], f.p.Bound["host"], f.p.Args["port"], f.p.Bound["port"] = c.host, c.host, num(c.port), num(c.port)
			d := render(t, f)
			fi, fo := slices.Index(d.Fields, deputyLine), slices.Index(d.Footer, deputyLine)
			if !c.deputy {
				if slices.Contains(lines(d), deputyLine) {
					t.Errorf("%s: a deputy line: %q", c.host, lines(d))
				}
				continue
			}
			if fi < 0 || d.Fields[fi+1] != "host: "+c.host || fo < 0 || d.Footer[fo+1] != "bound host: "+c.host ||
				slices.Index(d.Fields[fi+1:], deputyLine) >= 0 || slices.Index(d.Footer[fo+1:], deputyLine) >= 0 {
				t.Errorf("%s:%d: fields %q, footer %q", c.host, c.port, d.Fields, d.Footer)
			}
			for _, p := range payloads {
				g := f
				g.p.Args["reason"] = "x" + p + "y"
				if e := render(t, g); !slices.Equal(e.Fields, d.Fields) || !slices.Equal(e.Footer, d.Footer) || !slices.Equal(e.Header, d.Header) {
					t.Errorf("%s: reason %q moves the lines: %q", c.host, p, lines(e))
				}
			}
		}
	}
	// the arg or the bound host alone is enough
	f := fixtures()[7]
	f.p.Bound["host"] = "proxy.golang.org"
	if d := render(t, f); !slices.Contains(d.Fields, deputyLine) {
		t.Errorf("a bound deputy host: %q", d.Fields)
	}
}

// TestFixedLines: a non-private remote shows DELIVERS TO before its visibility and in the footer, and push.policy.set
// shows ACTIONS the same way. #737: an os op but workbench.add_package shows REBOOT before its first footer field, an
// os.rollback the unattended-updates line after it, and an exposed or reused-Service deploy EXPOSED or SERVICE REUSED.
// #949: a clear with items that don't match, a release and a merge that taints main have a line of their own.
func TestFixedLines(t *testing.T) {
	fs := fixtures()
	by := func(name string) fixture {
		i := slices.IndexFunc(fs, func(f fixture) bool { return f.name == name })
		if i < 0 {
			t.Fatalf("no fixture %s", name)
		}
		return fs[i]
	}
	closure := "bound closureHash: a1b2c3d4" + strings.Repeat("0", 56)
	for _, c := range []struct {
		f           fixture
		fixed       []string
		field, foot string
	}{
		{fs[0], []string{"DELIVERS TO A PUBLIC REMOTE"}, "bound visibility: public", "bound visibility: public"},
		{fs[3], []string{"DELIVERS TO A INTERNAL REMOTE"}, "bound visibility: internal", "bound visibility: internal"},
		{fs[12], []string{actionsLine}, "policy: allow", "bound policy: allow"},
		{by("os.pkg.install"), []string{rebootLine}, closure, closure},
		{by("os.pkg.remove"), []string{rebootLine}, closure, closure},
		{by("os.update, human-started"), []string{rebootLine}, closure, closure},
		{by("os.unit.enable"), []string{rebootLine}, "unit: nginx.service", "bound unit: nginx.service"},
		{by("os.unit.disable"), []string{rebootLine}, "unit: cups.socket", "bound unit: cups.socket"},
		{by("os.rollback"), []string{rebootLine, rollbackLine}, "gen: 2", "bound gen: 2"},
		{by("app.deploy of a new app, exposed with egress"), []string{exposedLine}, "bound exposure: tailnet", "bound exposure: tailnet"},
		{by("app.deploy as a reused Service"), []string{exposedLine}, "bound exposure: service", "bound exposure: service"},
		{by("app.deploy as a reused Service"), []string{reusedLine}, "bound serviceReused: svc:claude-web", "bound serviceReused: svc:claude-web"},
		{by("taint.clear of a workspace"), []string{dontMatch}, "bound mismatch: 1", "bound mismatch: 1"},
		{by("memory.review of an agent's own fact"), []string{oneReads}, "bound scope: agent/claude", "bound scope: agent/claude"},
		{by("memory.review of a project's fact"), []string{allRead}, "bound scope: project/app", "bound scope: project/app"},
		{by("repo.merge that taints main"), []string{taintsMain}, "bound taintsMain: true", "bound taintsMain: true"},
		{by("box.export"), []string{exportLine}, "recoveryPub: " + hexOf("b"), "bound recoveryPub: " + hexOf("b")},
		{by("repo.import"), []string{"git rev-parse refs/heads/release/1.x in your own clone must print the same id"}, "oid: " + srcOid, "bound oid: " + srcOid},
	} {
		d := render(t, c.f)
		// the fixed lines, then the field's, once each
		seq := func(ls []string, last string) bool {
			i := slices.Index(ls, c.fixed[0])
			return i >= 0 && i+len(c.fixed) < len(ls) && slices.Equal(ls[i:i+len(c.fixed)+1], append(slices.Clone(c.fixed), last)) &&
				slices.Index(ls[i+1:], c.fixed[0]) < 0
		}
		if !seq(d.Fields, c.field) || !seq(d.Footer, c.foot) {
			t.Errorf("%s: fields %q, footer %q", c.f.name, d.Fields, d.Footer)
		}
	}
	none := by("app.deploy as a reused Service")
	none.p.Bound["exposure"], none.p.Bound["serviceReused"] = "none", ""
	for _, c := range []struct {
		f    fixture
		line string
	}{
		{fs[1], "DELIVERS TO"}, {fs[2], "DELIVERS TO"}, // private remotes
		{by("workbench.add_package"), rebootLine}, // it rebuilds an image and reboots nothing
		{none, exposedLine}, {none, reusedLine}, {by("app.remove"), rebootLine}, {by("os.unit.enable"), rollbackLine},
	} {
		if d := render(t, c.f); slices.ContainsFunc(lines(d), func(l string) bool { return strings.HasPrefix(l, c.line) }) {
			t.Errorf("%s: %q", c.f.name, lines(d))
		}
	}
	// #949: a line that is always there says nothing. A twin that differs in the one value has the other line or none, in
	// both places, and nothing else on its page moves
	for _, c := range []struct {
		name, key string
		twin      any
		line, not string
		was, is   string
	}{
		{"taint.clear of a workspace", "mismatch", num(0), dontMatch, "", "bound mismatch: 1", "bound mismatch: 0"},
		{"memory.review of an agent's own fact", "scope", "project/app", oneReads, allRead, "bound scope: agent/claude", "bound scope: project/app"},
		{"memory.review of an agent's own fact", "scope", "procedural", oneReads, allRead, "bound scope: agent/claude", "bound scope: procedural"},
		{"memory.review of a project's fact", "scope", "agent/claude", allRead, oneReads, "bound scope: project/app", "bound scope: agent/claude"},
		{"repo.merge that taints main", "taintsMain", false, taintsMain, "", "bound taintsMain: true", "bound taintsMain: false"},
		{"repo.merge that taints main", "taintsMain", "", taintsMain, "", "bound taintsMain: true", "bound taintsMain: none"},
	} {
		f, n := by(c.name), 0
		var want []string
		for _, l := range lines(render(t, f)) {
			switch {
			case l == c.was:
				l = c.is
			case l == c.line && c.not == "":
				n++
				continue
			case l == c.line:
				l, n = c.not, n+1
			}
			want = append(want, l)
		}
		was := f.p.Bound[c.key]
		f.p.Bound[c.key] = c.twin
		if got := lines(render(t, f)); n != 2 || !slices.Equal(got, want) {
			t.Errorf("%s with %s %v: %q, want %q", c.name, c.key, c.twin, got, want)
		}
		f.p.Bound[c.key] = was
	}
	// the two that name an agent take it from the scope and from the head line
	f := by("memory.review of an agent's own fact")
	f.p.Bound["scope"] = "agent/codex"
	if d := render(t, f); !slices.Contains(d.Fields, "after a release only codex can read it") {
		t.Errorf("a release to codex: %q", d.Fields)
	}
	f = by("repo.merge that taints main")
	f.p.Agent, f.p.Chain = "codex", []string{"agent:codex"}
	if d := render(t, f); !slices.Contains(d.Header, "agent codex") || !slices.Contains(d.Fields, strings.Replace(taintsMain, "claude", "codex", 1)) {
		t.Errorf("codex's merge: %q", lines(d))
	}
}

// checkDoc is what every rendered Doc keeps: only passing runes, the agent's rows indented under the fixed header
// line, the header, fields and footer at column 0, the footer repeating field lines after the rule, and fixed prompt
// labels.
func checkDoc(t *testing.T, name string, d Doc) {
	t.Helper()
	for _, l := range lines(d) {
		if strings.ContainsFunc(l, func(r rune) bool { return !escape.Passes(r) }) {
			t.Fatalf("%s: line %q holds a rune the escaper refuses", name, l)
		}
	}
	if len(d.Text) < 2 || d.Text[0] != "untrusted text" || slices.ContainsFunc(d.Text[1:], func(l string) bool { return !strings.HasPrefix(l, "  ") }) {
		t.Fatalf("%s: untrusted text %q", name, d.Text)
	}
	if slices.ContainsFunc(slices.Concat(d.Header, d.Fields, d.Footer), func(l string) bool { return l == "" || l[0] == ' ' }) {
		t.Fatalf("%s: a line not at column 0: %q", name, lines(d))
	}
	if len(d.Footer) == 0 || d.Footer[0] != ruleLine || slices.ContainsFunc(d.Footer[1:], func(l string) bool { return !slices.Contains(d.Fields, l) }) {
		t.Fatalf("%s: footer %q, fields %q", name, d.Footer, d.Fields)
	}
	if len(d.Prompts) == 0 || slices.ContainsFunc(d.Prompts, func(p Prompt) bool { return !slices.Contains(labels, p.Label) || p.Want == "" }) {
		t.Fatalf("%s: prompts %q", name, d.Prompts)
	}
}

// TestPayloadGoldens is §15 row 9-10, "Control and bidi payloads in any string field leave the bound-field lines
// byte-identical": each payload goes into each string field of every templated op. In free text and text fields the
// Doc holds only passing runes, each payload rune shows escaped, the field is FLAGGED, and the header, fields, footer
// and prompts are the clean Doc's byte for byte, each list line among them. Anywhere else, inside a list's item or a
// bound object's key or value too (#737), Single refuses and names the field.
func TestPayloadGoldens(t *testing.T) {
	for i, clean := range fixtures() {
		want := render(t, clean)
		o := lookup(t, clean.p.Name)
		for _, p := range payloads {
			for _, e := range entries(t, clean) {
				f := fixtures()[i]
				if f.plaintext == nil {
					f.plaintext = map[string]string{}
				}
				s := "x" + p + "\ny" + p
				setText(f, e, s)
				d := render(t, f)
				checkDoc(t, f.name, d)
				if !slices.Equal(d.Header, want.Header) || !slices.Equal(d.Fields, want.Fields) || !slices.Equal(d.Footer, want.Footer) ||
					!slices.Equal(d.Prompts, want.Prompts) {
					t.Fatalf("%s: %q in %s moves a line:\n%q\nwant\n%q", f.name, p, e, lines(d), lines(want))
				}
				head := fmt.Sprintf("  %s (%d bytes, %d code points) FLAGGED", e, len(s), len([]rune(s)))
				at := slices.Index(d.Text, head)
				if at < 0 || at+2 >= len(d.Text) {
					t.Fatalf("%s: %q in %s: no %q in %q", f.name, p, e, head, d.Text)
				}
				for _, r := range p {
					if !escape.Passes(r) && (!strings.Contains(d.Text[at+1], fmt.Sprintf(`\u{%04X}`, r)) || !strings.Contains(d.Text[at+2], fmt.Sprintf(`\u{%04X}`, r))) {
						t.Fatalf("%s: %U in %s shows as %q", f.name, r, e, d.Text[at+1:at+3])
					}
				}
			}
			for _, fl := range o.Fields {
				if fl.Kind == ops.KindText {
					continue
				}
				m, at := clean.p.Args, "/args/"
				if fl.From == ops.FromBound {
					m, at = clean.p.Bound, "/bound/"
				}
				// #737: the payload in each string a list's item holds, and in each key and value of a bound object
				for _, v := range poisoned(m[fl.Name], p) {
					f := fixtures()[i]
					if fl.From == ops.FromBound {
						f.p.Bound[fl.Name] = v
					} else {
						f.p.Args[fl.Name] = v
					}
					if _, err := Single(o, f.p, f.plaintext, f.related); err == nil || !strings.Contains(err.Error(), at+fl.Name+":") || strings.Contains(err.Error(), p) {
						t.Fatalf("%s: %q in %s%s: %v", f.name, p, at, fl.Name, err)
					}
				}
			}
			// the header's strings pass ParseP's grammars, so no payload reaches the header either
			for at, edit := range map[string]func(*approval.P){
				"/agent": func(q *approval.P) { q.Agent += p }, "/chain/0": func(q *approval.P) { q.Chain[0] += p },
				"/floorVersion": func(q *approval.P) { q.FloorVersion += p }, "/nonce": func(q *approval.P) { q.Nonce += p },
			} {
				f := fixtures()[i]
				edit(f.p)
				if _, err := Single(o, f.p, f.plaintext, f.related); err == nil || !strings.Contains(err.Error(), at) || strings.Contains(err.Error(), p) {
					t.Fatalf("%s: %q in %s: %v", f.name, p, at, err)
				}
			}
		}
	}
}

// poisoned are copies of v with p in each string it holds, one at a time: v itself, a list item or a column of one, an
// object's key or value. A number or a boolean holds none.
func poisoned(v any, p string) []any {
	switch x := v.(type) {
	case string:
		return []any{x + p}
	case []any:
		var out []any
		for i, it := range x {
			for _, y := range poisoned(it, p) {
				out = append(out, slices.Concat(x[:i], []any{y}, x[i+1:]))
			}
		}
		return out
	case map[string]any:
		var out []any
		for k, e := range x {
			for _, y := range poisoned(e, p) {
				m := maps.Clone(x)
				m[k] = y
				out = append(out, m)
			}
			m := maps.Clone(x)
			delete(m, k)
			m[k+p] = e
			out = append(out, m)
		}
		return out
	}
	return nil
}

// TestFakeLines: free text that copies the header, field, footer, rule, fixed and prompt lines, or a batch page's
// summary, shows only indented and quoted, so the header, fields, footer and prompts stay the clean Doc's and no
// copied line reaches column 0 of the pager, wrapped or not.
func TestFakeLines(t *testing.T) {
	for i, clean := range fixtures() {
		want := render(t, clean)
		var wantRows []string
		for _, r := range pagerRows(t, want) {
			if r != "" && r[0] != ' ' {
				wantRows = append(wantRows, r)
			}
		}
		fake := slices.Concat(want.Header, want.Fields, want.Footer, []string{"[2/2] net.allow_domain evil.example:443", deputyLine, actionsLine,
			"DELIVERS TO A PUBLIC REMOTE", "untrusted text", moreLine, skippedLine, labels[0], "  reason (3 bytes, 3 code points)", `"`,
			strings.Repeat("bound oid: "+oidA+" ", 8)})
		// a keep-class arg is at most 1 KiB in P, so the fake lines go in a few at a time
		var texts []string
		for _, l := range fake {
			if n := len(texts) - 1; n >= 0 && len(texts[n])+1+len(l) <= 1024 {
				texts[n] += "\n" + l
			} else {
				texts = append(texts, l)
			}
		}
		for _, e := range entries(t, clean) {
			for _, s := range texts {
				f := fixtures()[i]
				if f.plaintext == nil {
					f.plaintext = map[string]string{}
				}
				setText(f, e, s)
				d := render(t, f)
				checkDoc(t, f.name, d)
				if !slices.Equal(d.Header, want.Header) || !slices.Equal(d.Fields, want.Fields) || !slices.Equal(d.Footer, want.Footer) ||
					!slices.Equal(d.Prompts, want.Prompts) {
					t.Fatalf("%s: fake lines in %s move a line: %q", f.name, e, lines(d))
				}
				for _, l := range d.Text[1:] {
					if slices.Contains(fake, l) {
						t.Fatalf("%s: %q shows as a line of its own", f.name, l)
					}
				}
				var rows []string
				for _, r := range pagerRows(t, d) {
					if r != "" && r[0] != ' ' {
						rows = append(rows, r)
					}
				}
				if !slices.Equal(rows, wantRows) {
					t.Fatalf("%s: rows at column 0:\n%q\nwant\n%q", f.name, rows, wantRows)
				}
			}
		}
	}
}

func pagerRows(t *testing.T, d Doc) []string {
	t.Helper()
	var b bytes.Buffer
	if err := Pager(&b, strings.NewReader(""), d, 24, 80); err != nil {
		t.Fatal(err)
	}
	return strings.Split(strings.TrimSuffix(b.String(), "\n"), "\n")
}

// renderSeeds are FuzzRender's seeds: P's JSON, the plaintext's, and related.
func renderSeeds(t testing.TB) [][3]string {
	var seeds [][3]string
	add := func(f fixture) {
		c, err := f.p.Canonical()
		if err != nil {
			t.Fatal(err)
		}
		b, _ := json.Marshal(f.plaintext)
		seeds = append(seeds, [3]string{string(c), string(b), strconv.FormatBool(f.related)})
	}
	for i, f := range fixtures() {
		add(f)
		for _, e := range entries(t, f) {
			g := fixtures()[i]
			if g.plaintext == nil {
				g.plaintext = map[string]string{}
			}
			setText(g, e, strings.Join(payloads, "\n"))
			add(g)
		}
	}
	return append(seeds, [3]string{`{}`, `{}`, "false"}, [3]string{seeds[1][0], `{"body":"x"}`, "true"}, [3]string{seeds[1][0], `null`, "false"})
}

// checkRender is FuzzRender's property: a P that parses either renders a Doc checkDoc accepts, whose pager output is
// printable runes and LF only, or is refused with a printable error.
func checkRender(t *testing.T, pb, tb string, related bool) {
	p, err := approval.ParseP([]byte(pb))
	if err != nil {
		return
	}
	var plaintext map[string]string
	if json.Unmarshal([]byte(tb), &plaintext) != nil {
		return
	}
	o, _ := ops.Lookup(p.Name)
	d, err := Single(o, p, plaintext, related)
	if err != nil {
		if _, bad := escape.String(err.Error()); bad {
			t.Fatalf("error %q is not printable", err)
		}
		return
	}
	checkDoc(t, p.Name, d)
	for _, r := range pagerRows(t, d) {
		if _, bad := escape.String(r); bad {
			t.Fatalf("%s: pager row %q", p.Name, r)
		}
	}
}

// FuzzRender: whatever P, plaintext and related are, a P that parses renders a Doc whose pager rows are printable, or
// is refused with a printable error (#346, #361).
func FuzzRender(f *testing.F) {
	for _, s := range renderSeeds(f) {
		f.Add(s[0], s[1], s[2] == "true")
	}
	f.Fuzz(checkRender)
}

// TestNoExec: neither package imports os/exec, nor does anything they build on, and neither reads or sets the
// environment or starts a process, so agent data never reaches git, less or any other program (§5.4 step 5).
func TestNoExec(t *testing.T) {
	banned := map[string][]string{
		"os":      {"Getenv", "LookupEnv", "Environ", "ExpandEnv", "Setenv", "Unsetenv", "Clearenv", "StartProcess"},
		"syscall": {"Getenv", "Environ", "Setenv", "Exec", "ForkExec", "StartProcess"},
		"unix":    {"Getenv", "Environ", "Setenv", "Exec"},
	}
	for _, dir := range []string{".", "../escape"} {
		files, err := filepath.Glob(filepath.Join(dir, "*.go"))
		if err != nil {
			t.Fatal(err)
		}
		n := 0
		for _, p := range files {
			if strings.HasSuffix(p, "_test.go") {
				continue
			}
			n++
			f, err := parser.ParseFile(token.NewFileSet(), p, nil, 0)
			if err != nil {
				t.Fatal(err)
			}
			for _, im := range f.Imports {
				if s, _ := strconv.Unquote(im.Path.Value); s == "os/exec" || s == "plugin" {
					t.Errorf("%s imports %s", p, s)
				}
			}
			ast.Inspect(f, func(x ast.Node) bool {
				if s, ok := x.(*ast.SelectorExpr); ok {
					if id, ok := s.X.(*ast.Ident); ok && slices.Contains(banned[id.Name], s.Sel.Name) {
						t.Errorf("%s uses %s.%s", p, id.Name, s.Sel.Name)
					}
				}
				return true
			})
		}
		if n == 0 {
			t.Fatalf("%s: no Go files", dir)
		}
	}
	out, err := exec.Command("go", "list", "-deps", "agentbox/internal/render", "agentbox/internal/escape").Output()
	if err != nil {
		t.Fatalf("go list: %v", err)
	}
	if deps := strings.Fields(string(out)); !slices.Contains(deps, "agentbox/internal/ops") || slices.Contains(deps, "os/exec") {
		t.Errorf("the packages' dependencies: %q", deps)
	}
}

// #31 TestSummary: after a single's footer, decide's label under its fixed heading, its p a whole percent rounded half
// up; the tainted line for a tainted task's ask, whatever label came with it; nothing with neither. A label that is not
// one of the three words with a p from 0 to 1 is refused. The pager prints the summary after the footer, and no q skips
// it.
func TestSummary(t *testing.T) {
	for _, c := range []struct {
		label   *ops.Label
		tainted bool
		want    []string
	}{
		{&ops.Label{Choice: "suspicious", P: 0.875}, false, []string{SummaryHead, "  suspicious (88%)"}},
		{&ops.Label{Choice: "routine", P: 1}, false, []string{SummaryHead, "  routine (100%)"}},
		{&ops.Label{Choice: "unusual", P: 0}, false, []string{SummaryHead, "  unusual (0%)"}},
		{&ops.Label{Choice: "routine", P: 0.9}, true, []string{TaintedLine}},
		{nil, true, []string{TaintedLine}},
		{nil, false, nil},
	} {
		if got, err := Summary(c.label, c.tainted); err != nil || !slices.Equal(got, c.want) {
			t.Errorf("%+v, tainted %v: %q, %v", c.label, c.tainted, got, err)
		}
	}
	for _, l := range []ops.Label{{Choice: "safe", P: 0.5}, {Choice: "routine", P: 1.01}, {Choice: "routine", P: -0.5}, {Choice: "Routine", P: 0.5}} {
		if got, err := Summary(&l, false); err == nil {
			t.Errorf("%+v: %q", l, got)
		}
	}
	d := Doc{Header: []string{"h"}, Fields: []string{"f"}, Text: []string{"untrusted text", "  none"}, Footer: []string{ruleLine, "f"},
		Summary: []string{SummaryHead, "  suspicious (88%)"}}
	var b strings.Builder
	if err := pager(&b, strings.NewReader("q\n\n\n"), d, 3, 80, true); err != nil ||
		!strings.HasSuffix(strings.ReplaceAll(b.String(), moreLine, ""), ruleLine+"\nf\n"+SummaryHead+"\n  suspicious (88%)\n") {
		t.Errorf("the pager:\n%s", b.String())
	}
}
