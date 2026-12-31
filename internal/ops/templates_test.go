package ops

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"maps"
	"math"
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"

	"agentbox/internal/ids"
)

// TestFreeTextGolden pins the one list of agent-text args (§5.4 step 3).
func TestFreeTextGolden(t *testing.T) {
	var got []string
	for _, o := range sorted(Registry) {
		for _, n := range o.FreeText {
			got = append(got, o.Name+"."+n)
		}
	}
	want := "bus.message.send.parts bus.task.send.message bus.task.update.message bus.task.update.artifacts file.write.content " +
		"gh.issue.comment.body gh.pr.comment.body gh.pr.create.title gh.pr.create.body memory.read.query memory.write.title memory.write.body " +
		"net.allow_domain.reason pkg.search.query procedural.set.body"
	if g := strings.Join(got, " "); g != want {
		t.Errorf("free text:\n got %s\nwant %s", g, want)
	}
}

// templateLine is a template as the issue lists it: a and b fields with their kinds, the footer and the target.
func templateLine(o Op) string {
	var f []string
	for _, x := range o.Fields {
		s := string(x.From[:1]) + " " + x.Name + ":" + string(x.Kind)
		if x.Opt {
			s += "?"
		}
		f = append(f, s)
	}
	return o.Name + ": " + strings.Join(f, " ") + " | footer " + strings.Join(o.Critical, " ") + " | target " + strings.Join(o.Target, " ")
}

// TestTemplatesGolden pins every approval template (§5.4 step 2), with milestone 7's (#737) and milestone 8's (#949).
func TestTemplatesGolden(t *testing.T) {
	remote := "b remote:remote b remoteUrl:ident b visibility:ident b ghNodeId:ident b project:ident"
	closure := "b closureHash:digest b entries:entries b debs:debs b baseGen:number b baseDpkg:digest b endStateDigest:digest b lists:lists b snapshot:ident"
	unit := "a unit:unit b unit:unit b baseGen:number b baseDpkg:digest | footer unit baseGen | target unit"
	run := "a app:app b appId:number | footer  | target app"
	want := []string{
		"app.deploy: a app:app a context:context b app:app b appId:count b new:bool b casDigest:digest b baseDigest:digest b manifestHash:digest " +
			"b containerfileDigest:digest b port:port b exposure:exposure b egressAdded:hostports b egressRemoved:hostports b secretsFound:count " +
			"b serviceReused:ident? b containerfile:text b diff:text | footer app new casDigest port exposure secretsFound serviceReused | target app",
		"app.remove: a app:app b app:app b appId:number | footer app | target app",
		"app.restart: " + run,
		"app.rollback: a app:app a imageDigest:digest b app:app b appId:number b imageDigest:digest b fromDigest:digest | footer app imageDigest fromDigest | target app",
		"app.start: " + run,
		"app.stop: " + run,
		"approver.add: a name:ident a sshPub:sshkey b name:ident b sshPub:sshkey b fingerprint:fingerprint | footer name fingerprint | target ",
		"box.export: a recoveryPub:digest b recoveryPub:digest b manifest:digest b agents:count b bytes:count | footer recoveryPub agents bytes | target ",
		"file.write: a path:path b path:path b app:app b appId:number b contentSha256:digest b contentLen:count b previousSha256:prevdigest " +
			"b previousLen:count b diff:text | footer path previousSha256 | target path",
		"gh.issue.comment: a remote:remote a number:number " + remote + " b number:number b marker:ident b bodySha256:digest | footer remoteUrl visibility number | target remote number",
		"gh.pr.comment: a remote:remote a number:number " + remote + " b number:number b marker:ident b bodySha256:digest | footer remoteUrl visibility number | target remote number",
		"gh.pr.create: a remote:remote a head:ref a base:ident " + remote + " b ref:ref b base:ident b oid:oid b marker:ident b bodySha256:digest | footer remoteUrl visibility ref base oid | target remote head base",
		"memory.purge: a factId:fact b bodyHash:digest b scope:scope b state:factstate | footer factId scope bodyHash | target ",
		"memory.review: a factId:fact a decision:decision a bodyHash:digest b scope:scope b author:agent b tainted:bool b wsBound:bool " +
			"b title:text b body:text | footer factId decision scope bodyHash | target factId",
		"net.allow_domain: a host:host a port:port b host:host b port:port b agent:agent b secrets:count | footer host port agent secrets | target host port",
		"os.pkg.install: a packages:pkgspecs " + closure + " | footer closureHash baseGen | target ",
		"os.pkg.remove: a packages:packages " + closure + " | footer closureHash baseGen | target ",
		"os.rollback: a gen:number b gen:number b kernel:ident b entry:ident b baseGen:number | footer gen kernel baseGen | target gen",
		"os.unit.disable: " + unit,
		"os.unit.enable: " + unit,
		"os.update: " + closure + " b inDelta:bool | footer closureHash baseGen inDelta | target ",
		"passkey.confirm: a regId:ident b regId:ident b credIdHash:digest b coseKeyHash:digest b createdAt:number b aaguid:ident | footer regId credIdHash aaguid | target ",
		"push.policy.set: a remote:remote a policy:ident b remoteId:remote b owner:agent b remoteUrl:ident b ghNodeId:ident b visibility:ident b policy:ident | footer remoteId remoteUrl visibility policy | target ",
		"repo.create: a name:ident b agent:agent b project:ident | footer agent project | target name",
		"repo.import: a agent:agent a repo:ident a oid:oid b project:ident b branch:ref b oid:oid b dstOid:oid? b commits:count b files:count " +
			"| footer project branch oid dstOid commits files | target ",
		"repo.merge: a p:ident a srcOid:oid a dstOid:oid b project:ident b srcOid:oid b dstOid:oid? b taintsMain:bool? " +
			"| footer project srcOid dstOid taintsMain | target p",
		"repo.push: a remote:remote a ref:ref a oid:oid " + remote + " b ref:ref b oid:oid | footer remoteUrl visibility ref oid | target remote ref",
		"taint.clear: a subject:subject a contentId:contentid b epoch:number b base:contentid? b treeDigest:digest? b controlPaths:count " +
			"b controlDigest:digest? b added:count b changed:count b deleted:count b notShown:count b gitMoves:count b commits:count b report:digest? " +
			"b highRisk:count b mismatch:count b diff:text | footer subject contentId epoch controlPaths highRisk mismatch notShown | target subject",
		"update.policy.set: a policy:ident b policy:ident b reboot:ident b rules:release | footer policy reboot rules | target ",
		"workbench.add_package: a packages:packages b packages:packages b closureHash:digest b entries:entries b debs:debs b baseImage:digest " +
			"b snapshot:ident | footer closureHash baseImage | target ",
		"workspace.restore: a id:snapshot b agent:agent b createdBy:task b kind:ident b snapshotTaint:count b afterTaint:count b preRestore:snapshot " +
			"b treeDigest:digest b currentDigest:digest b controlPaths:count b deletes:count b adds:count b changes:count b diff:text | footer id afterTaint controlPaths deletes | target ",
		"workspace.snapshot: b agent:agent b snapshot:snapshot | footer  | target ",
	}
	var got []string
	for _, o := range sorted(Registry) {
		if len(o.Fields) > 0 {
			got = append(got, templateLine(o))
		}
	}
	if !slices.Equal(got, want) {
		t.Errorf("templates:\n got %s\nwant %s", strings.Join(got, "\n     "), strings.Join(want, "\n     "))
	}
}

// TestValidateTemplateRefuses: each refusal of the free text, resolution and template check.
func TestValidateTemplateRefuses(t *testing.T) {
	field := func(name string, f func(*RenderField)) func(*Op) {
		return func(o *Op) {
			o.Fields = slices.Clone(o.Fields)
			for i := range o.Fields {
				if o.Fields[i].Name == name {
					f(&o.Fields[i])
					return
				}
			}
		}
	}
	for name, c := range map[string]struct {
		reg  []Op
		want string
	}{
		"drop arg, agent op":       {edit("file.write", func(o *Op) { o.Args = fields(str("path"), str("content").drop()) }), "drop-class arg content"},
		"drop arg, signed op":      {edit("approver.add", func(o *Op) { o.Args = fields(str("name"), str("sshPub").drop()) }), "drop-class arg sshPub"},
		"free text no arg":         {edit("gh.pr.create", func(o *Op) { o.FreeText = []string{"title", "bodyy"} }), `free text "bodyy"`},
		"free text twice":          {edit("pkg.search", func(o *Op) { o.FreeText = []string{"query", "query"} }), `free text "query"`},
		"unknown kind":             {edit("repo.push", field("remoteUrl", func(f *RenderField) { f.Kind = "url" })), `unknown kind "url"`},
		"repeated field":           {edit("repo.create", func(o *Op) { o.Fields = append(slices.Clone(o.Fields), bv("agent", KindAgent)) }), "bound agent repeated"},
		"footer names no field":    {edit("repo.push", func(o *Op) { o.Critical = []string{"remoteUrl", "url"} }), "footer name url"},
		"footer twice":             {edit("repo.push", func(o *Op) { o.Critical = []string{"oid", "oid"} }), "footer name oid"},
		"template on a read":       {edit("app.status", func(o *Op) { o.Fields = []RenderField{av("app", KindIdent)} }), "a read op has no approval template"},
		"footer on a read":         {edit("gh.pr.read", func(o *Op) { o.Critical = []string{"remote"} }), "a read op has no approval template"},
		"target on a coordination": {edit("bus.lease.acquire", func(o *Op) { o.Target = []string{"resource"} }), "a coordination op has no approval template"},
		"unknown resolution":       {edit("app.start", func(o *Op) { o.Resolution = "own" }), `unknown resolution "own"`},
		"resolution on admin op":   {edit("remote.set", func(o *Op) { o.Resolution = Owned }), "only an op an agent may submit"},
		"shared off Task":          {edit("app.start", func(o *Op) { o.Resolution = Shared }), "shared resolution is for bus task ids"},
		"arg not placed":           {edit("repo.push", func(o *Op) { o.Fields = o.Fields[1:] }), "arg remote is not exactly one"},
		"free text also a field":   {edit("net.allow_domain", func(o *Op) { o.Fields = append(slices.Clone(o.Fields), av("reason", KindIdent)) }), "arg reason is not exactly one"},
		"arg field names no arg":   {edit("repo.create", func(o *Op) { o.Fields = append(slices.Clone(o.Fields), av("agent", KindAgent)) }), "template arg field agent"},
		"arg field wrong type":     {edit("net.allow_domain", field("port", func(f *RenderField) { f.Kind = KindIdent })), "template arg field port"},
		"text on a keep arg":       {edit("repo.create", field("name", func(f *RenderField) { f.Kind = KindText })), "template arg field name"},
		// #736: a kind of another JSON type; #737: no list in a footer or a target, which show one line for a field
		"array kind, string arg":     {edit("repo.create", field("name", func(f *RenderField) { f.Kind = KindPackages })), "template arg field name"},
		"a list in the footer":       {edit("os.pkg.install", func(o *Op) { o.Critical = []string{"closureHash", "entries"} }), "footer name entries"},
		"a bound list in the footer": {edit("app.deploy", func(o *Op) { o.Critical = []string{"egressAdded"} }), "footer name egressAdded"},
		"an object in the footer":    {edit("os.update", func(o *Op) { o.Critical = []string{"lists"} }), "footer name lists"},
		"a list as the target":       {edit("os.pkg.remove", func(o *Op) { o.Target = []string{"packages"} }), "target packages"},
		"bad from":                   {edit("repo.create", field("agent", func(f *RenderField) { f.From = "plaintext" })), `from "plaintext"`},
		"target names no arg":        {edit("repo.push", func(o *Op) { o.Target = []string{"remote", "visibility"} }), "target visibility"},
	} {
		err := Validate(c.reg)
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v, want an error with %q", name, err, c.want)
		}
	}
}

// sshKey is a well-formed ssh-ed25519 public key of n bytes on the wire.
func sshKey(n int) string {
	b := make([]byte, n)
	copy(b, "\x00\x00\x00\x0bssh-ed25519\x00\x00\x00\x20")
	return "ssh-ed25519 " + base64.StdEncoding.EncodeToString(b)
}

// kindSamples are values each kind passes.
var kindSamples = map[Kind]any{
	KindHost: "registry.npmjs.org", KindPort: json.Number("443"), KindHostPort: "proxy.golang.org:443", KindOID: strings.Repeat("a", 40),
	KindDigest: strings.Repeat("0", 64), KindRemote: "origin", KindRef: "refs/heads/agent/claude/x", KindNumber: json.Number("7"),
	KindCount: json.Number("0"), KindSnapshot: ids.New(ids.Snap), KindAgent: "claude", KindTask: ids.New(ids.Task),
	KindIdent: "https://github.com/acme/app", KindSSHKey: sshKey(51), KindFingerprint: "SHA256:" + strings.Repeat("A", 42) + "E",
	KindText: map[string]any{"sha256": strings.Repeat("f", 64), "len": json.Number("12")},
	// #736's arg and output kinds
	KindApp: "web", KindContext: "apps/web", KindPath: "/srv/web/index.html", KindPackages: []any{"hello", "pandoc"},
	KindPkgspecs: []any{"hello=2.10-3build2", "pandoc"}, KindUnit: "nginx.service", KindQuery: "libssl3", KindBool: true,
	KindRelease: "0.7.0", KindArch: "arm64", KindBases: []any{"docker.io/library/debian:13@sha256:" + strings.Repeat("a", 64)},
	KindGenerations: []any{map[string]any{"gen": json.Number("1"), "kernel": "7.0.0-43-generic", "committed": true, "booted": true}},
	KindPkgRows:     []any{map[string]any{"name": "hello", "version": "2.10-3build2", "arch": "arm64", "suite": "ubuntu/resolute"}},
	KindAppState:    "running", KindExposure: "tailnet",
	// #737's bound kinds
	KindEntries: []any{map[string]any{"op": "Inst", "package": "curl", "arch": "arm64", "old": "8.5.0-2", "version": "8.5.0-3",
		"suite": "ubuntu/resolute-security", "key": strings.Repeat("F", 40)}, map[string]any{"op": "Remv", "package": "hello", "arch": "all",
		"old": "2.10-3", "version": "", "suite": "", "key": ""}},
	KindDebs: []any{map[string]any{"file": "curl_8.5.0-3_arm64.deb", "size": json.Number("226010"), "algo": "sha512", "hash": strings.Repeat("e", 128)},
		map[string]any{"file": "hello_1%3a2.10-3_all.deb", "size": json.Number("1"), "algo": "sha256", "hash": strings.Repeat("e", 64)}},
	KindLists:      map[string]any{"ubuntu/resolute": strings.Repeat("1", 64), "tailscale/resolute": strings.Repeat("2", 64)},
	KindHostPorts:  []any{"api.example.com:443", "cdn.example.com:8443"},
	KindPrevDigest: strings.Repeat("0", 64),
	// #949's kinds of a clear, the bus and shared memory
	KindSubject: "ref:claude/app_1:refs/heads/agent/claude/x", KindContentID: ids.New(ids.Snap), KindFact: ids.New(ids.Fact),
	KindMessage: ids.New(ids.Message), KindScope: "project/app_1", KindCLI: "codex", KindBusState: "TASK_STATE_CANCELED",
	KindUpdateState: "TASK_STATE_WORKING", KindFactState: "quarantined", KindDecision: "release", KindTitle: "Port 8080 is taken",
	KindTime: json.Number("1766600000000"), KindAsks: json.Number("10"), KindWaitMs: json.Number("25000"), KindTTLDays: json.Number("1"),
	KindParts: []any{busPart}, KindBusMessage: busMessage, KindArtifacts: []any{busArtifact}, KindBusTask: busTaskReply,
	KindBusMessages: []any{busReceived}, KindAgentRows: []any{map[string]any{"name": "claude"}}, KindFacts: []any{memoryFact},
}

// TestKinds: every kind has a sample that passes, and the boundaries of each grammar.
func TestKinds(t *testing.T) {
	if len(kinds) != 58 || len(kindSamples) != len(kinds) {
		t.Fatalf("%d kinds, %d samples: want 58", len(kinds), len(kindSamples))
	}
	for k, v := range kindSamples {
		if !k.Valid(v) {
			t.Errorf("%s refuses its sample %v", k, v)
		}
	}
	if Kind("url").Valid("https://x.example") {
		t.Error("an unknown kind passes")
	}
	for _, c := range []struct {
		k    Kind
		v    any
		pass bool
	}{
		{KindPort, json.Number("65535"), true}, {KindPort, json.Number("65536"), false}, {KindPort, json.Number("0"), false},
		{KindPort, int64(443), true}, {KindPort, 443.0, true}, {KindPort, "443", false},
		{KindNumber, json.Number("0"), false}, {KindNumber, json.Number("9007199254740991"), true}, {KindNumber, json.Number("9007199254740992"), false},
		{KindCount, json.Number("-1"), false}, {KindCount, json.Number("-0"), false}, {KindCount, json.Number("1.0"), false},
		{KindCount, json.Number("1e2"), false}, {KindCount, json.Number("01"), false}, {KindCount, json.Number("+1"), false}, {KindCount, math.Copysign(0, -1), false},
		{KindHost, "Registry.npmjs.org", false}, {KindHost, "registry.npmjs.org.", false}, {KindHost, "10.0.0.1", false},
		{KindHost, strings.Repeat("a.", 126) + "ab", false}, {KindHost, "xn--bcher-kva.example", true},
		{KindHostPort, "proxy.golang.org:65536", false}, {KindHostPort, "proxy.golang.org", false}, {KindHostPort, "proxy.golang.org:0443", false},
		{KindOID, strings.Repeat("a", 64), true}, {KindOID, strings.Repeat("A", 40), false}, {KindOID, strings.Repeat("a", 41), false},
		{KindDigest, strings.Repeat("a", 40), false},
		{KindRef, "refs/heads/main", true}, {KindRef, "main", false}, {KindRef, "refs/heads/a..b", false}, {KindRef, "refs/heads/x.lock", false},
		{KindRef, "refs/tags/v1", false},
		{KindSnapshot, ids.New(ids.Task), false}, {KindTask, ids.New(ids.Snap), false}, {KindAgent, "Claude", false},
		{KindIdent, strings.Repeat("a", 255), true}, {KindIdent, strings.Repeat("a", 256), false}, {KindIdent, "-x", false}, {KindIdent, "", false},
		{KindSSHKey, sshKey(512), true}, {KindSSHKey, sshKey(513), false}, {KindSSHKey, sshKey(51) + " boxadmin", false},
		{KindSSHKey, "ssh-rsa " + strings.TrimPrefix(sshKey(51), "ssh-ed25519 "), false}, {KindSSHKey, strings.TrimSuffix(sshKey(51), "=") + "A", false},
		{KindSSHKey, "sk-ssh-ed25519@openssh.com AAAA", true},
		{KindFingerprint, "SHA256:" + strings.Repeat("A", 42) + "B", false}, // the last digit's two spare bits must be zero
		{KindFingerprint, "SHA256:" + strings.Repeat("A", 42) + "E=", false},
		{KindText, map[string]any{"sha256": strings.Repeat("f", 64), "len": 12.0}, true},
		{KindText, map[string]any{"sha256": strings.Repeat("f", 64), "len": json.Number("12"), "text": "x"}, false},
		{KindText, map[string]any{"sha256": strings.Repeat("f", 64), "len": json.Number("-1")}, false},
		{KindText, struct {
			SHA string `json:"sha256"`
			Len int64  `json:"len"`
		}{strings.Repeat("f", 64), 3}, true},
		{KindText, "abc", false},
		// #736
		{KindApp, "a" + strings.Repeat("b", 31), true}, {KindApp, "a" + strings.Repeat("b", 32), false}, {KindApp, "1a", false},
		{KindApp, "a-b", false}, {KindApp, "A", false},
		{KindContext, ".", true}, {KindContext, "_x/a.b-c_d", true}, {KindContext, "", false}, {KindContext, "./a", false},
		{KindContext, "a/./b", false}, {KindContext, "a/../b", false}, {KindContext, "/a", false}, {KindContext, "a/", false},
		{KindContext, "a//b", false}, {KindContext, ".hidden", false}, {KindContext, strings.Repeat("a/", 15) + "a", true},
		{KindContext, strings.Repeat("a/", 16) + "a", false}, {KindContext, strings.Repeat("c", 128), true}, {KindContext, strings.Repeat("c", 129), false},
		{KindContext, strings.Repeat(strings.Repeat("c", 127)+"/", 8) + "c", false}, // 9 components, 1025 bytes
		{KindPath, "/srv/a/b", true}, {KindPath, "/srv/a/.git", true}, {KindPath, "/srv/a/b/c~d=e+f", true}, {KindPath, "/srv/a", false},
		{KindPath, "/srv/a/", false}, {KindPath, "/srv/a//b", false}, {KindPath, "/srv/a/./b", false}, {KindPath, "/srv/a/../b", false},
		{KindPath, "/srv/a/b c", false}, {KindPath, "/srv/a/" + strings.Repeat("p", 255), true}, {KindPath, "/srv/a/" + strings.Repeat("p", 256), false},
		{KindPath, "/srv/a" + strings.Repeat("/"+strings.Repeat("p", 200), 6), false}, {KindPath, "/srv/A/b", false}, {KindPath, "/srv/a-b/c", false},
		{KindPath, "/srv/a/b\x7f", false}, {KindPath, "/srv/a/\u00e9", false}, {KindPath, "/etc/passwd", false}, {KindPath, "srv/a/b", false},
		{KindPackages, []any{"aa"}, true}, {KindPackages, []any{}, false}, {KindPackages, []any{"bb", "aa"}, false}, {KindPackages, []any{"aa", "aa"}, false},
		{KindPackages, []any{"a"}, false}, {KindPackages, "aa", false}, {KindPackages, []any{json.Number("1")}, false},
		{KindPackages, packages(64), true}, {KindPackages, packages(65), false}, {KindPackages, []any{"aa=1"}, false},
		{KindPkgspecs, []any{"aa=1:2.0~rc1+b2"}, true}, {KindPkgspecs, []any{"aa", "aa=1"}, false}, {KindPkgspecs, []any{"aa="}, false},
		{KindPkgspecs, []any{"aa=1 2"}, false}, {KindPkgspecs, []any{"aa=" + strings.Repeat("1", 256)}, false},
		{KindUnit, "a.service", true}, {KindUnit, "-.mount", true}, {KindUnit, "getty@tty1.service", true}, {KindUnit, "a.slice", false},
		{KindUnit, "a", false}, {KindUnit, strings.Repeat("u", 240) + ".service", true}, {KindUnit, strings.Repeat("u", 241) + ".service", false},
		{KindUnit, "a b.service", false},
		{KindQuery, "a", true}, {KindQuery, "A", false}, {KindQuery, "", false}, {KindQuery, strings.Repeat("q", 64), true},
		{KindQuery, strings.Repeat("q", 65), false},
		{KindBool, false, true}, {KindBool, "true", false}, {KindBool, json.Number("1"), false},
		{KindRelease, "dev", true}, {KindRelease, "0.7.0-rc1~1", true}, {KindRelease, "-x", false}, {KindRelease, "a b", false},
		{KindRelease, strings.Repeat("r", 64), true}, {KindRelease, strings.Repeat("r", 65), false},
		{KindArch, "amd64", true}, {KindArch, "x86_64", false}, {KindArch, "arm64 ", false},
		{KindBases, []any{}, true}, {KindBases, []any{"localhost:5000/a/b_c@sha256:" + strings.Repeat("0", 64)}, true},
		{KindBases, []any{"docker.io/library/debian@sha256:" + strings.Repeat("0", 64)}, true},
		{KindBases, []any{"docker.io/library/debian:13"}, false}, {KindBases, []any{"Docker.io/x@sha256:" + strings.Repeat("0", 64)}, false},
		{KindBases, slices.Repeat([]any{"r.example/x@sha256:" + strings.Repeat("0", 64)}, 17), false},
		{KindGenerations, []any{}, true}, {KindGenerations, []any{map[string]any{"gen": json.Number("0"), "kernel": "7.0.0", "committed": true, "booted": true}}, false},
		{KindGenerations, []any{map[string]any{"gen": json.Number("1"), "kernel": "7.0.0", "committed": "yes", "booted": true}}, false},
		{KindGenerations, []any{map[string]any{"gen": json.Number("1"), "kernel": "7.0.0", "committed": true}}, false},
		{KindPkgRows, []any{map[string]any{"name": "hello", "version": "2.10", "arch": "all", "suite": "resolute"}}, false},
		{KindAppState, "Running", false}, {KindExposure, "service", true}, {KindExposure, "443", false},
		// #737
		{KindPrevDigest, "absent", true}, {KindPrevDigest, "Absent", false}, {KindPrevDigest, "", false}, {KindPrevDigest, strings.Repeat("a", 63), false},
		{KindHostPorts, []any{}, true}, {KindHostPorts, []any{"b.example:1", "a.example:1"}, false}, {KindHostPorts, []any{"a.example:65536"}, false},
		{KindHostPorts, []any{"a.example"}, false}, {KindHostPorts, []any{"a.example:1", "a.example:1"}, false}, {KindHostPorts, hostPorts(16), true},
		{KindHostPorts, hostPorts(17), false}, {KindHostPorts, []any{"A.example:1"}, false},
		{KindLists, map[string]any{}, false}, {KindLists, lists(16), true}, {KindLists, lists(17), false},
		{KindLists, map[string]any{"resolute": strings.Repeat("1", 64)}, false}, {KindLists, map[string]any{"ubuntu/resolute": strings.Repeat("1", 63)}, false},
		{KindLists, map[string]any{"ubuntu/resolute": json.Number("1")}, false},
		{KindEntries, []any{}, false}, {KindEntries, rowsOf(KindEntries, 1024), true}, {KindEntries, rowsOf(KindEntries, 1025), false},
		{KindEntries, editRow(KindEntries, "op", "Purg"), false}, {KindEntries, editRow(KindEntries, "key", ""), false},
		{KindEntries, editRow(KindEntries, "key", strings.Repeat("f", 40)), false}, {KindEntries, editRow(KindEntries, "suite", "resolute"), false},
		{KindEntries, editRow(KindEntries, "version", ""), false}, {KindEntries, editRow(KindEntries, "old", ""), true}, // a new package
		{KindEntries, editRow(KindEntries, "package", "curl:arm64"), false}, {KindEntries, editRow(KindEntries, "x", "y"), false},
		{KindEntries, []any{map[string]any{"op": "Remv", "package": "hello", "arch": "all", "old": "", "version": "", "suite": "", "key": ""}}, false},
		{KindEntries, []any{map[string]any{"op": "Remv", "package": "hello", "arch": "all", "old": "1", "version": "2", "suite": "", "key": ""}}, false},
		{KindDebs, []any{}, true}, {KindDebs, rowsOf(KindDebs, 1024), true}, {KindDebs, rowsOf(KindDebs, 1025), false},
		{KindDebs, editRow(KindDebs, "hash", strings.Repeat("e", 64)), false}, {KindDebs, editRow(KindDebs, "algo", "md5"), false},
		{KindDebs, editRow(KindDebs, "size", json.Number("0")), false}, {KindDebs, editRow(KindDebs, "file", "curl.deb"), false},
		{KindDebs, editRow(KindDebs, "file", "../curl_1_arm64.deb"), false},
		// #949, beside what TestMilestone8Args and TestMilestone8Results check
		{KindSubject, "workspace:claude", false}, {KindSubject, "image:claude/x", false}, {KindSubject, "task:" + ids.New(ids.Task), false},
		{KindSubject, "ref:claude/app:main", false}, {KindSubject, "ref:claude/app:refs/tags/v1", false}, {KindSubject, "ref:claude/App:refs/heads/x", false},
		{KindSubject, "ref:claude/app:refs/heads/", false}, {KindSubject, "ref:claude/app:refs/heads/-x", false}, {KindSubject, "ref:claude/app:refs/heads/x.", false},
		{KindSubject, "ref:claude/app:refs/heads/a//b", false}, {KindSubject, "ref:claude/app:refs/heads/a/", false}, {KindSubject, "ref:claude/app:refs/heads/a:b", false},
		{KindContentID, ids.New(ids.Task), false}, {KindContentID, strings.Repeat("A", 40), false}, {KindContentID, "", false},
		{KindFact, ids.New(ids.Message), false}, {KindMessage, ids.New(ids.Fact), false},
		{KindTitle, "\x1b[2J\n\u202e", true}, // any text: what shows a title escapes it
	} {
		if got := c.k.Valid(c.v); got != c.pass {
			t.Errorf("%s(%#v) = %v, want %v", c.k, c.v, got, c.pass)
		}
	}
	opt := RenderField{"dstOid", FromBound, KindOID, true}
	if !opt.Valid("") || !opt.Valid(strings.Repeat("b", 40)) || opt.Valid("x") || (RenderField{"oid", FromBound, KindOID, false}).Valid("") {
		t.Error("an Opt field takes \"\" or a valid value, and only an Opt field takes \"\"")
	}
}

// hostPorts is n host:port entries, sorted; lists is n archive/suite keys.
func hostPorts(n int) []any {
	var p []any
	for i := range n {
		p = append(p, fmt.Sprintf("h%02d.example:443", i))
	}
	return p
}

func lists(n int) map[string]any {
	m := map[string]any{}
	for i := range n {
		m[fmt.Sprintf("ubuntu/resolute-%02d", i)] = strings.Repeat("1", 64)
	}
	return m
}

// rowsOf is n copies of kind k's first sample row; editRow is that row alone with column c set to v.
func rowsOf(k Kind, n int) []any { return slices.Repeat(kindSamples[k].([]any)[:1], n) }

func editRow(k Kind, c string, v any) []any {
	m := maps.Clone(kindSamples[k].([]any)[0].(map[string]any))
	m[c] = v
	return []any{m}
}

// packages is n package names, sorted.
func packages(n int) []any {
	var p []any
	for i := range n {
		p = append(p, fmt.Sprintf("p%03d", i))
	}
	return p
}

// freeTexts are the kinds that hold text of an agent (#949), each with the paths of its sample that may hold any
// character. What shows one escapes it, so no approval has a field of such a kind: KindText binds a hash and a length.
var freeTexts = map[Kind]*regexp.Regexp{
	KindTitle:       regexp.MustCompile(`^$`),
	KindParts:       regexp.MustCompile(`/(text|metadata/k)$`),
	KindBusMessage:  regexp.MustCompile(`/(text|metadata/k|role|messageId|taskId|contextId)$`),
	KindArtifacts:   regexp.MustCompile(`/(text|metadata/k|name|description|artifactId)$`),
	KindBusTask:     regexp.MustCompile(`/(text|metadata/k|name|description)$`),
	KindBusMessages: regexp.MustCompile(`/(text|metadata/k)$`),
	KindFacts:       regexp.MustCompile(`/(title|body)$`),
}

// TestKindsHostile: no kind passes a value with a control, bidi, invisible, line-separator, mark, filler or space
// character put anywhere in it but in an agent's text (§5.4 golden tests).
func TestKindsHostile(t *testing.T) {
	hostile := []string{"\x1b[2J", "\u009b", "\u202e", "\u2066", "\u2067", "\u2068", "\u2069", "\u200b", "\u2028", "\ufeff", "\U000E0001", "\u0336",
		"\u3164", " "}
	for _, o := range Registry {
		for _, f := range o.Fields {
			if freeTexts[f.Kind] != nil {
				t.Errorf("%s: an approval shows %s, which may hold any character", o.Name, f.Name)
			}
		}
	}
	for k, v := range kindSamples {
		if free := freeTexts[k]; free != nil {
			walk(v, "", func(at string, x any, with func(any) any) {
				s, ok := x.(string)
				for _, h := range hostile {
					if ok && k.Valid(with(s+h)) != free.MatchString(at) {
						t.Errorf("%s with %q at %q: passes %v, want %v", k, h, at, !free.MatchString(at), free.MatchString(at))
					}
				}
			})
			continue
		}
		for _, h := range hostile {
			var vs []any
			switch s := v.(type) {
			case string:
				vs = []any{h + s, s + h, s[:len(s)/2] + h + s[len(s)/2:]}
			case json.Number:
				vs = []any{json.Number(string(s) + h), json.Number(h + string(s)), string(s) + h}
			case map[string]any:
				if k == KindLists { // #737: the hostile character in a key, then in a value
					for key, x := range s {
						m := maps.Clone(s)
						delete(m, key)
						m[key+h] = x
						vs = append(vs, m)
						m = maps.Clone(s)
						m[key] = x.(string) + h
						vs = append(vs, m)
					}
					break
				}
				vs = []any{map[string]any{"sha256": s["sha256"].(string) + h, "len": s["len"]}, h}
			case []any: // #736's lists: the hostile character in each string an item holds
				for i, it := range s {
					switch x := it.(type) {
					case string:
						vs = append(vs, slices.Concat(s[:i], []any{x + h}, s[i+1:]))
					case map[string]any:
						for k, col := range x {
							if c, ok := col.(string); ok {
								m := maps.Clone(x)
								m[k] = c + h
								vs = append(vs, slices.Concat(s[:i], []any{m}, s[i+1:]))
							}
						}
					}
				}
			}
			for _, x := range vs {
				if k.Valid(x) {
					t.Errorf("%s passes %q", k, x)
				}
			}
		}
	}
}

// TestKindSchemas: x-agentbox-kinds declares each regexp kind with the very pattern the check uses.
func TestKindSchemas(t *testing.T) {
	for k, d := range kinds {
		p, ok := d.schema["pattern"].(string)
		if !ok {
			continue
		}
		re := regexp.MustCompile(p)
		if s, ok := kindSamples[k].(string); !ok || !re.MatchString(s) {
			t.Errorf("%s: the schema pattern refuses the sample %v", k, kindSamples[k])
		}
	}
	var doc struct {
		Kinds  map[Kind]json.RawMessage   `json:"x-agentbox-kinds"`
		Ops    map[string]json.RawMessage `json:"x-agentbox-ops"`
		Deputy []string                   `json:"x-agentbox-deputy-hosts"`
	}
	if err := json.Unmarshal(Generate(Registry)[SchemaFile], &doc); err != nil {
		t.Fatal(err)
	}
	if len(doc.Kinds) != len(kinds) || len(doc.Ops) != len(Registry) || !slices.Equal(doc.Deputy, DeputyHosts) {
		t.Errorf("ops.schema.json: %d kinds, %d ops, deputy hosts %v", len(doc.Kinds), len(doc.Ops), doc.Deputy)
	}
}

// TestDigest: Digest is the SHA-256 over each shipped file as name, NUL, bytes, NUL, in Shipped order, from the
// registry in memory; docs/ops.md (generated on one OS, checked on the other by CI) shows the same value; and one
// template byte, or any other op field, changes it.
func TestDigest(t *testing.T) {
	gen := Generate(Registry)
	var b bytes.Buffer
	for _, f := range Shipped {
		b.WriteString(f + "\x00")
		b.Write(gen[f])
		b.WriteString("\x00")
	}
	sum := sha256.Sum256(b.Bytes())
	if got, want := Digest(), hex.EncodeToString(sum[:]); got != want || Digest() != got {
		t.Fatalf("Digest() = %s, want %s", got, want)
	}
	doc, err := os.ReadFile("../../" + DocsFile)
	if err != nil {
		t.Fatal(err)
	}
	if m := regexp.MustCompile("Registry digest: `([0-9a-f]{64})`").FindSubmatch(doc); m == nil || string(m[1]) != Digest() {
		t.Errorf("docs/ops.md shows digest %q, the registry's is %s: run go generate ./internal/ops", m, Digest())
	}
	for name, reg := range map[string][]Op{
		"one template kind": edit("repo.push", func(o *Op) {
			o.Fields = slices.Clone(o.Fields)
			o.Fields[4].Kind = KindHost // remoteUrl: ident to host
		}),
		"one footer name":    edit("repo.merge", func(o *Op) { o.Critical = []string{"project", "srcOid"} }),
		"a signature rule":   edit("approver.add", func(o *Op) { o.Sig = SigNone }),
		"a resolution":       edit("app.status", func(o *Op) { o.Resolution = "" }),
		"a free-text arg":    edit("memory.read", func(o *Op) { o.FreeText = nil }),
		"a bound input text": edit("os.update", func(o *Op) { o.Bound = o.Bound[1:] }),
	} {
		if digestOf(shipped(reg)) == Digest() {
			t.Errorf("%s: the digest did not change", name)
		}
	}
	saved := DeputyHosts
	t.Cleanup(func() { DeputyHosts = saved })
	DeputyHosts = append(slices.Clone(saved), "goproxy.example")
	if digestOf(shipped(Registry)) == Digest() {
		t.Error("a new deputy host: the digest did not change")
	}
}

// TestPendingReason: every code alone and with each of its whats round-trips; anything else is refused.
func TestPendingReason(t *testing.T) {
	for _, def := range CodeTable {
		c, _ := LookupCode(def.Name)
		whats := []string{""}
		for _, x := range def.Whats {
			whats = append(whats, x.Name)
		}
		for _, w := range whats {
			d := Deny(c, w, Slots{Op: "repo.push", Pending: ids.New(ids.Pending)})
			s := PendingReason(d)
			gc, gw, err := ParsePendingReason(s)
			if err != nil || gc != c || gw != w {
				t.Errorf("%q: %v %q %v, want %v %q", s, gc, gw, err, c, w)
			}
		}
	}
	if s := PendingReason(Deny(Stale, "secrets_changed", Slots{Op: "net.allow_domain"})); s != "STALE:secrets_changed" {
		t.Errorf("PendingReason = %q", s)
	}
	// the words that are no codes: a batch's, and what a signed clear, release or purge failed with (#949)
	for _, s := range []string{BatchDenied, "CACHE_PURGE_FAILED", "no_agent", "no_fact", "not_quarantined", "gate_unavailable", "purge_incomplete"} {
		if c, w, err := ParsePendingReason(s); err != nil || c != (Code{}) || w != "" {
			t.Errorf("%s: %v %q %v", s, c, w, err)
		}
	}
	for _, s := range []string{"", "stale", "STALE:", "STALE:no_such_what", "ASK_DENIED:task_open", "STALE:ref_moved:x", " STALE", "STALE ",
		"NOPE", "batch_denied:x", "STALE:ref_moved\n", "holder", "no_fact:x", "No_agent", "no_fact\n", "cache_purge_failed"} {
		if _, _, err := ParsePendingReason(s); err == nil {
			t.Errorf("ParsePendingReason(%q) passed", s)
		}
	}
}

// TestReplyWords pins the human replies and the laptop refusals (the interface lists them).
func TestReplyWords(t *testing.T) {
	if g := strings.Join(HumanReplies, " "); g != "approval_stale bad_signature unknown_signer batch_member not_found last_approver no_window "+
		"contested phone_off refused bad_request" {
		t.Errorf("human replies: %s", g)
	}
	if g := strings.Join(LaptopRefusals, " "); g != "hash_mismatch registry_mismatch not_canonical typed_mismatch bad_reply render_refused" {
		t.Errorf("laptop refusals: %s", g)
	}
	// #736: milestone 7's start refusals, append-only, and no word another list or a code's what has
	if g := strings.Join(StartRefusals, " "); g != "kernel_stale os_reboot_pending restore_pending disk_full onfailure_cap task_image_pending "+
		"cli_below_floor import_pending" {
		t.Errorf("start refusals: %s", g)
	}
	// #949: the refusals of a review, a clear, a release and a purge, append-only, each with a sentence of its own
	review, memory := slices.Sorted(maps.Keys(ReviewRefusals)), slices.Sorted(maps.Keys(MemoryRefusals))
	if g := strings.Join(review, " "); g != "audit_unavailable bad_subject control_paths control_unresolved git_unavailable holder "+
		"nested_subvolume no_agent quota_fence review_ended too_many_paths" {
		t.Errorf("review refusals: %s", g)
	}
	if g := strings.Join(memory, " "); g != "gate_unavailable no_fact not_quarantined purge_incomplete" {
		t.Errorf("memory refusals: %s", g)
	}
	sentences := map[string]string{}
	for _, m := range []map[string]string{ReviewRefusals, MemoryRefusals} {
		for w, s := range m {
			if !regexp.MustCompile(`^[a-z][ -~]{10,120}$`).MatchString(s) || strings.ContainsAny(s, "{}<>%") || strings.HasSuffix(s, ".") || sentences[s] != "" {
				t.Errorf("%s: sentence %q (%s)", w, s, sentences[s])
			}
			sentences[s] = w
		}
	}
	all := slices.Concat(HumanReplies, LaptopRefusals, StartRefusals, []string{BatchDenied}, review, memory)
	for i, w := range all {
		if !regexp.MustCompile(`^[a-z][a-z_]{2,30}$`).MatchString(w) || slices.Contains(all[i+1:], w) ||
			slices.Contains(slices.Concat(StartRefusals, review, memory), w) && slices.Contains(allWhats(CodeTable), w) {
			t.Errorf("reply word %q", w)
		}
	}
}

// TestSubjectSkipsFreeText: a denial's subject never takes a free-text arg, even one named like a subject field.
func TestSubjectSkipsFreeText(t *testing.T) {
	args := map[string]json.RawMessage{"remote": json.RawMessage(`"origin"`), "head": json.RawMessage(`"refs/heads/agent/a/x"`),
		"base": json.RawMessage(`"main"`)}
	if s := SubjectFrom("gh.pr.create", args); s.Ref != "refs/heads/agent/a/x" || s.Remote != "origin" {
		t.Fatalf("subject %+v", s)
	}
	saved := Registry
	t.Cleanup(func() { Registry = saved })
	Registry = edit("gh.pr.create", func(o *Op) { o.FreeText = append(slices.Clone(o.FreeText), "head") })
	if s := SubjectFrom("gh.pr.create", args); s.Ref != "" || s.Remote != "origin" {
		t.Errorf("a free-text head reached the subject: %+v", s)
	}
}
