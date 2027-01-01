package ops

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

const genDir = "../../gen"

// TestGenerated is the golden test: the checked-in generated files are what the registry generates now.
func TestGenerated(t *testing.T) {
	for name, want := range Generate(Registry) {
		p := filepath.Join(genDir, name)
		if strings.Contains(name, "/") {
			p = filepath.Join("../..", name)
		}
		got, err := os.ReadFile(p)
		if err != nil || !bytes.Equal(got, want) {
			t.Errorf("%s is stale (%v): run go generate ./internal/ops", p, err)
		}
	}
	if err := Check(genDir); err != nil {
		t.Fatal(err)
	}
}

func set(reg []Op, keep func(Op) bool) []string {
	var n []string
	for _, o := range sorted(reg) {
		if keep(o) {
			n = append(n, o.Name)
		}
	}
	return n
}

func TestGoldenSets(t *testing.T) {
	for _, c := range []struct {
		name string
		keep func(Op) bool
		want string
	}{
		{"phone-eligible (reversible)", func(o Op) bool { return o.Reversible }, "file.write workspace.restore"},
		{"taintsOutput", func(o Op) bool { return o.TaintsOutput }, "app.logs gh.issue.read gh.pr.read"},
		{"workspaceBindable", func(o Op) bool { return o.WorkspaceBindable }, "memory.forget memory.write"},
		{"bus and memory ops", func(o Op) bool { return strings.HasPrefix(o.Name, "bus.") || strings.HasPrefix(o.Name, "memory.") },
			"bus.agents.list bus.inbox.ack bus.inbox.read bus.lease.acquire bus.lease.heartbeat bus.lease.release bus.message.send " +
				"bus.task.cancel bus.task.claim bus.task.get bus.task.send bus.task.update memory.forget memory.purge memory.read memory.review memory.write"},
		// #736: milestone 7's seven admin ops, whose handlers are their issues'; #370: attach.login and attach.logout
		{"not Cedar-gated", func(o Op) bool { return o.Group == "" },
			"agent.add agent.attach agent.remove agent.skills.set approver.add approver.remove apps.base.add apps.base.remove apps.stop " +
				"attach.login attach.logout attach.rescan box.export budget.set cache.purge egress.allow egress.remove go.private.set memory.purge memory.review onfailure.set op.resolve " +
				"os.plan passkey.confirm passkey.register passkey.revoke pending.deny phone.setup policy.set procedural.set push.policy.set " +
				"remote.set repo.export repo.import secret.set snapshot.remove taint.clear update.policy.set workbench.plan workbench.rollback " +
				"workspace.get workspace.put"},
		{"signed admin ops (§5.3 admin trust)", func(o Op) bool { return o.Class == Admin && o.Sig != SigNone && len(o.Bound) > 0 },
			"approver.add box.export memory.purge memory.review passkey.confirm push.policy.set repo.import taint.clear update.policy.set"},
		{"signed only to set allow", func(o Op) bool { return o.Sig == SigAllow }, "push.policy.set"},
		// #744: a signed delta lets nightlies run unsigned, so only an approver turns it on; off runs at once
		{"signed only to set delta", func(o Op) bool { return o.Sig == SigDeltaOn }, "update.policy.set"},
		{"signed only to release", func(o Op) bool { return o.Sig == SigRelease }, "memory.review"},
		{"shared resolution", func(o Op) bool { return o.Resolution == Shared }, "bus.task.cancel bus.task.claim bus.task.get bus.task.update"},
		{"owned resolution", func(o Op) bool { return o.Resolution == Owned },
			"app.deploy app.logs app.remove app.restart app.rollback app.start app.status app.stop ask.status bus.inbox.ack bus.lease.heartbeat " +
				"bus.lease.release file.write gh.issue.comment gh.issue.read gh.pr.comment gh.pr.create gh.pr.read memory.forget repo.merge repo.push " +
				"workspace.restore"},
		// every op with an effect, repo.create's included (a Cedar Ask on it is signable), milestone 7's (#737) and the clear's,
		// the release's and the purge's (#949) before their binders; the memory writes are agentboxd's and never ask (§8)
		{"approval templates", func(o Op) bool { return len(o.Fields) > 0 },
			"app.deploy app.remove app.restart app.rollback app.start app.stop approver.add box.export file.write gh.issue.comment gh.pr.comment " +
				"gh.pr.create memory.purge memory.review net.allow_domain os.pkg.install os.pkg.remove os.rollback os.unit.disable os.unit.enable " +
				"os.update passkey.confirm push.policy.set repo.create repo.import repo.merge repo.push taint.clear update.policy.set workbench.add_package " +
				"workspace.restore workspace.snapshot"},
		{"signed unless inside the update delta", func(o Op) bool { return o.Sig == SigDelta }, "os.update"},
		{"Cedar but no MCP tool", func(o Op) bool { return o.Group != "" && !slices.Contains(names(toolOps(Registry)), o.Name) },
			"bus.lease.acquire bus.lease.heartbeat bus.lease.release bus.task.claim os.update"},
		{"hidden from an agent's tools (#949)", func(o Op) bool { return o.Hidden },
			"bus.lease.acquire bus.lease.heartbeat bus.lease.release bus.task.claim"},
		{"remote writes", func(o Op) bool { return o.Rollback == CovExternal || o.Name == "repo.push" }, "gh.issue.comment gh.pr.comment gh.pr.create repo.push"},
		// #221: a clean reader skips tainted rows unless it passes raise: true (§5.3), and the tool says so
		{"clean reader's raise", func(o Op) bool {
			return slices.Contains(o.Args, flag("raise").opt().is(KindBool)) && strings.Contains(o.Desc, "raise: true")
		}, "bus.inbox.read bus.task.get memory.read"},
	} {
		if got := strings.Join(set(Registry, c.keep), " "); got != c.want {
			t.Errorf("%s:\n got %s\nwant %s", c.name, got, c.want)
		}
	}
	for _, n := range []string{"ask.quote", "ask.status", "ask.batch"} {
		if !slices.Contains(names(toolOps(Registry)), n) {
			t.Errorf("%s is not an MCP tool", n)
		}
	}
}

// TestAuditClasses pins every non-keep field (§9 defaults).
func TestAuditClasses(t *testing.T) {
	var got []string
	for _, o := range sorted(Registry) {
		for _, f := range o.Args {
			if f.Audit != Keep {
				got = append(got, o.Name+"."+f.Name+"="+string(f.Audit))
			}
		}
		for _, f := range o.Out {
			if f.Audit != Keep {
				got = append(got, o.Name+".out."+f.Name+"="+string(f.Audit))
			}
		}
	}
	want := "app.logs.out.log=hash ask.batch.ops=members ask.quote.ops=members attach.login.value=drop bus.inbox.read.out.messages=hash bus.message.send.parts=hash " +
		"bus.task.get.out.task=hash bus.task.send.message=hash bus.task.update.message=hash bus.task.update.artifacts=hash file.write.content=hash " +
		"gh.issue.comment.body=hash gh.issue.read.out.issue=hash gh.pr.comment.body=hash gh.pr.create.title=hash gh.pr.create.body=hash " +
		"gh.pr.read.out.pr=hash memory.read.query=hash memory.read.out.facts=hash memory.write.title=hash memory.write.body=hash " +
		"phone.setup.out.token=drop policy.set.policy=hash procedural.set.body=hash secret.set.value=drop"
	if g := strings.Join(got, " "); g != want {
		t.Errorf("non-keep fields:\n got %s\nwant %s", g, want)
	}
	// A keep-class array or object is logged whole, so none may carry another op's args (those are members class).
	got = nil
	for _, o := range sorted(Registry) {
		for _, f := range slices.Concat(o.Args, o.Out) {
			if f.Audit == Keep && (f.Type == "array" || f.Type == "object") {
				got = append(got, o.Name+"."+f.Name)
			}
		}
	}
	want = "agent.skills.set.skills attach.rescan.tasks budget.set.budgets bus.agents.list.agents os.generations.generations os.pkg.install.packages " +
		"os.pkg.remove.packages os.plan.args pending.deny.strike pkg.search.packages system.info.appBases workbench.add_package.packages " +
		"workbench.plan.packages workspace.put.names"
	if g := strings.Join(got, " "); g != want {
		t.Errorf("keep-class arrays and objects:\n got %s\nwant %s", g, want)
	}
	// os.plan's args are a target's (#740): every target's args are keep class with no free text, so they log whole
	for _, n := range OSPlanTargets {
		o, ok := Lookup(n)
		if !ok || o.Class != OS || len(o.FreeText) > 0 || slices.ContainsFunc(o.Args, func(f Field) bool { return f.Audit != Keep }) {
			t.Errorf("os.plan target %s: not an os op whose args are all keep class", n)
		}
	}
}

func TestAskLines(t *testing.T) {
	// #221: agentboxd carries out memory.write's Ask as quarantine, released by memory review, never as an ask (§8), and
	// refuses a memory.forget that policy would ask about (#949)
	quarantine := "Never uses your task's ask budget; a tainted or shared-scope write may be quarantined until a human reviews it."
	for name, want := range map[string]string{"app.status": askNever, "bus.task.send": askNever, "file.write": askPhone, "memory.forget": askNever,
		"memory.write": quarantine, "workspace.restore": askAlwaysPhone, "app.deploy": askAlways, "gh.pr.create": askAlways, "ask.batch": askAlways,
		"repo.push": askPush} {
		i := slices.IndexFunc(Registry, func(o Op) bool { return o.Name == name })
		if got := askLine(Registry[i]); got != want {
			t.Errorf("%s: %q, want %q", name, got, want)
		}
	}
}

func edit(name string, f func(*Op)) []Op {
	reg := slices.Clone(Registry)
	for i := range reg {
		if reg[i].Name == name {
			f(&reg[i])
		}
	}
	return reg
}

func TestValidateRefuses(t *testing.T) {
	if err := Validate(Registry); err != nil {
		t.Fatal(err)
	}
	for name, reg := range map[string][]Op{
		"reversible without coverage": edit("repo.push", func(o *Op) { o.Reversible = true }),
		"reversible with n/a":         edit("app.start", func(o *Op) { o.Reversible = true; o.Rollback = CovNA }),
		"taintsOutput with keep out":  edit("gh.pr.read", func(o *Op) { o.Out = fields(obj("pr")) }),
		"taintsOutput on a write":     edit("file.write", func(o *Op) { o.TaintsOutput = true; o.Out = fields(str("x").hash()) }),
		"bindable rootd op":           edit("file.write", func(o *Op) { o.WorkspaceBindable = true }),
		"unsigned live op":            edit("gh.pr.create", func(o *Op) { o.Sig = SigNone }),
		"signed read":                 edit("app.status", func(o *Op) { o.Sig = SigAlways }),
		"wrong group":                 edit("memory.write", func(o *Op) { o.Group = GSafe }),
		"admin op as Cedar action":    edit("secret.set", func(o *Op) { o.Group = GSideEffect }),
		"agent op with no resource":   edit("app.start", func(o *Op) { o.Resource = nil }),
		"tool with no description":    edit("app.start", func(o *Op) { o.Desc = "" }),
		"duplicate field":             edit("file.write", func(o *Op) { o.Args = append(o.Args, str("path")) }),
		"bad audit class":             edit("file.write", func(o *Op) { o.Args = fields(str("path"), Field{Name: "content", Type: "string"}) }),
		"signed op binds nothing":     edit("taint.clear", func(o *Op) { o.Bound = nil }),
		"members off an ops array":    edit("ask.batch", func(o *Op) { o.Args = fields(str("shape"), list("ops")) }),
		"members on a non-ops field":  edit("file.write", func(o *Op) { o.Args = fields(str("path"), members("content")) }),
		// #736, #949: a kind is the grammar of a keep-class or hash-class field of its own type
		"a kind of another type":              edit("app.status", func(o *Op) { o.Args = fields(str("app").is(KindPackages)) }),
		"a hash field's kind of another type": edit("file.write", func(o *Op) { o.Args = fields(str("path"), str("content").hash().is(KindParts)) }),
		"a kind on a drop field":              edit("secret.set", func(o *Op) { o.Args = fields(str("name"), str("value").drop().is(KindIdent)) }),
		"a kind on a members field":           edit("ask.batch", func(o *Op) { o.Args = fields(str("shape"), members("ops").is(KindParts)) }),
		"an unknown kind":                     edit("app.status", func(o *Op) { o.Args = fields(str("app").is("appname")) }),
		"a hidden admin op":                   edit("taint.clear", func(o *Op) { o.Hidden = true }),
		"a hidden op that only a human calls": edit("os.update", func(o *Op) { o.Hidden = true }),
		"duplicate op":                        append(slices.Clone(Registry), Registry[0]),
		"bad name":                            append(slices.Clone(Registry), admin("Bad", SigNone)),
	} {
		if err := Validate(reg); err == nil {
			t.Errorf("%s: Validate passed", name)
		}
	}
	if err := Validate(edit("file.write", func(o *Op) { o.Args = fields(str("path").is(KindPath), str("content").hash().is(KindIdent)) })); err != nil {
		t.Errorf("a kind on a hash field: %v", err)
	}
	if err := Validate(edit("app.start", func(o *Op) { o.Hidden = true })); err != nil {
		t.Errorf("a hidden op of an agent: %v", err)
	}
	// B-G2: the bindable set is exactly memory.write and memory.forget. A memory.note that passes every other rule is
	// refused only once it is bindable.
	i := slices.IndexFunc(Registry, func(o Op) bool { return o.Name == "memory.write" })
	note := Registry[i]
	note.Name, note.WorkspaceBindable, note.Quotable, note.Exact = "memory.note", false, false, false
	if err := Validate(append(slices.Clone(Registry), note)); err != nil {
		t.Fatalf("an unbindable memory.note: %v", err)
	}
	note.WorkspaceBindable = true
	if err := Validate(append(slices.Clone(Registry), note)); err == nil || err.Error() != "memory.note: workspaceBindable is only for memory.write and "+
		"memory.forget, with logical rollback, agentboxd alone executing it and no remote effect (§5.1)" {
		t.Fatalf("a bindable memory.note: %v", err)
	}
}

func copyGen(t *testing.T) string {
	d := t.TempDir()
	for _, f := range Shipped {
		b, err := os.ReadFile(filepath.Join(genDir, f))
		if err != nil {
			t.Fatal(err)
		}
		os.WriteFile(filepath.Join(d, f), b, 0o644)
	}
	return d
}

// bound tampers with ops.schema.json's bound schemas through edit, re-encoding the file.
func bound(t *testing.T, edit func(b map[string]any)) func(string) {
	return func(d string) {
		p := filepath.Join(d, SchemaFile)
		var doc map[string]any
		b, _ := os.ReadFile(p)
		if err := json.Unmarshal(b, &doc); err != nil {
			t.Fatal(err)
		}
		edit(doc["bound"].(map[string]any))
		b, _ = json.MarshalIndent(doc, "", "  ")
		os.WriteFile(p, b, 0o644)
	}
}

// del drops key k from op's required bound keys; add adds one.
func del(b map[string]any, op, k string) {
	s := b[op].(map[string]any)
	s["required"] = slices.DeleteFunc(s["required"].([]any), func(x any) bool { return x == k })
}

func add(b map[string]any, op, k string) {
	s := b[op].(map[string]any)
	s["required"] = append(s["required"].([]any), k)
}

// TestCheckRefuses is the gate's unit half: every kind of registry mismatch refuses startup.
func TestCheckRefuses(t *testing.T) {
	rewrite := func(f, old, new string) func(string) {
		return func(d string) {
			p := filepath.Join(d, f)
			b, _ := os.ReadFile(p)
			if !bytes.Contains(b, []byte(old)) {
				t.Fatalf("%s: no %q", f, old)
			}
			os.WriteFile(p, bytes.Replace(b, []byte(old), []byte(new), 1), 0o644)
		}
	}
	for name, c := range map[string]struct {
		tamper func(string)
		reg    []Op
		want   string
	}{
		"one byte":            {tamper: rewrite(CedarFile, "Bool", "Boo1"), want: "differs"},
		"action dropped":      {tamper: rewrite(CedarFile, `  action "file.write" in [SideEffect] appliesTo { principal: [Agent, Human], resource: [Path], context: Ctx };`+"\n", ""), want: "missing file.write"},
		"action added":        {tamper: rewrite(CedarFile, "}\n", `  action "file.delete" in [SideEffect] appliesTo { principal: [Agent, Human], resource: [Path], context: Ctx };`+"\n}\n"), want: "extra file.delete"},
		"action renamed":      {tamper: rewrite(CedarFile, `"bus.task.send"`, `"task.delegate"`), want: "missing bus.task.send, extra task.delegate"},
		"schema renamed":      {tamper: rewrite(SchemaFile, `"memory.write": {`, `"memory.propose": {`), want: "missing memory.write, extra memory.propose"},
		"audit class changed": {tamper: rewrite(SchemaFile, `"x-agentbox-audit": "drop"`, `"x-agentbox-audit": "keep"`), want: "differs"},
		// #341: the template, free text and resolution the laptop renders and the floor resolves by are shipped too
		"x-agentbox-ops resolution": {tamper: rewrite(SchemaFile, `"resolution": "owned"`, `"resolution": "shared"`), want: "ops.schema.json differs"},
		"x-agentbox-ops kind":       {tamper: rewrite(SchemaFile, `"kind": "sshkey"`, `"kind": "ident"`), want: "ops.schema.json differs"},
		"x-agentbox-kinds pattern":  {tamper: rewrite(SchemaFile, `"pattern": "^[a-z][a-z0-9-]{0,31}$"`, `"pattern": "^.*$"`), want: "ops.schema.json differs"},
		"tool renamed":              {tamper: rewrite(MCPFile, `"name": "ask.quote"`, `"name": "ask.quot"`), want: "missing ask.quote, extra ask.quot"},
		"tool duplicated":           {tamper: rewrite(MCPFile, `"name": "ask.quote"`, `"name": "ask.status"`), want: "missing ask.quote"},
		"bad JSON":                  {tamper: func(d string) { os.WriteFile(filepath.Join(d, MCPFile), []byte("{"), 0o644) }, want: "unexpected end"},
		"file missing":              {tamper: func(d string) { os.Remove(filepath.Join(d, SchemaFile)) }, want: "no such file"},
		"extra file":                {tamper: func(d string) { os.WriteFile(filepath.Join(d, "x.json"), nil, 0o644) }, want: "not a generated file"},
		"registry has more":         {reg: append(slices.Clone(Registry), admin("extra.op", SigNone)), want: "missing extra.op"},
		// os-4 (#737): a template's bound keys and the shipped bound schemas differ, either way
		"a bound key the file lacks": {tamper: bound(t, func(b map[string]any) { del(b, "os.pkg.install", "closureHash") }),
			want: "binds other inputs than the templates: missing os.pkg.install closureHash"},
		"a bound key only the file has": {tamper: bound(t, func(b map[string]any) { add(b, "app.deploy", "appUid") }),
			want: "binds other inputs than the templates: extra app.deploy appUid"},
		"a template key the file lacks": {reg: edit("file.write", func(o *Op) { o.Fields = append(slices.Clone(o.Fields), bv("mode", KindCount)) }),
			want: "missing file.write mode"},
		"registry invalid": {reg: edit("repo.push", func(o *Op) { o.Reversible = true }), want: "reversible"},
	} {
		d := copyGen(t)
		if c.tamper != nil {
			c.tamper(d)
		}
		reg := c.reg
		if reg == nil {
			reg = Registry
		}
		err := CheckFiles(reg, d)
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v, want an error with %q", name, err, c.want)
		}
	}
}
