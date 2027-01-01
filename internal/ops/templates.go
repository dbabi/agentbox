package ops

import (
	"fmt"
	"slices"
)

// The free text, resolution and approval template of each op (ARCHITECTURE.md §5.1, §5.2 Resolution, §5.4 CLI
// rendering), set on Registry from the tables below, as ask.go sets the batch and quote fields.

// From is where a template field's value sits in P: its args or its bound inputs.
type From string

const (
	FromArg   From = "arg"
	FromBound From = "bound"
)

// RenderField is one labeled line of an op's template: the value at P.args[Name] or P.bound[Name], which must pass
// Kind. An Opt value may be empty, and renders as none.
type RenderField struct {
	Name string `json:"name"`
	From From   `json:"from"`
	Kind Kind   `json:"kind"`
	Opt  bool   `json:"opt,omitempty"`
}

// Valid reports whether v may be the field's value in P.
func (f RenderField) Valid(v any) bool { return f.Opt && v == "" || f.Kind.Valid(v) }

func av(name string, k Kind) RenderField { return RenderField{Name: name, From: FromArg, Kind: k} }
func bv(name string, k Kind) RenderField { return RenderField{Name: name, From: FromBound, Kind: k} }
func (f RenderField) opt() RenderField   { f.Opt = true; return f }

// Resolution is how the one resolver finds the item an op names (§5.2): Owned looks only in the caller's namespace,
// so a missing item and another owner's are one miss; Shared takes a bus task id, whose miss is a synthetic Task. ""
// names no item.
type Resolution string

const (
	Owned  Resolution = "owned"
	Shared Resolution = "shared"
)

// freeText is the one list of agent-text args (§5.4 step 3): the renderer shows them only under untrusted text, and
// the match key, the canary scan's structural part and a denial's subject leave them out.
var freeText = map[string][]string{
	"net.allow_domain": {"reason"}, "gh.pr.create": {"title", "body"}, "gh.pr.comment": {"body"}, "gh.issue.comment": {"body"},
	"file.write": {"content"}, "memory.write": {"title", "body"}, "memory.read": {"query"}, "pkg.search": {"query"},
	"bus.message.send": {"parts"}, "bus.task.send": {"message"}, "bus.task.update": {"message", "artifacts"}, "procedural.set": {"body"},
}

// resolutions: the four bus task ops on Task are shared; an op that looks up the caller's app, remote, project,
// snapshot, pending row, fact, inbox message or lease is owned.
var resolutions = map[Resolution][]string{
	Shared: {"bus.task.cancel", "bus.task.claim", "bus.task.get", "bus.task.update"},
	Owned: {"app.deploy", "app.logs", "app.remove", "app.restart", "app.rollback", "app.start", "app.status", "app.stop", "ask.status",
		"bus.inbox.ack", "bus.lease.heartbeat", "bus.lease.release", "file.write", "gh.issue.comment", "gh.issue.read", "gh.pr.comment",
		"gh.pr.create", "gh.pr.read", "memory.forget", "repo.merge", "repo.push", "workspace.restore"},
}

type template struct {
	fields           []RenderField
	critical, target []string
}

// ghRemote is the bound remotes row of a gh.* write and repo.push (§5.3): agentbox-git re-checks it at execution.
var ghRemote = []RenderField{bv("remote", KindRemote), bv("remoteUrl", KindIdent), bv("visibility", KindIdent), bv("ghNodeId", KindIdent),
	bv("project", KindIdent)}

var ghComment = template{
	fields: slices.Concat([]RenderField{av("remote", KindRemote), av("number", KindNumber)}, ghRemote,
		[]RenderField{bv("number", KindNumber), bv("marker", KindIdent), bv("bodySha256", KindDigest)}),
	critical: []string{"remoteUrl", "visibility", "number"}, target: []string{"remote", "number"},
}

// closure is what an OS closure binds (§5.2, #739): its hash, each action and .deb, the generation and dpkg status it
// was planned on, the end state's digest, the signed lists it came from and their snapshot.
var closure = []RenderField{bv("closureHash", KindDigest), bv("entries", KindEntries), bv("debs", KindDebs), bv("baseGen", KindNumber),
	bv("baseDpkg", KindDigest), bv("endStateDigest", KindDigest), bv("lists", KindLists), bv("snapshot", KindIdent)}

// osUnit is an os.unit.* template: the unit and the base it changes (#743).
var osUnit = template{fields: []RenderField{av("unit", KindUnit), bv("unit", KindUnit), bv("baseGen", KindNumber), bv("baseDpkg", KindDigest)},
	critical: []string{"unit", "baseGen"}, target: []string{"unit"}}

// appRun is an app.start, stop or restart template: the app by name, the row it resolved to by number (#746).
var appRun = template{fields: []RenderField{av("app", KindApp), bv("appId", KindNumber)}, target: []string{"app"}}

// templates: every op with an effect, repo.create's included, so a Cedar Ask on any of them makes a P a human can read
// and sign; milestone 7's before their binders (#737). Each template places every arg that is not free text and every
// bound key.
var templates = map[string]template{
	"os.pkg.install":  {fields: slices.Concat([]RenderField{av("packages", KindPkgspecs)}, closure), critical: []string{"closureHash", "baseGen"}},
	"os.pkg.remove":   {fields: slices.Concat([]RenderField{av("packages", KindPackages)}, closure), critical: []string{"closureHash", "baseGen"}},
	"os.update":       {fields: slices.Concat(closure, []RenderField{bv("inDelta", KindBool)}), critical: []string{"closureHash", "baseGen", "inDelta"}},
	"os.unit.enable":  osUnit,
	"os.unit.disable": osUnit,
	"os.rollback": {fields: []RenderField{av("gen", KindNumber), bv("gen", KindNumber), bv("kernel", KindIdent), bv("entry", KindIdent),
		bv("baseGen", KindNumber)}, critical: []string{"gen", "kernel", "baseGen"}, target: []string{"gen"}},
	"workbench.add_package": {fields: []RenderField{av("packages", KindPackages), bv("packages", KindPackages), bv("closureHash", KindDigest),
		bv("entries", KindEntries), bv("debs", KindDebs), bv("baseImage", KindDigest), bv("snapshot", KindIdent)},
		critical: []string{"closureHash", "baseImage"}},
	"update.policy.set": {fields: []RenderField{av("policy", KindIdent), bv("policy", KindIdent), bv("reboot", KindIdent), bv("rules", KindRelease)},
		critical: []string{"policy", "reboot", "rules"}},
	// a new app has appId 0, beside new true, as P holds no null; serviceReused is "" unless its Service last served
	// another owner (#749); the Containerfile rootd renders and the diff are texts
	"app.deploy": {fields: []RenderField{av("app", KindApp), av("context", KindContext), bv("app", KindApp), bv("appId", KindCount), bv("new", KindBool),
		bv("casDigest", KindDigest), bv("baseDigest", KindDigest), bv("manifestHash", KindDigest), bv("containerfileDigest", KindDigest),
		bv("port", KindPort), bv("exposure", KindExposure), bv("egressAdded", KindHostPorts), bv("egressRemoved", KindHostPorts),
		bv("secretsFound", KindCount), bv("serviceReused", KindIdent).opt(), bv("containerfile", KindText), bv("diff", KindText)},
		critical: []string{"app", "new", "casDigest", "port", "exposure", "secretsFound", "serviceReused"}, target: []string{"app"}},
	"app.remove": {fields: []RenderField{av("app", KindApp), bv("app", KindApp), bv("appId", KindNumber)}, critical: []string{"app"}, target: []string{"app"}},
	"app.rollback": {fields: []RenderField{av("app", KindApp), av("imageDigest", KindDigest), bv("app", KindApp), bv("appId", KindNumber),
		bv("imageDigest", KindDigest), bv("fromDigest", KindDigest)}, critical: []string{"app", "imageDigest", "fromDigest"}, target: []string{"app"}},
	"app.start":   appRun,
	"app.stop":    appRun,
	"app.restart": appRun,
	// snapshot is the id the new snapshot gets (#30)
	"workspace.snapshot": {fields: []RenderField{bv("agent", KindAgent), bv("snapshot", KindSnapshot)}},
	"repo.push": {
		fields: slices.Concat([]RenderField{av("remote", KindRemote), av("ref", KindRef), av("oid", KindOID)}, ghRemote,
			[]RenderField{bv("ref", KindRef), bv("oid", KindOID)}),
		critical: []string{"remoteUrl", "visibility", "ref", "oid"}, target: []string{"remote", "ref"},
	},
	"gh.pr.create": {
		fields: slices.Concat([]RenderField{av("remote", KindRemote), av("head", KindRef), av("base", KindIdent)}, ghRemote,
			[]RenderField{bv("ref", KindRef), bv("base", KindIdent), bv("oid", KindOID), bv("marker", KindIdent), bv("bodySha256", KindDigest)}),
		critical: []string{"remoteUrl", "visibility", "ref", "base", "oid"}, target: []string{"remote", "head", "base"},
	},
	"gh.pr.comment":    ghComment,
	"gh.issue.comment": ghComment,
	"repo.merge": {
		// dstOid is "" while main doesn't exist; taintsMain is for the reader alone, and "" when agentbox-git didn't say (#959)
		fields: []RenderField{av("p", KindIdent), av("srcOid", KindOID), av("dstOid", KindOID), bv("project", KindIdent), bv("srcOid", KindOID),
			bv("dstOid", KindOID).opt(), bv("taintsMain", KindBool).opt()},
		critical: []string{"project", "srcOid", "dstOid", "taintsMain"}, target: []string{"p"},
	},
	// a branch of a person's own clone that becomes main (#974). The page names one commit and no files: the person has them in the clone,
	// and compares the two ids. dstOid is "" while main doesn't exist
	"repo.import": {
		fields: []RenderField{av("agent", KindAgent), av("repo", KindIdent), av("oid", KindOID), bv("project", KindIdent), bv("branch", KindRef),
			bv("oid", KindOID), bv("dstOid", KindOID).opt(), bv("commits", KindCount), bv("files", KindCount)},
		critical: []string{"project", "branch", "oid", "dstOid", "commits", "files"},
	},
	"repo.create": {fields: []RenderField{av("name", KindIdent), bv("agent", KindAgent), bv("project", KindIdent)},
		critical: []string{"agent", "project"}, target: []string{"name"}},
	"net.allow_domain": {
		fields:   []RenderField{av("host", KindHost), av("port", KindPort), bv("host", KindHost), bv("port", KindPort), bv("agent", KindAgent), bv("secrets", KindCount)},
		critical: []string{"host", "port", "agent", "secrets"}, target: []string{"host", "port"},
	},
	// the app the path resolves to, the content, and the file it replaces (absent for a new one) with the line diff (#28)
	"file.write": {fields: []RenderField{av("path", KindPath), bv("path", KindPath), bv("app", KindApp), bv("appId", KindNumber),
		bv("contentSha256", KindDigest), bv("contentLen", KindCount), bv("previousSha256", KindPrevDigest), bv("previousLen", KindCount),
		bv("diff", KindText)}, critical: []string{"path", "previousSha256"}, target: []string{"path"}},
	"workspace.restore": {
		// taints are 0 (clean) or 1 (tainted); preRestore is the id the pre-restore snapshot gets; the diff's text is plaintext
		fields: []RenderField{av("id", KindSnapshot), bv("agent", KindAgent), bv("createdBy", KindTask), bv("kind", KindIdent),
			bv("snapshotTaint", KindCount), bv("afterTaint", KindCount), bv("preRestore", KindSnapshot), bv("treeDigest", KindDigest),
			bv("currentDigest", KindDigest), bv("controlPaths", KindCount), bv("deletes", KindCount), bv("adds", KindCount),
			bv("changes", KindCount), bv("diff", KindText)},
		critical: []string{"id", "afterTaint", "controlPaths", "deletes"},
	},
	"approver.add": {fields: []RenderField{av("name", KindIdent), av("sshPub", KindSSHKey), bv("name", KindIdent), bv("sshPub", KindSSHKey),
		bv("fingerprint", KindFingerprint)}, critical: []string{"name", "fingerprint"}},
	"push.policy.set": {
		fields: []RenderField{av("remote", KindRemote), av("policy", KindIdent), bv("remoteId", KindRemote), bv("owner", KindAgent),
			bv("remoteUrl", KindIdent), bv("ghNodeId", KindIdent), bv("visibility", KindIdent), bv("policy", KindIdent)},
		critical: []string{"remoteId", "remoteUrl", "visibility", "policy"},
	},
	"passkey.confirm": {fields: []RenderField{av("regId", KindIdent), bv("regId", KindIdent), bv("credIdHash", KindDigest),
		bv("coseKeyHash", KindDigest), bv("createdAt", KindNumber), bv("aaguid", KindIdent)}, critical: []string{"regId", "credIdHash", "aaguid"}},
	// a clear of a workspace or a branch (§7): contentId is what the human reviewed and base what it is compared with, ""
	// for the empty tree; treeDigest is a workspace's; report is the dependency report's. gitMoves counts moved refs, HEAD
	// and stash entries. highRisk counts the items a person has to look at, and mismatch those of them that don't match
	// what they should be (#35). The diff has paths only, as a restore's, since the human read the content on the box.
	"taint.clear": {
		fields: []RenderField{av("subject", KindSubject), av("contentId", KindContentID), bv("epoch", KindNumber), bv("base", KindContentID).opt(),
			bv("treeDigest", KindDigest).opt(), bv("controlPaths", KindCount), bv("controlDigest", KindDigest).opt(), bv("added", KindCount),
			bv("changed", KindCount), bv("deleted", KindCount), bv("notShown", KindCount), bv("gitMoves", KindCount), bv("commits", KindCount),
			bv("report", KindDigest).opt(), bv("highRisk", KindCount), bv("mismatch", KindCount), bv("diff", KindText)},
		critical: []string{"subject", "contentId", "epoch", "controlPaths", "highRisk", "mismatch", "notShown"}, target: []string{"subject"},
	},
	// a release of a quarantined fact (§8), with its text; a reject needs no signature, so it makes no approval
	"memory.review": {
		fields: []RenderField{av("factId", KindFact), av("decision", KindDecision), av("bodyHash", KindDigest), bv("scope", KindScope),
			bv("author", KindAgent), bv("tainted", KindBool), bv("wsBound", KindBool), bv("title", KindText), bv("body", KindText)},
		critical: []string{"factId", "decision", "scope", "bodyHash"}, target: []string{"factId"},
	},
	// an export of the whole box (#117): the human checks the key, which is all that keeps others from reading the file
	"box.export": {fields: []RenderField{av("recoveryPub", KindDigest), bv("recoveryPub", KindDigest), bv("manifest", KindDigest), bv("agents", KindCount),
		bv("bytes", KindCount)}, critical: []string{"recoveryPub", "agents", "bytes"}},
	// a purge deletes the fact's text, so its approval holds none (§8)
	"memory.purge": {fields: []RenderField{av("factId", KindFact), bv("bodyHash", KindDigest), bv("scope", KindScope), bv("state", KindFactState)},
		critical: []string{"factId", "scope", "bodyHash"}},
}

func withTemplates(reg []Op) []Op {
	for i := range reg {
		o := &reg[i]
		o.FreeText = freeText[o.Name]
		for r, l := range resolutions {
			if slices.Contains(l, o.Name) {
				o.Resolution = r
			}
		}
		if t, ok := templates[o.Name]; ok {
			o.Fields, o.Critical, o.Target = t.fields, t.critical, t.target
		}
	}
	return reg
}

// validateTemplate is the free-text, resolution and template half of the startup check, for one op.
func validateTemplate(o Op) []string {
	var bad []string
	for i, n := range o.FreeText {
		if fieldOf(o.Args, n) == nil || slices.Index(o.FreeText, n) != i {
			bad = append(bad, fmt.Sprintf("free text %q is no arg of the op, or is named twice", n))
		}
	}
	switch {
	case o.Resolution != "" && o.Resolution != Owned && o.Resolution != Shared:
		bad = append(bad, fmt.Sprintf("unknown resolution %q", o.Resolution))
	case o.Resolution != "" && !o.AgentCallable():
		bad = append(bad, "only an op an agent may submit resolves an item (§5.2)")
	case o.Resolution == Shared && !slices.Equal(o.Resource, task):
		bad = append(bad, "shared resolution is for bus task ids, on Task")
	}
	if len(o.Fields)+len(o.Critical)+len(o.Target) == 0 {
		return bad
	}
	if o.Class == Read || o.Class == Coord {
		return append(bad, fmt.Sprintf("a %s op has no approval template", o.Class))
	}
	// the placement rule: H covers every key, so the human sees each one
	for _, a := range o.Args {
		field := slices.ContainsFunc(o.Fields, func(f RenderField) bool { return f.From == FromArg && f.Name == a.Name })
		if slices.Contains(o.FreeText, a.Name) == field {
			bad = append(bad, fmt.Sprintf("arg %s is not exactly one of free text and a template arg field", a.Name))
		}
	}
	for i, f := range o.Fields {
		if slices.ContainsFunc(o.Fields[:i], func(g RenderField) bool { return g.From == f.From && g.Name == f.Name }) {
			bad = append(bad, fmt.Sprintf("template field %s %s repeated", f.From, f.Name))
		}
		if _, ok := kinds[f.Kind]; !ok {
			bad = append(bad, fmt.Sprintf("template field %s: unknown kind %q", f.Name, f.Kind))
			continue
		}
		switch f.From {
		case FromBound:
		case FromArg:
			// the arg as P holds it: a hash-class one is {sha256, len}, so only text passes it; any other is of its
			// kind's JSON type
			a := fieldOf(o.Args, f.Name)
			ok := a != nil
			switch {
			case !ok:
			case a.Audit == Hash:
				ok = f.Kind == KindText
			default:
				ok = kinds[f.Kind].schema["type"] == a.Type
			}
			if !ok {
				bad = append(bad, fmt.Sprintf("template arg field %s: no arg of the op takes kind %s", f.Name, f.Kind))
			}
		default:
			bad = append(bad, fmt.Sprintf("template field %s: from %q, not arg or bound", f.Name, f.From))
		}
	}
	// a list's lines are as many as its items, so it goes in neither the footer nor the related line (#737); the footer
	// repeats the bound field where an arg has the same name
	for i, n := range o.Critical {
		j := slices.IndexFunc(o.Fields, func(f RenderField) bool { return f.From == FromBound && f.Name == n })
		if j < 0 {
			j = slices.IndexFunc(o.Fields, func(f RenderField) bool { return f.Name == n })
		}
		if j < 0 || slices.Index(o.Critical, n) != i || o.Fields[j].Kind.List() {
			bad = append(bad, fmt.Sprintf("footer name %s is no template field, is named twice or is a list", n))
		}
	}
	for i, n := range o.Target {
		j := slices.IndexFunc(o.Fields, func(f RenderField) bool { return f.From == FromArg && f.Name == n })
		if j < 0 || slices.Index(o.Target, n) != i || o.Fields[j].Kind.List() {
			bad = append(bad, fmt.Sprintf("target %s is no template arg field, is named twice or is a list", n))
		}
	}
	return bad
}
