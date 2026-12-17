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

// templates: every op with an effect in this release, repo.create's included, so a Cedar Ask on any of them makes a P
// a human can read and sign. Each template places every arg that is not free text and every bound key.
var templates = map[string]template{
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
		fields: []RenderField{av("p", KindIdent), av("srcOid", KindOID), av("dstOid", KindOID), bv("project", KindIdent), bv("srcOid", KindOID),
			bv("dstOid", KindOID).opt()}, // "" while main doesn't exist
		critical: []string{"project", "srcOid", "dstOid"}, target: []string{"p"},
	},
	"repo.create": {fields: []RenderField{av("name", KindIdent), bv("agent", KindAgent), bv("project", KindIdent)},
		critical: []string{"agent", "project"}, target: []string{"name"}},
	"net.allow_domain": {
		fields:   []RenderField{av("host", KindHost), av("port", KindPort), bv("host", KindHost), bv("port", KindPort), bv("agent", KindAgent), bv("secrets", KindCount)},
		critical: []string{"host", "port", "agent", "secrets"}, target: []string{"host", "port"},
	},
	// the test effect only (AGENTBOX_TEST_GATE_EFFECT) in this release
	"file.write": {fields: []RenderField{av("path", KindIdent), bv("path", KindIdent), bv("contentSha256", KindDigest)}, target: []string{"path"}},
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
			// kind's JSON type, a string or an integer, the ones the page shows (#736: the array kinds wait for #737)
			a := fieldOf(o.Args, f.Name)
			ok := a != nil
			switch t := kinds[f.Kind].schema["type"]; {
			case !ok:
			case a.Audit == Hash:
				ok = f.Kind == KindText
			default:
				ok = t == a.Type && (t == "string" || t == "integer")
			}
			if !ok {
				bad = append(bad, fmt.Sprintf("template arg field %s: no arg of the op takes kind %s", f.Name, f.Kind))
			}
		default:
			bad = append(bad, fmt.Sprintf("template field %s: from %q, not arg or bound", f.Name, f.From))
		}
	}
	for i, n := range o.Critical {
		if !slices.ContainsFunc(o.Fields, func(f RenderField) bool { return f.Name == n }) || slices.Index(o.Critical, n) != i {
			bad = append(bad, fmt.Sprintf("footer name %s is no template field, or is named twice", n))
		}
	}
	for i, n := range o.Target {
		if !slices.ContainsFunc(o.Fields, func(f RenderField) bool { return f.From == FromArg && f.Name == n }) || slices.Index(o.Target, n) != i {
			bad = append(bad, fmt.Sprintf("target %s is no template arg field, or is named twice", n))
		}
	}
	return bad
}
