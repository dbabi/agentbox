package ops

//go:generate go run ./opsgen ../..

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"sync"
)

// The generated files rootd and agentboxd check, in the release's gen/ dir.
const (
	CedarFile  = "cedar.schema"
	SchemaFile = "ops.schema.json"
	MCPFile    = "mcp-tools.json"
	// DocsFile is repo-relative; it is not shipped, so only the golden test checks it.
	DocsFile = "docs/ops.md"
)

// Shipped is every file a release ships in gen/, and all that CheckFiles allows there.
var Shipped = []string{CedarFile, SchemaFile, MCPFile, DenialFile, DenyFile, AskFile}

const header = "Code generated from internal/ops/registry.go by go generate; DO NOT EDIT."

// The ask-cost lines that start every MCP tool description (§5.1).
const (
	askNever  = "Never asks a human."
	askPhone  = "Asks (1 of your task's ask budget) when this task is tainted or policy requires; CLI or phone."
	askAlways = "Always asks (1 of your task's ask budget); laptop CLI only."
	// Not in §5.1's list: the signature rule its three lines misstate (workspace.restore).
	askAlwaysPhone = "Always asks (1 of your task's ask budget); CLI or phone."
	askPush        = "Asks unless a standing push policy covers this private remote and the task is clean; CLI only. Send it with its PR as one ask.batch."
	// memory.write: agentboxd carries out its Ask as quarantine, released by memory review, never as an ask (§8). A
	// memory.forget that policy would ask about is refused, so its line is askNever.
	askQuarantine = "Never uses your task's ask budget; a tainted or shared-scope write may be quarantined until a human reviews it."
)

// The rollback coverage a reversible op needs (§5.1 Reversible check).
var reversibleCov = []Coverage{CovLogical, CovWS, CovCAS}

var reName = regexp.MustCompile(`^[a-z]+(\.[a-z_]+)+$`)

// Validate is the registry's own startup check (§5.1): the field rules that hold for every op, whatever the generated
// files say. Each error names the op.
func Validate(reg []Op) error {
	var errs []error
	bad := func(o Op, f string, a ...any) {
		errs = append(errs, fmt.Errorf("%s: %s", o.Name, fmt.Sprintf(f, a...)))
	}
	seen := map[string]bool{}
	for _, o := range reg {
		if !reName.MatchString(o.Name) {
			bad(o, "bad op name")
		}
		if seen[o.Name] {
			bad(o, "declared twice")
		}
		seen[o.Name] = true
		want := map[Class][]Group{Read: {GRead, GCoord}, Coord: {GCoord}, Safe: {GSafe}, Live: {GSideEffect}, OS: {GSideEffect},
			Agentboxd: {GSideEffect}, Admin: {""}}[o.Class]
		if want == nil {
			bad(o, "unknown class %q", o.Class)
		} else if !slices.Contains(want, o.Group) {
			bad(o, "class %s with Cedar group %q", o.Class, o.Group)
		}
		if (o.Group == "") != (len(o.Resource) == 0) {
			bad(o, "a Cedar action needs a resource type, and an admin op has none")
		}
		tool := o.Group != "" && !o.Human
		if tool == (o.Desc == "") {
			bad(o, "every op an agent may submit needs a description, and no other op has one")
		}
		if o.Hidden && !tool {
			bad(o, "only an op an agent may submit is hidden from its tool list")
		}
		switch o.Class {
		case Read, Coord, Safe:
			if o.Sig != SigNone {
				bad(o, "a %s op never needs a signature", o.Class)
			}
		case Live, OS, Agentboxd:
			if o.Sig == SigNone || o.Sig == "" {
				bad(o, "the taint rule needs a signature on every tainted %s op (§5.3)", o.Class)
			}
		}
		if o.Sig != SigNone && len(o.Bound) == 0 {
			bad(o, "a signed op needs bound inputs for H (§5.1)")
		}
		if o.Reversible && !slices.Contains(reversibleCov, o.Rollback) {
			bad(o, "reversible with rollback coverage %q (needs logical, workspace or CAS-revert)", o.Rollback)
		}
		if o.TaintsOutput && (o.Class != Read || len(o.Out) == 0) {
			bad(o, "taintsOutput is for read ops with declared outputs")
		}
		for _, f := range o.Out {
			if o.TaintsOutput && f.Audit == Keep {
				bad(o, "output %s of a tainting read must be hash or drop class (§9)", f.Name)
			}
		}
		if o.WorkspaceBindable && (o.Name != "memory.write" && o.Name != "memory.forget" || o.Rollback != CovLogical || o.Rootd || o.Group != GSideEffect) {
			bad(o, "workspaceBindable is only for memory.write and memory.forget, with logical rollback, agentboxd alone executing it and no remote effect (§5.1)")
		}
		if o.AgentCallable() || o.Sig != SigNone {
			for _, f := range o.Args {
				if f.Audit == Drop {
					bad(o, "drop-class arg %s: P and H keep every arg of an op an agent may submit or a human signs (§5.2, §9)", f.Name)
				}
			}
		}
		for _, p := range append(validateTemplate(o), validateCodeLists(o)...) {
			bad(o, "%s", p)
		}
		for _, fs := range [][]Field{o.Args, o.Out} {
			seen := map[string]bool{}
			for _, f := range fs {
				if seen[f.Name] {
					bad(o, "field %s declared twice", f.Name)
				}
				seen[f.Name] = true
				if !slices.Contains([]string{"string", "integer", "boolean", "array", "object"}, f.Type) {
					bad(o, "field %s: unknown type %q", f.Name, f.Type)
				}
				if !slices.Contains([]Audit{Keep, Hash, Drop, Members}, f.Audit) {
					bad(o, "field %s: unknown audit class %q", f.Name, f.Audit)
				}
				// a kind is a value's grammar, of the field's own type; a hash-class value is checked before it is hashed
				if d, ok := kinds[f.Kind]; f.Kind != "" && (!ok || d.schema["type"] != f.Type || f.Audit != Keep && f.Audit != Hash) {
					bad(o, "field %s: kind %q is no grammar of a keep-class or hash-class %s", f.Name, f.Kind, f.Type)
				}
				if (f.Audit == Members) != (f.Name == "ops") || f.Audit == Members && f.Type != "array" {
					bad(o, "field %s: an array of other ops (ops) is members class, and nothing else is (§9)", f.Name)
				}
			}
		}
	}
	errs = append(errs, validateAsk(reg)...)
	errs = append(errs, validateCodes(CodeTable, genCodes)...)
	return errors.Join(errs...)
}

func sorted(reg []Op) []Op {
	s := slices.Clone(reg)
	sort.Slice(s, func(i, j int) bool { return s[i].Name < s[j].Name })
	return s
}

// cedarOps are the Cedar actions: every op with a group. mcpOps are those an agent may submit, and toolOps the MCP tools:
// mcpOps but the hidden ones.
func cedarOps(reg []Op) []Op {
	return slices.DeleteFunc(sorted(reg), func(o Op) bool { return o.Group == "" })
}

func mcpOps(reg []Op) []Op {
	return slices.DeleteFunc(cedarOps(reg), func(o Op) bool { return o.Human })
}

func toolOps(reg []Op) []Op {
	return slices.DeleteFunc(mcpOps(reg), func(o Op) bool { return o.Hidden })
}

func names(reg []Op) []string {
	n := make([]string, len(reg))
	for i, o := range reg {
		n[i] = o.Name
	}
	return n
}

func cedar(reg []Op) []byte {
	var b bytes.Buffer
	fmt.Fprintf(&b, "// %s\n// ARCHITECTURE.md §5.1, Appendix D.\nnamespace Agentbox {\n%s%s  action Read, Safe, SideEffect, Coordination;\n", header, ctxLine(), cedarHead)
	for _, o := range cedarOps(reg) {
		p := "Agent, Human"
		if o.Human {
			p = "Human"
		}
		fmt.Fprintf(&b, "  action %q in [%s] appliesTo { principal: [%s], resource: [%s], context: Ctx };\n", o.Name, o.Group, p, strings.Join(o.Resource, ", "))
	}
	b.WriteString("}\n")
	return b.Bytes()
}

// member is the item schema of a members-class array: args are classed by op name's own args schema.
type member struct {
	Type       string         `json:"type"`
	Props      map[string]typ `json:"properties"`
	Required   []string       `json:"required"`
	Additional bool           `json:"additionalProperties"`
}

type typ struct {
	Type string `json:"type"`
}

var memberItem = &member{"object", map[string]typ{"name": {"string"}, "args": {"object"}}, []string{"name", "args"}, false}

type schema struct {
	Schema     string        `json:"$schema,omitempty"`
	Type       string        `json:"type"`
	Props      map[string]js `json:"properties"`
	Required   []string      `json:"required,omitempty"`
	Additional bool          `json:"additionalProperties"`
}

// objSchema is fs as a JSON schema object: each field's type and audit class, and its kind's grammar when it has one.
func objSchema(fs []Field, top bool) schema {
	s := schema{Type: "object", Props: map[string]js{}}
	if top {
		s.Schema = "https://json-schema.org/draft/2020-12/schema"
	}
	for _, f := range fs {
		p := maps.Clone(kinds[f.Kind].schema) // nil with no kind; Validate holds a kind's type to the field's
		if p == nil {
			p = js{}
		}
		p["type"], p["x-agentbox-audit"] = f.Type, f.Audit
		if f.Audit == Members {
			p["items"] = memberItem
		}
		s.Props[f.Name] = p
		if !f.Opt {
			s.Required = append(s.Required, f.Name)
		}
	}
	return s
}

func marshal(v any) []byte {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		panic(err) // only fixed types above
	}
	return append(b, '\n')
}

// boundSchema is op o's bound inputs as P holds them (#737), from its template: each bound field's kind, a text field
// as {sha256, len} (x-agentbox-audit hash), an optional one also "", every key required and no other. An op with no
// template binds nothing.
func boundSchema(o Op) schema {
	s := schema{Type: "object", Props: map[string]js{}}
	for _, f := range o.Fields {
		if f.From != FromBound {
			continue
		}
		p := maps.Clone(kinds[f.Kind].schema)
		if f.Opt {
			p = js{"anyOf": []js{{"const": ""}, p}}
		}
		p["x-agentbox-audit"] = Keep
		if f.Kind == KindText {
			p["x-agentbox-audit"] = Hash
		}
		s.Props[f.Name], s.Required = p, append(s.Required, f.Name)
	}
	return s
}

func schemas(reg []Op) []byte {
	doc := struct {
		Comment string            `json:"$comment"`
		Args    map[string]schema `json:"args"`
		Bound   map[string]schema `json:"bound"`
		Outputs map[string]schema `json:"outputs"`
		Ops     map[string]Op     `json:"x-agentbox-ops"`
		Kinds   map[Kind]js       `json:"x-agentbox-kinds"`
		Deputy  []string          `json:"x-agentbox-deputy-hosts"`
	}{header + " ARCHITECTURE.md §5.1, §5.2, §5.4, §9: x-agentbox-audit is the field's audit class, bound each op's bound inputs as P " +
		"holds them, x-agentbox-ops every op's other registry fields (its free text, resolution and approval template among them), " +
		"x-agentbox-kinds the template field grammars, and x-agentbox-deputy-hosts the registry's deputyHosts.", map[string]schema{},
		map[string]schema{}, map[string]schema{}, map[string]Op{}, map[Kind]js{}, DeputyHosts}
	for _, o := range reg {
		doc.Args[o.Name], doc.Bound[o.Name] = objSchema(o.Args, true), boundSchema(o)
		if len(o.Out) > 0 {
			doc.Outputs[o.Name] = objSchema(o.Out, true)
		}
		doc.Ops[o.Name] = o
	}
	for k, d := range kinds {
		doc.Kinds[k] = d.schema
	}
	return marshal(doc)
}

// askLine is the op's ask-cost line. A reversible op is the only kind a phone may approve (§5.4).
func askLine(o Op) string {
	switch {
	case o.Sig == SigNone, o.Name == "memory.forget":
		return askNever
	case o.Sig == SigPolicy:
		return askPush
	case o.Name == "memory.write":
		return askQuarantine
	case o.Reversible && o.Sig == SigAlways:
		return askAlwaysPhone
	case o.Reversible:
		return askPhone
	}
	return askAlways
}

type tool struct {
	Name        string `json:"name"`
	Description string `json:"description"`
	InputSchema schema `json:"inputSchema"`
}

func mcp(reg []Op) []byte {
	doc := struct {
		Comment string `json:"$comment"`
		Tools   []tool `json:"tools"`
	}{Comment: header + " ARCHITECTURE.md §5.1: the MCP tools/list entries."}
	for _, o := range toolOps(reg) {
		doc.Tools = append(doc.Tools, tool{o.Name, askLine(o) + " " + o.Desc, objSchema(o.Args, false)})
	}
	return marshal(doc)
}

func yes(b bool) string {
	if b {
		return "yes"
	}
	return ""
}

func fieldList(fs []Field) string {
	var s []string
	for _, f := range fs {
		n := f.Name
		if f.Opt {
			n += "?"
		}
		if f.Audit != Keep {
			n += " (" + string(f.Audit) + ")"
		}
		if f.Kind != "" {
			n += ": " + string(f.Kind)
		}
		s = append(s, n)
	}
	return strings.Join(s, ", ")
}

// cell escapes a markdown table cell's pipes.
func cell(s string) string { return strings.ReplaceAll(s, "|", `\|`) }

func docs(reg []Op, digest string) []byte {
	var b bytes.Buffer
	fmt.Fprintf(&b, "<!-- %s -->\n# Op registry\n\nEvery op, from `internal/ops/registry.go` (ARCHITECTURE.md §5.1, §5.3). Args and outputs show their audit class when it is not `keep` (§9), and their kind (below) after a colon: an arg must pass its kind, and an output with a kind is one a task sees. A hidden op is on no agent's tool list, since nothing runs it yet.\n\n", header)
	fmt.Fprintf(&b, "Registry digest: `%s`. It is the hex SHA-256 over each file a release ships in `gen/`, as its name, NUL, its bytes and NUL. `pending.get` carries it, and the laptop CLI signs only a P whose digest is its own (§5.4).\n\n", digest)
	b.WriteString("| Op | Class | Cedar group | Resource | Args | Outputs | Signature | Bound inputs | Rollback coverage | Reversible | Taints output | Workspace-bindable | Reaches rootd | Batch and quote | Free text | Resolution |\n")
	b.WriteString("|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|\n")
	for _, o := range sorted(reg) {
		g, res, bound := string(o.Group), strings.Join(o.Resource, ", "), strings.Join(o.Bound, "; ")
		if g == "" {
			g = "n/a"
		}
		if o.Human {
			res += " (human only)"
		}
		if o.ResourceFrom != "" {
			res += " from `" + o.ResourceFrom + "`"
		}
		if bound == "" {
			bound = "n/a"
		}
		var ask []string
		if len(o.Batch) > 0 {
			ask = append(ask, "batch "+strings.Join(o.Batch, ", "))
		}
		for _, f := range []struct {
			on   bool
			name string
		}{{o.Quotable, "quotable"}, {o.Exact, "always exact"}, {o.CASBinder, "CAS binder"}} {
			if f.on {
				ask = append(ask, f.name)
			}
		}
		name := "`" + o.Name + "`"
		if o.Hidden {
			name += " (hidden)"
		}
		fmt.Fprintf(&b, "| %s | %s | %s | %s | %s | %s | %s | %s | %s | %s | %s | %s | %s | %s | %s | %s |\n", name, o.Class, g, res, fieldList(o.Args),
			fieldList(o.Out), o.Sig, bound, o.Rollback, yes(o.Reversible), yes(o.TaintsOutput), yes(o.WorkspaceBindable), yes(o.Rootd), strings.Join(ask, "; "),
			strings.Join(o.FreeText, ", "), o.Resolution)
	}
	b.WriteString("\n## Approval templates\n\nEach op a human can approve: the template's lines in order, `a` an arg and `b` a bound input, each with its kind; the footer, which repeats the named fields (the bound one where an arg has the same name); and the target, the args two related asks share (§5.4). Every arg that is not free text and every bound key has a line. A list has a line for each item, in its kind's column order, or one line `none` when it is empty; no list goes in a footer or a target. Each op's bound inputs are exactly its template's, in the `bound` schemas of `gen/ops.schema.json`.\n\n")
	b.WriteString("| Op | Fields | Footer | Target |\n|---|---|---|---|\n")
	for _, o := range sorted(reg) {
		if len(o.Fields) == 0 {
			continue
		}
		var fs []string
		for _, f := range o.Fields {
			k := string(f.Kind)
			if f.Opt {
				k += ", optional"
			}
			fs = append(fs, fmt.Sprintf("%s %s (%s)", f.From[:1], f.Name, k))
		}
		fmt.Fprintf(&b, "| `%s` | %s | %s | %s |\n", o.Name, strings.Join(fs, ", "), strings.Join(o.Critical, ", "), strings.Join(o.Target, ", "))
	}
	b.WriteString("\n## Kinds\n\nThe grammar each template field's value passes before a human sees it, each arg with a kind passes before any check reads it, and each output with a kind passes before a task sees it. An optional template field may be empty, and renders as `none`. An object's key with a `?` may be missing, and it has no other keys.\n\n")
	b.WriteString("| Kind | Grammar |\n|---|---|\n")
	for _, k := range slices.Sorted(maps.Keys(kinds)) {
		sc := kinds[k].schema
		var g []string
		switch {
		case sc["pattern"] != nil:
			g = append(g, "`"+cell(sc["pattern"].(string))+"`")
		case sc["type"] == "integer":
			g = append(g, fmt.Sprintf("an integer from %d to %d", sc["minimum"], sc["maximum"]))
		case k == KindText:
			g = append(g, "`{sha256, len}`: 64 lowercase hex and an integer from 0 to "+fmt.Sprint(MaxSafe))
		case sc["type"] == "boolean":
			g = append(g, "`true` or `false`")
		case sc["type"] == "array":
			g = append(g, arrayGrammar(sc))
		case sc["propertyNames"] != nil: // lists
			g = append(g, fmt.Sprintf("%v to %v keys, each `%s`, each to a string `%s`", sc["minProperties"], sc["maxProperties"],
				cell(sc["propertyNames"].(js)["pattern"].(string)), cell(sc["additionalProperties"].(js)["pattern"].(string))))
		case sc["properties"] != nil:
			g = append(g, "an object of exactly "+keysGrammar(sc))
		default:
			g = append(g, fmt.Sprintf("any %s", sc["type"]))
		}
		if d, ok := sc["description"].(string); ok {
			g = append(g, d)
		}
		fmt.Fprintf(&b, "| `%s` | %s |\n", k, strings.Join(g, "; "))
	}
	list := func(l []string) string { return "`" + strings.Join(l, "`, `") + "`" }
	fmt.Fprintf(&b, "\nDeputy hosts (`deputyHosts`, §5.3): %s.\n", list(DeputyHosts))
	b.WriteString("\n## Protected floor\n\nWhat no OS change may take from the box, signed or not (§3.3, §5.3), from `internal/ops/protected.go`. A name that ends in `*` is a prefix. No file, flag or budget key changes a list, so a change needs a new release.\n\n| List | What the floor refuses | Entries |\n|---|---|---|\n")
	for _, l := range []struct {
		name, refuses string
		entries       []string
	}{
		{"Protected packages", "their removal, but for old kernels in an `os.update`; and in an `os.pkg.*` or `workbench.add_package` closure, any change of them", ProtectedPackages},
		{"Protected units", "any `enable`, `disable`, `mask` or `unmask`, and a build that changes their state", ProtectedUnits},
		{"Masked units", "an `enable` or an `unmask`, and a build that changes their state", MaskedUnits},
		{"Masked units of every user's own systemd", "a build that changes their state", MaskedUserUnits},
	} {
		fmt.Fprintf(&b, "| %s | %s | %s |\n", l.name, l.refuses, list(l.entries))
	}
	b.WriteString("\nIt also refuses the removal of a package the base marks `Essential` or `Protected`, every downgrade and every purge, a package from an origin that may not give it, an unsigned kernel and `kdump-tools`. An admin's `agentbox os plan` and root's `os apply` meet the same floor.\n")
	return b.Bytes()
}

// arrayGrammar is an array kind's grammar for the docs: its item count, and its items' pattern or columns.
func arrayGrammar(sc js) string {
	n, hi := "any number of", sc["maxItems"]
	if hi != nil {
		n = fmt.Sprintf("at most %v", hi)
	}
	if lo, ok := sc["minItems"]; ok {
		n = fmt.Sprintf("%v to %v", lo, hi)
	}
	it := sc["items"].(js)
	if p, ok := it["pattern"].(string); ok {
		return n + " strings, each `" + cell(p) + "`"
	}
	return n + " objects of exactly " + keysGrammar(it)
}

// keysGrammar is an object's keys and their grammars for the docs: the ones it needs in their order, then the others,
// each with a ?.
func keysGrammar(sc js) string {
	need, props := sc["required"].([]string), sc["properties"].(js)
	var out []string
	for _, k := range need {
		out = append(out, k+" "+valueGrammar(props[k].(js)))
	}
	for _, k := range slices.Sorted(maps.Keys(props)) {
		if !slices.Contains(need, k) {
			out = append(out, k+"? "+valueGrammar(props[k].(js)))
		}
	}
	return strings.Join(out, ", ")
}

// valueGrammar is the grammar of a key's value for the docs, in brackets where it has commas of its own.
func valueGrammar(sc js) string {
	desc := ""
	if d, ok := sc["description"].(string); ok {
		desc = ", " + d
	}
	switch {
	case sc["pattern"] != nil:
		return "`" + cell(sc["pattern"].(string)) + "`"
	case sc["type"] == "integer":
		return fmt.Sprintf("an integer from %d to %d", sc["minimum"], sc["maximum"])
	case sc["type"] == "boolean":
		return "a boolean"
	case sc["type"] == "array":
		return "(" + arrayGrammar(sc) + desc + ")"
	case sc["properties"] != nil:
		return "(an object of exactly " + keysGrammar(sc) + desc + ")"
	}
	return fmt.Sprintf("(any %s%s)", sc["type"], desc)
}

// shipped is every file a release ships in gen/, as reg generates them.
func shipped(reg []Op) map[string][]byte {
	return map[string][]byte{CedarFile: cedar(reg), SchemaFile: schemas(reg), MCPFile: mcp(reg), DenialFile: denialSchema(reg, CodeTable),
		DenyFile: denySchema(reg, CodeTable), AskFile: askSchema(reg)}
}

// digestOf is the hex SHA-256 over each Shipped file in gen as its name, NUL, its bytes and NUL.
func digestOf(gen map[string][]byte) string {
	h := sha256.New()
	for _, f := range Shipped {
		h.Write([]byte(f))
		h.Write([]byte{0})
		h.Write(gen[f])
		h.Write([]byte{0})
	}
	return hex.EncodeToString(h.Sum(nil))
}

// Digest is this binary's registry digest (§5.4): digestOf the shipped files its Registry generates, in memory.
// pending.get carries rootd's, and the laptop CLI refuses to sign when its own differs, so every registry edit (the
// shipped files carry every op field) makes an older CLI refuse, by design.
var Digest = sync.OnceValue(func() string { return digestOf(shipped(Registry)) })

// Generate returns every generated file, keyed by its name in gen/; a name with a slash is repo-relative.
func Generate(reg []Op) map[string][]byte {
	gen := shipped(reg)
	gen[DocsFile], gen[GoldenFile], gen[CodesGoFile], gen[DenialDocFile] = docs(reg, digestOf(gen)), golden(CodeTable), codesGo(CodeTable),
		denialDocs(CodeTable)
	return gen
}

var reAction = regexp.MustCompile(`(?m)^  action "([^"]+)"`)

// fileNames reads the op names a generated file declares.
func fileNames(name string, b []byte) ([]string, error) {
	var n []string
	switch name {
	case CedarFile:
		for _, m := range reAction.FindAllSubmatch(b, -1) {
			n = append(n, string(m[1]))
		}
	case SchemaFile:
		var d struct{ Args map[string]json.RawMessage }
		if err := json.Unmarshal(b, &d); err != nil {
			return nil, err
		}
		for k := range d.Args {
			n = append(n, k)
		}
	case MCPFile:
		var d struct{ Tools []struct{ Name string } }
		if err := json.Unmarshal(b, &d); err != nil {
			return nil, err
		}
		for _, t := range d.Tools {
			n = append(n, t.Name)
		}
	}
	slices.Sort(n)
	return n, nil
}

// boundDiff names each "<op> <key>" that reg's templates bind and b's bound schemas lack, and the reverse (#737): the
// laptop, approvald and auditd check P's bound inputs by the templates, so a file that binds other keys is refused at
// start, whatever else it holds.
func boundDiff(reg []Op, b []byte) (string, error) {
	var d struct {
		Bound map[string]struct{ Required []string }
	}
	if err := json.Unmarshal(b, &d); err != nil {
		return "", err
	}
	var want, got []string
	for _, o := range reg {
		for _, k := range boundSchema(o).Required {
			want = append(want, o.Name+" "+k)
		}
	}
	for op, s := range d.Bound {
		for _, k := range s.Required {
			got = append(got, op+" "+k)
		}
	}
	slices.Sort(want)
	slices.Sort(got)
	return diff(want, got), nil
}

// diff names what one sorted name list has and the other lacks.
func diff(want, got []string) string {
	var s []string
	for _, w := range want {
		if !slices.Contains(got, w) {
			s = append(s, "missing "+w)
		}
	}
	for _, g := range got {
		if !slices.Contains(want, g) {
			s = append(s, "extra "+g)
		}
	}
	if len(got) != len(slices.Compact(slices.Clone(got))) {
		s = append(s, "a name declared twice")
	}
	return strings.Join(s, ", ")
}

// CheckFiles is the startup bijection check (§5.1) of reg against the generated files in dir: reg passes Validate, dir
// holds exactly the three generated files, each declares exactly reg's ops, and each is byte-identical to what reg
// generates now.
func CheckFiles(reg []Op, dir string) error {
	if err := Validate(reg); err != nil {
		return fmt.Errorf("registry: %w", err)
	}
	gen := Generate(reg)
	want := map[string][]string{CedarFile: names(cedarOps(reg)), SchemaFile: names(sorted(reg)), MCPFile: names(toolOps(reg))}
	ents, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	for _, e := range ents {
		// codes.golden sits in the repo's gen/ for CI; a release never ships it
		if !slices.Contains(Shipped, e.Name()) && e.Name() != filepath.Base(GoldenFile) {
			return fmt.Errorf("%s: not a generated file", filepath.Join(dir, e.Name()))
		}
	}
	for _, f := range Shipped {
		p := filepath.Join(dir, f)
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		if f == DenialFile {
			if err := checkChannels(reg, b); err != nil {
				return fmt.Errorf("%s: %v", p, err)
			}
		}
		if f == SchemaFile {
			if d, err := boundDiff(reg, b); err != nil {
				return fmt.Errorf("%s: %v", p, err)
			} else if d != "" {
				return fmt.Errorf("%s binds other inputs than the templates: %s", p, d)
			}
		}
		if w, ok := want[f]; ok {
			got, err := fileNames(f, b)
			if err != nil {
				return fmt.Errorf("%s: %v", p, err)
			}
			if d := diff(w, got); d != "" {
				return fmt.Errorf("%s does not match the registry one to one: %s", p, d)
			}
		}
		if !bytes.Equal(b, gen[f]) {
			return fmt.Errorf("%s differs from what the registry generates (run go generate ./internal/ops)", p)
		}
	}
	return nil
}

// Check is CheckFiles for this binary's Registry.
func Check(dir string) error { return CheckFiles(Registry, dir) }

// MCPTools is gen/mcp-tools.json's tools as agentbox mcp lists them (§5.1, #101): the compiled registry's, in its
// order, with the x-agentbox-audit classes dropped from the schemas, which only the box's own checks read.
var MCPTools = sync.OnceValue(func() json.RawMessage {
	var doc struct{ Tools []any }
	json.Unmarshal(mcp(Registry), &doc)
	var strip func(v any)
	strip = func(v any) {
		switch x := v.(type) {
		case map[string]any:
			delete(x, "x-agentbox-audit")
			for _, e := range x {
				strip(e)
			}
		case []any:
			for _, e := range x {
				strip(e)
			}
		}
	}
	strip(doc.Tools)
	b, _ := json.Marshal(doc.Tools)
	return b
})
