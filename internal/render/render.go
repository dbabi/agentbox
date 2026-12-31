// Package render turns one pending P into what a human reads before signing it (ARCHITECTURE.md §5.4 CLI rendering):
// the op's registry template as one labeled line per field, the fixed DELIVERS TO, DEPUTY HOST and ACTIONS lines, the
// agent's text through internal/escape, a footer and the values the human types. These are the only words an
// approval shows, so each op's own code binds values and never adds a line. The laptop and box CLIs print a Doc with
// Pager, an ask.batch's from Batch, and approvald's page ports Single. Neither this package nor internal/escape runs a program or reads the
// environment: agent data never reaches git, less or any other pager.
package render

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"math"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"agentbox/internal/approval"
	"agentbox/internal/escape"
	"agentbox/internal/ops"
)

// Doc is one approval as a human reads it, in this order. No line holds LF or a rune escape.Passes refuses.
type Doc struct {
	Header  []string `json:"header"`            // the op and its expiry, who asked, the tripwire and the related line
	Fields  []string `json:"fields"`            // the template's labeled lines in order, each fixed line before its field
	Text    []string `json:"text"`              // untrusted text, a text field's line too: the only rows Pager lets the human skip
	Footer  []string `json:"footer"`            // the rule line, then the critical fields' lines again, byte for byte
	Summary []string `json:"summary,omitempty"` // after the footer: decide's untrusted label, or why none (Summary)
	Pages   []Doc    `json:"pages,omitempty"`   // a batch's members, one page each (Batch)
	Parts   []Part   `json:"-"`                 // in place of Text, on the box's terminal alone: a review's (#165)
	Prompts []Prompt `json:"prompts"`           // what the human types before the key signs
}

// Prompt is one value the human types before the key signs (§5.4 step 4). Label is fixed text. Want is the value P
// already holds: what the human types only confirms it, and never enters P or H.
type Prompt struct {
	Label string `json:"label"`
	Want  string `json:"want"`
}

const (
	deputyLine  = "DEPUTY HOST: it fetches from any origin a request names, so data can leave through it, even from a tainted task."
	actionsLine = "ACTIONS: with this policy, agents push agent/** branches here with no signature, and GitHub runs each pushed " +
		"branch's own workflows. Keep this repo's Actions secrets in environments whose deployment branch rule leaves out " +
		"agent/**, or turn Actions off."
	// #737: an os op but workbench.add_package reboots the box (§3.3); a rollback switches unattended updates off (#744);
	// an exposed app and a reused Service name reach devices the human may not expect (#749)
	rebootLine   = "REBOOT: the box reboots when this runs, which stops every task, attach session and app until it is back."
	rollbackLine = "Unattended updates stop until you sign the update policy again."
	exposedLine  = "EXPOSED: every device your tailnet policy allows can reach this app. It must authenticate users itself."
	reusedLine   = "SERVICE REUSED: this Service name last served another owner's app. Every tailnet grant for the name now reaches this app."
	// #949: a clear whose items don't match what they should be; who reads a released fact, where %s is the scope's agent;
	// and a merge that taints main, where %s is the agent of the head line
	mismatchLine   = "SOME ITEMS DON'T MATCH: a normal install doesn't do that. Look at them first."
	oneReadsLine   = "after a release only %s can read it"
	allReadLine    = "after a release every agent on this box can read it"
	taintsMainLine = "this merge taints main; to avoid it, clear the branch first: agentbox taint review %s"
	exportLine     = "EXPORT: whoever has the private key of this recovery.pub can read every agent's files, repositories, memory and tasks." // #117
	cloneLine      = "git rev-parse %s in your own clone must print the same id"                                                              // #974: %s is the branch
	ruleLine       = "----------------------------------------"
	// maxExpiry is 9999-12-31T23:59:59.999Z: a later expiresAt has no four-digit year, and approvald's page can't show it
	maxExpiry = 253402300799999
)

// The summary's fixed lines (§5.5 Labels are untrusted, #31).
const (
	SummaryHead = "Untrusted model summary (may be attacker-influenced)"
	TaintedLine = "tainted task: no model summary"
)

// Summary is what follows a single's footer (§5.5): for a tainted task's ask, which has no label, TaintedLine; else for
// label, SummaryHead and one line of code's words, the label's choice and its p as a whole percent, rounded half up as
// the page's Math.round does; else nothing. pending.get gives both. A label ops.Label.Valid refuses is an error: no
// other word reaches a line.
func Summary(label *ops.Label, tainted bool) ([]string, error) {
	switch {
	case tainted:
		return []string{TaintedLine}, nil
	case label == nil:
		return nil, nil
	case !label.Valid():
		return nil, errors.New("render: /label: not one of the three words with a p from 0 to 1")
	}
	return []string{SummaryHead, fmt.Sprintf("  %s (%d%%)", label.Choice, int(math.Round(label.P*100)))}, nil
}

// Single renders the P of one op. op is the registry entry for p.Name; plaintext holds the text of each hash-class
// arg and text field, by name; related is pending.get's related. It refuses an ask.batch and a batch member, which only
// render.Batch shows, and any P its template doesn't place in full: a key no line places, a value that fails its kind
// (a host is an ASCII A-label, never decoded), and a missing, extra or mismatched plaintext. The error names the
// field, never its value.
func Single(op ops.Op, p *approval.P, plaintext map[string]string, related bool) (Doc, error) {
	if op.Name == "ask.batch" || p != nil && p.Batch != nil {
		return Doc{}, errors.New("render: /batch: an ask.batch and its members render only as the batch")
	}
	return member(op, p, plaintext, related)
}

// member renders any P but a batch's own: a single for Single, and one batch member per page for render.Batch.
func member(op ops.Op, p *approval.P, plaintext map[string]string, related bool) (Doc, error) {
	switch {
	case p == nil || p.Name != op.Name:
		return Doc{}, errors.New("render: /name: not the op's name")
	case len(op.Fields) == 0:
		return Doc{}, errors.New("render: /name: the op has no approval template")
	case p.ExpiresAt > maxExpiry:
		return Doc{}, errors.New("render: /expiresAt: after the year 9999")
	}
	// ParseP's rules again, so a P built elsewhere passes the same grammars: the header's strings show as they are
	if _, err := p.Canonical(); err != nil {
		return Doc{}, fmt.Errorf("render: %w", err)
	}
	places := func(from ops.From, k string) bool {
		return slices.ContainsFunc(op.Fields, func(f ops.RenderField) bool { return f.From == from && f.Name == k })
	}
	for _, k := range slices.Sorted(maps.Keys(p.Args)) {
		if !slices.Contains(op.FreeText, k) && !places(ops.FromArg, k) {
			return Doc{}, fmt.Errorf("render: /args/%s: no line of the template places it", ops.Escape(k))
		}
	}
	for _, k := range slices.Sorted(maps.Keys(p.Bound)) {
		if !places(ops.FromBound, k) {
			return Doc{}, fmt.Errorf("render: /bound/%s: no line of the template places it", ops.Escape(k))
		}
	}

	// a fixed line goes before the first line of the field it is about, in the fields and again in the footer, and shows
	// only once that field has passed its kind
	fixed := map[string][]string{}
	if v, _ := p.Bound["visibility"].(string); places(ops.FromBound, "visibility") && v != "private" {
		fixed["visibility"] = []string{"DELIVERS TO A " + strings.ToUpper(v) + " REMOTE"}
	}
	if op.Name == "net.allow_domain" && (deputy(p.Args["host"]) || deputy(p.Bound["host"])) {
		fixed["host"] = []string{deputyLine} // on any port
	}
	if op.Name == "push.policy.set" {
		fixed["policy"] = []string{actionsLine}
	}
	if op.Class == ops.OS && op.Name != "workbench.add_package" && len(op.Critical) > 0 {
		fixed[op.Critical[0]] = []string{rebootLine} // about the whole op: before its first footer field
	}
	if op.Name == "os.rollback" {
		fixed["gen"] = append(fixed["gen"], rollbackLine)
	}
	if v, _ := p.Bound["exposure"].(string); op.Name == "app.deploy" && v != "none" {
		fixed["exposure"] = []string{exposedLine}
	}
	if v, _ := p.Bound["serviceReused"].(string); op.Name == "app.deploy" && v != "" {
		fixed["serviceReused"] = []string{reusedLine}
	}
	if op.Name == "taint.clear" && value(p.Bound["mismatch"]) != "0" { // a count has no leading zero
		fixed["mismatch"] = []string{mismatchLine}
	}
	if v, _ := p.Bound["scope"].(string); op.Name == "memory.review" {
		fixed["scope"] = []string{Readers(v)}
	}
	if op.Name == "box.export" {
		fixed["recoveryPub"] = []string{exportLine}
	}
	if v, _ := p.Bound["branch"].(string); op.Name == "repo.import" {
		fixed["oid"] = []string{fmt.Sprintf(cloneLine, v)}
	}
	if v, _ := p.Bound["taintsMain"].(bool); op.Name == "repo.merge" && v {
		fixed["taintsMain"] = []string{fmt.Sprintf(taintsMainLine, p.Agent)}
	}

	d := Doc{Text: []string{"untrusted text"}}
	t := texts{plaintext: plaintext, used: map[string]bool{}}
	lines := map[ops.RenderField]string{}
	shown := map[string]bool{}
	type text struct {
		f ops.RenderField
		v any
	}
	var textFields []text
	for _, f := range op.Fields {
		m, at := p.Args, "/args/"
		if f.From == ops.FromBound {
			m, at = p.Bound, "/bound/"
		}
		v, ok := m[f.Name]
		if !ok {
			return Doc{}, fmt.Errorf("render: %s%s: missing", at, f.Name)
		}
		if !f.Valid(v) {
			return Doc{}, fmt.Errorf("render: %s%s: not of kind %s", at, f.Name, f.Kind)
		}
		if f.Kind == ops.KindText { // its line is under untrusted text, after the free text
			textFields = append(textFields, text{f, v})
			continue
		}
		ls := fieldLines(f, v)
		for _, l := range ls {
			if _, bad := escape.String(l); bad { // every kind but text is ASCII, so this is a kind's bug
				return Doc{}, fmt.Errorf("render: %s%s: not printable", at, f.Name)
			}
		}
		if l, ok := fixed[f.Name]; ok && !shown[f.Name] {
			d.Fields, shown[f.Name] = append(d.Fields, l...), true
		}
		d.Fields, lines[f] = append(d.Fields, ls...), ls[0] // a footer field is no list (ops.Validate)
	}

	for _, n := range op.FreeText {
		v, ok := p.Args[n]
		if !ok {
			if i := slices.IndexFunc(op.Args, func(a ops.Field) bool { return a.Name == n }); i >= 0 && op.Args[i].Opt {
				continue
			}
			return Doc{}, fmt.Errorf("render: /args/%s: missing", n)
		}
		if err := t.add(&d, n, "/args/", n, v); err != nil {
			return Doc{}, err
		}
	}
	for _, x := range textFields {
		if err := t.add(&d, label(x.f), "/"+string(x.f.From)+"s/", x.f.Name, x.v); err != nil {
			return Doc{}, err
		}
	}
	for _, k := range slices.Sorted(maps.Keys(plaintext)) {
		if !t.used[k] {
			return Doc{}, fmt.Errorf("render: /plaintext/%s: no hash-class field of P has the name", ops.Escape(k))
		}
	}
	if len(d.Text) == 1 {
		d.Text = append(d.Text, "  none")
	}

	d.Header = []string{p.Name + ", expires " + time.UnixMilli(p.ExpiresAt).UTC().Format(time.RFC3339)}
	if p.Task == "" { // human-started: ParseP holds its chain to the human alone
		d.Header = append(d.Header, "requested by "+p.Chain[0])
		if p.Agent != "" {
			d.Header = append(d.Header, "agent "+p.Agent)
		}
	} else {
		d.Header = append(d.Header, "agent "+p.Agent, "task "+p.Task, "chain "+strings.Join(p.Chain, ", "),
			fmt.Sprintf("quotes by this trace: %d items, %d deny", p.Quotes.TraceItems, p.Quotes.TraceDeny))
	}
	if related {
		var to []string
		for _, n := range op.Target {
			if !places(ops.FromArg, n) { // an arg field's value passed its kind above
				return Doc{}, fmt.Errorf("render: the target's %s is no arg field", n)
			}
			to = append(to, n+" "+value(p.Args[n]))
		}
		if len(to) > 0 {
			d.Header = append(d.Header, "a related "+op.Name+" to "+strings.Join(to, ", ")+" was denied earlier in this task")
		} else {
			d.Header = append(d.Header, "a related "+op.Name+" was denied earlier in this task")
		}
	}

	d.Footer, shown = []string{ruleLine}, map[string]bool{}
	for _, n := range op.Critical {
		i := slices.IndexFunc(op.Fields, func(f ops.RenderField) bool { return f.From == ops.FromBound && f.Name == n })
		if i < 0 {
			i = slices.IndexFunc(op.Fields, func(f ops.RenderField) bool { return f.Name == n })
		}
		l, ok := "", i >= 0
		if ok {
			l, ok = lines[op.Fields[i]]
		}
		if !ok {
			return Doc{}, fmt.Errorf("render: the footer's %s has no field line", n)
		}
		if x, ok := fixed[n]; ok && !shown[n] {
			d.Footer, shown[n] = append(d.Footer, x...), true
		}
		d.Footer = append(d.Footer, l)
	}

	var err error
	d.Prompts, err = prompts(op.Name, func(k string) (any, bool) {
		i := slices.IndexFunc(op.Fields, func(f ops.RenderField) bool { return f.From == ops.FromBound && f.Name == k })
		if i < 0 || op.Fields[i].Kind == ops.KindText {
			return nil, false
		}
		return p.Bound[k], true // checked against its kind above
	})
	if err != nil {
		return Doc{}, err
	}
	return d, nil
}

// label is a field's name, with "bound " before one rootd bound: an arg is what the request named, a bound value what
// runs.
func label(f ops.RenderField) string {
	if f.From == ops.FromBound {
		return "bound " + f.Name
	}
	return f.Name
}

// fieldLines are a checked field's lines (#737): "label: value"; for a list one line per item, "label[i]: item", an
// object's values in its kind's column order; for a bound object of strings one line per key, "label[key]: value", in
// key order; and for an empty list "label: none".
func fieldLines(f ops.RenderField, v any) []string {
	l := label(f)
	var out []string
	switch x := v.(type) {
	case []any:
		for i, it := range x {
			out = append(out, fmt.Sprintf("%s[%d]: %s", l, i, item(f.Kind, it)))
		}
	case map[string]any: // lists: a text field's {sha256, len} is under untrusted text
		for _, k := range slices.Sorted(maps.Keys(x)) {
			out = append(out, l+"["+k+"]: "+value(x[k]))
		}
	default:
		return []string{l + ": " + value(v)}
	}
	if len(out) == 0 {
		return []string{l + ": none"}
	}
	return out
}

// item is one list item as its line shows it: a value, or an object's "column value" pairs in k's column order.
func item(k ops.Kind, it any) string {
	row, ok := it.(map[string]any)
	if !ok {
		return value(it)
	}
	var s []string
	for _, c := range k.Columns() {
		s = append(s, c+" "+value(row[c]))
	}
	return strings.Join(s, ", ")
}

// value is a checked field value as its line shows it: a string as it is, an empty (Opt) one as none, an integer in
// digits.
func value(v any) string {
	if s, ok := v.(string); ok {
		if s == "" {
			return "none"
		}
		return s
	}
	b, _ := json.Marshal(v) // a json.Number or an integer: its digits
	return string(b)
}

func deputy(v any) bool {
	s, ok := v.(string)
	return ok && slices.Contains(ops.DeputyHosts, s)
}

// texts builds the untrusted text: each value under its label, its plaintext checked against its {sha256, len}.
type texts struct {
	plaintext map[string]string
	used      map[string]bool
}

// add adds one entry, as Untrusted has it. v, at P's pointer at+name, is a free-text string, or the {sha256, len} that
// plaintext[name] must match.
func (t texts) add(d *Doc, label, at, name string, v any) error {
	s, ok := v.(string)
	if !ok {
		var h approval.Hashed
		b, err := json.Marshal(v)
		if err != nil || !ops.KindText.Valid(v) || json.Unmarshal(b, &h) != nil {
			return fmt.Errorf("render: %s%s: neither text nor {sha256, len}", at, name)
		}
		if s, ok = t.plaintext[name]; !ok {
			return fmt.Errorf("render: /plaintext/%s: missing", name)
		}
		if sum := sha256.Sum256([]byte(s)); hex.EncodeToString(sum[:]) != h.SHA256 || int64(len(s)) != h.Len {
			return fmt.Errorf("render: /plaintext/%s: not the text its sha256 and len name", name)
		}
		t.used[name] = true
	}
	d.Text = append(d.Text, Untrusted(label, s)...)
	return nil
}

// Untrusted is one text of an agent's as each page shows it (§5.4 step 3): its label with its size, FLAGGED when anything is
// escaped, then each LF-separated piece indented and quoted.
func Untrusted(label, s string) []string {
	head := fmt.Sprintf("  %s (%d bytes, %d code points)", label, len(s), utf8.RuneCountInString(s))
	lines, flagged := []string{""}, false
	for _, piece := range strings.Split(s, "\n") {
		e, f := escape.String(piece)
		lines, flagged = append(lines, `    "`+e+`"`), flagged || f
	}
	if flagged {
		head += " FLAGGED"
	}
	lines[0] = head
	return lines
}

// Readers says who can read a fact in scope after its release (#949). The approval has the line, and the fact's page on the box too.
func Readers(scope string) string {
	if agent, own := strings.CutPrefix(scope, "agent/"); own {
		return fmt.Sprintf(oneReadsLine, agent)
	}
	return allReadLine
}

// The prompt labels (§5.4 step 4): fixed text, so no P value reaches one.
const (
	yesPrompt      = "Type yes to approve"
	closurePrompt  = "Type the first 8 hex digits of the closure hash"
	unitPrompt     = "Type the unit's name"
	genPrompt      = "Type the generation number"
	casPrompt      = "Type the first 8 hex digits of the CAS digest"
	egressPrompt   = "Type the added egress host:port"
	secretsPrompt  = "Type the number of workspace credentials that work against the added hosts"
	exposePrompt   = "Type the exposure"
	servicePrompt  = "Type the reused Service name"
	appPrompt      = "Type the app's name"
	imagePrompt    = "Type the first 8 hex digits of the image digest"
	policyPrompt   = "Type the update policy"
	highRiskPrompt = "Type the number of high-risk items to sign"
	mismatchPrompt = "Type the number of items that don't match what they should be"
	exportPrompt   = "Type the first 8 hex digits of recovery.pub's SHA-256, as recovery keygen printed it"
	clonePrompt    = "Paste the whole id that git rev-parse prints in your clone"
)

// prompts are what the human types for op (§5.4 step 4): each critical value from the bound inputs, or yes. bound
// gives a bound field's checked value, false when the template has none or it is a text.
func prompts(op string, bound func(string) (any, bool)) ([]Prompt, error) {
	need := func(k string, n int) (string, error) {
		v, ok := bound(k)
		if s := value(v); ok && len(s) >= n {
			return s, nil
		}
		return "", fmt.Errorf("render: /bound/%s: the op's prompt needs it", k)
	}
	// one asks for bound value k, or its first prefix characters when prefix is not 0
	one := func(label, k string, prefix int) ([]Prompt, error) {
		v, err := need(k, max(prefix, 1))
		if err != nil {
			return nil, err
		}
		if prefix > 0 {
			v = v[:prefix]
		}
		return []Prompt{{Label: label, Want: v}}, nil
	}
	switch op {
	case "net.allow_domain":
		host, err := need("host", 1)
		if err != nil {
			return nil, err
		}
		port, err := need("port", 1)
		if err != nil {
			return nil, err
		}
		secrets, err := need("secrets", 1)
		if err != nil {
			return nil, err
		}
		ps := []Prompt{{Label: "Type the host:port to allow", Want: host + ":" + port}}
		if secrets != "0" { // a count has no leading zero
			ps = append(ps, Prompt{Label: "Type the number of workspace credentials that work against this host", Want: secrets})
		}
		return ps, nil
	case "repo.merge":
		return one("Type the first 8 hex digits of the source OID", "srcOid", 8)
	case "approver.add":
		fp, err := need("fingerprint", 8)
		if err != nil {
			return nil, err
		}
		return []Prompt{{Label: "Type the last 8 characters of the new key's fingerprint", Want: fp[len(fp)-8:]}}, nil
	case "push.policy.set":
		return one("Type the remote id", "remoteId", 0)
	case "os.pkg.install", "os.pkg.remove", "os.update", "workbench.add_package":
		return one(closurePrompt, "closureHash", 8)
	case "os.unit.enable", "os.unit.disable":
		return one(unitPrompt, "unit", 0)
	case "os.rollback":
		return one(genPrompt, "gen", 0)
	case "app.remove":
		return one(appPrompt, "app", 0)
	case "app.rollback":
		return one(imagePrompt, "imageDigest", 8)
	case "update.policy.set":
		return one(policyPrompt, "policy", 0)
	case "box.export":
		return one(exportPrompt, "recoveryPub", 8)
	case "repo.import":
		// all of it: whoever sends another branch can make its first 8 digits the same within minutes
		return one(clonePrompt, "oid", 0)
	case "app.deploy":
		return deployPrompts(bound, need)
	case "taint.clear":
		// two numbers (#949): one planted item among 50 normal ones makes 51, which nobody notices
		ps := []Prompt{{Label: yesPrompt, Want: "yes"}}
		high, err := need("highRisk", 1)
		if err != nil {
			return nil, err
		}
		if high != "0" {
			ps = []Prompt{{Label: highRiskPrompt, Want: high}}
		}
		mismatch, err := need("mismatch", 1)
		if err != nil {
			return nil, err
		}
		if mismatch != "0" {
			ps = append(ps, Prompt{Label: mismatchPrompt, Want: mismatch})
		}
		return ps, nil
	}
	return []Prompt{{Label: yesPrompt, Want: "yes"}}, nil
}

// deployPrompts are app.deploy's (#747): the CAS digest's first 8 hex digits; each added egress host:port, and the
// count of workspace credentials that work against them when it is not 0, as net.allow_domain asks; the exposure,
// unless it is none; and a reused Service name.
func deployPrompts(bound func(string) (any, bool), need func(string, int) (string, error)) ([]Prompt, error) {
	cas, err := need("casDigest", 8)
	if err != nil {
		return nil, err
	}
	ps := []Prompt{{Label: casPrompt, Want: cas[:8]}}
	added, ok := bound("egressAdded")
	hosts, _ := added.([]any)
	if !ok {
		return nil, errors.New("render: /bound/egressAdded: the op's prompt needs it")
	}
	for _, h := range hosts {
		ps = append(ps, Prompt{Label: egressPrompt, Want: value(h)})
	}
	secrets, err := need("secretsFound", 1)
	if err != nil {
		return nil, err
	}
	if secrets != "0" {
		ps = append(ps, Prompt{Label: secretsPrompt, Want: secrets})
	}
	exposure, err := need("exposure", 1)
	if err != nil {
		return nil, err
	}
	if exposure != "none" {
		ps = append(ps, Prompt{Label: exposePrompt, Want: exposure})
	}
	reused, ok := bound("serviceReused")
	if !ok {
		return nil, errors.New("render: /bound/serviceReused: the op's prompt needs it")
	}
	if s, _ := reused.(string); s != "" {
		ps = append(ps, Prompt{Label: servicePrompt, Want: s})
	}
	return ps, nil
}
