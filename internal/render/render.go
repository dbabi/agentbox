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
	Header  []string `json:"header"`          // the op and its expiry, who asked, the tripwire and the related line
	Fields  []string `json:"fields"`          // the template's labeled lines in order, each fixed line before its field
	Text    []string `json:"text"`            // untrusted text, a text field's line too: the only rows Pager lets the human skip
	Footer  []string `json:"footer"`          // the rule line, then the critical fields' lines again, byte for byte
	Pages   []Doc    `json:"pages,omitempty"` // a batch's members, one page each (Batch)
	Prompts []Prompt `json:"prompts"`         // what the human types before the key signs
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
	ruleLine = "----------------------------------------"
	// maxExpiry is 9999-12-31T23:59:59.999Z: a later expiresAt has no four-digit year, and approvald's page can't show it
	maxExpiry = 253402300799999
)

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

	// a fixed line goes before the first line of the field it is about, in the fields and again in the footer
	fixed := map[string]string{}
	if v, _ := p.Bound["visibility"].(string); places(ops.FromBound, "visibility") && v != "private" {
		fixed["visibility"] = "DELIVERS TO A " + strings.ToUpper(v) + " REMOTE"
	}
	if op.Name == "net.allow_domain" && (deputy(p.Args["host"]) || deputy(p.Bound["host"])) {
		fixed["host"] = deputyLine // on any port
	}
	if op.Name == "push.policy.set" {
		fixed["policy"] = actionsLine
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
		line := label(f) + ": " + value(v)
		if _, bad := escape.String(line); bad { // every kind but text is ASCII, so this is a kind's bug
			return Doc{}, fmt.Errorf("render: %s%s: not printable", at, f.Name)
		}
		if l, ok := fixed[f.Name]; ok && !shown[f.Name] {
			d.Fields, shown[f.Name] = append(d.Fields, l), true
		}
		d.Fields, lines[f] = append(d.Fields, line), line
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
			d.Footer, shown[n] = append(d.Footer, x), true
		}
		d.Footer = append(d.Footer, l)
	}

	var err error
	d.Prompts, err = prompts(op.Name, func(k string) (string, bool) {
		i := slices.IndexFunc(op.Fields, func(f ops.RenderField) bool { return f.From == ops.FromBound && f.Name == k })
		if i < 0 || op.Fields[i].Kind == ops.KindText {
			return "", false
		}
		return value(p.Bound[k]), true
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

// add adds one entry: its label with its size, FLAGGED when anything is escaped, then each LF-separated piece
// indented and quoted. v, at P's pointer at+name, is a free-text string, or the {sha256, len} plaintext[name] must
// match.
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
	head := fmt.Sprintf("  %s (%d bytes, %d code points)", label, len(s), utf8.RuneCountInString(s))
	var rows []string
	flagged := false
	for _, piece := range strings.Split(s, "\n") {
		e, f := escape.String(piece)
		rows, flagged = append(rows, `    "`+e+`"`), flagged || f
	}
	if flagged {
		head += " FLAGGED"
	}
	d.Text = append(append(d.Text, head), rows...)
	return nil
}

// prompts are what the human types for op (§5.4 step 4): the critical value from the bound inputs, or yes. bound
// gives a bound field's checked value, false when the template has none.
func prompts(op string, bound func(string) (string, bool)) ([]Prompt, error) {
	need := func(k string, n int) (string, error) {
		v, ok := bound(k)
		if !ok || len(v) < n {
			return "", fmt.Errorf("render: /bound/%s: the op's prompt needs it", k)
		}
		return v, nil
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
		oid, err := need("srcOid", 8)
		if err != nil {
			return nil, err
		}
		return []Prompt{{Label: "Type the first 8 hex digits of the source OID", Want: oid[:8]}}, nil
	case "approver.add":
		fp, err := need("fingerprint", 8)
		if err != nil {
			return nil, err
		}
		return []Prompt{{Label: "Type the last 8 characters of the new key's fingerprint", Want: fp[len(fp)-8:]}}, nil
	case "push.policy.set":
		id, err := need("remoteId", 1)
		if err != nil {
			return nil, err
		}
		return []Prompt{{Label: "Type the remote id", Want: id}}, nil
	}
	return []Prompt{{Label: "Type yes to approve", Want: "yes"}}, nil
}
