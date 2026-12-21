package approvald

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math"
	"math/rand/v2"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"unicode/utf8"

	"agentbox/internal/approval"
	"agentbox/internal/escape"
	"agentbox/internal/jcs"
	"agentbox/internal/ops"
	"agentbox/internal/render"
)

// #354: TestPageUnderNode runs the served script under node, with no DOM: testdata/page.test.js checks its JCS
// against internal/jcs's vectors and 10,000 seeded documents, its escaper against internal/escape on every scalar
// value, its kinds against ops.Kind, its render against render.Single on the renderer's own cases and their variants
// (#737: it refuses every op a phone may not approve), and its review of pending.get replies, which it must refuse but
// for the one good reply. CI installs Ubuntu's nodejs.
func TestPageUnderNode(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		if os.Getenv("CI") != "" {
			t.Fatal("CI needs node (Ubuntu's nodejs)")
		}
		t.Skip("node not installed")
	}
	dir := t.TempDir()
	write := func(name string, v any) {
		b, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, name), b, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(dir, "script.js"), []byte(inline(t, "script")), 0o644); err != nil {
		t.Fatal(err)
	}
	write("escape.json", escapeChunks())
	write("seeds.json", seedDocs(t))
	write("kinds.json", kindCases(t))
	write("render.json", renderCases(t))
	write("review.json", reviewCases(t))
	out, err := exec.Command(node, "testdata/page.test.js", dir, "../jcs/testdata", "../escape/testdata/golden.json").CombinedOutput()
	t.Logf("%s", out)
	if err != nil {
		t.Fatalf("node: %v", err)
	}
	if !strings.Contains(string(out), "page.test.js: all checks passed") {
		t.Fatal("node did not finish its checks")
	}
}

// escapeChunks is every scalar value in runs of 4096, each run with escape.String of its runes in order.
func escapeChunks() []map[string]any {
	var out []map[string]any
	for lo := rune(0); lo <= 0x10FFFF; lo += 4096 {
		var b strings.Builder
		for r := lo; r < lo+4096; r++ {
			if utf8.ValidRune(r) {
				b.WriteRune(r)
			}
		}
		e, f := escape.String(b.String())
		out = append(out, map[string]any{"lo": lo, "hi": lo + 4095, "out": e, "flagged": f})
	}
	return out
}

// seedDocs are 10,000 documents from a fixed seed, each written with random spacing, member order and escapes, with
// internal/jcs's canonical form, or null where it refuses one.
func seedDocs(t *testing.T) [][2]any {
	r := rand.New(rand.NewPCG(354, 6))
	var out [][2]any
	for range 10000 {
		var b strings.Builder
		writeDoc(r, &b, 0)
		in := b.String()
		c, err := jcs.Canonical([]byte(in))
		if err != nil {
			out = append(out, [2]any{in, nil})
			continue
		}
		out = append(out, [2]any{in, string(c)})
	}
	if n := slices.IndexFunc(out, func(d [2]any) bool { return d[1] == nil }); n < 0 {
		t.Fatal("no refused seed")
	}
	return out
}

func space(r *rand.Rand, b *strings.Builder) {
	for range r.IntN(3) {
		b.WriteByte(" \t\n\r"[r.IntN(4)])
	}
}

// writeDoc writes one random JSON value: deeper values are mostly scalars, a few objects repeat a name, and a few
// numbers overflow, which JCS refuses.
func writeDoc(r *rand.Rand, b *strings.Builder, depth int) {
	space(r, b)
	switch k := r.IntN(12); {
	case depth < 4 && k < 3:
		b.WriteByte('{')
		n := r.IntN(5)
		var names []string
		for i := range n {
			name := randString(r)
			if len(names) > 0 && r.IntN(200) == 0 {
				name = names[0] // a repeated name, which JCS refuses
			}
			names = append(names, name)
			if i > 0 {
				b.WriteByte(',')
			}
			space(r, b)
			writeString(r, b, name)
			space(r, b)
			b.WriteByte(':')
			writeDoc(r, b, depth+1)
		}
		space(r, b)
		b.WriteByte('}')
	case depth < 4 && k < 5:
		b.WriteByte('[')
		for i := range r.IntN(5) {
			if i > 0 {
				b.WriteByte(',')
			}
			writeDoc(r, b, depth+1)
		}
		space(r, b)
		b.WriteByte(']')
	case k < 7:
		writeString(r, b, randString(r))
	case k < 10:
		b.WriteString(randNumber(r))
	default:
		b.WriteString([]string{"true", "false", "null"}[r.IntN(3)])
	}
	space(r, b)
}

// randString draws its runes from ranges that test the escaper and the sort: ASCII, controls, C1, the BMP, surrogate
// pairs' planes, line and paragraph separators, BOM and noncharacters.
func randString(r *rand.Rand) string {
	ranges := [][2]rune{{0x20, 0x7e}, {0, 0x1f}, {0x7f, 0x9f}, {0xa0, 0x2fff}, {0x2028, 0x2029}, {0xe000, 0xfffd}, {0xfffe, 0xffff},
		{0x10000, 0x1ffff}, {0xe0000, 0xe007f}, {0x10fff0, 0x10ffff}, {'"', '"'}, {'\\', '\\'}, {'/', '/'}}
	var b strings.Builder
	for range r.IntN(8) {
		g := ranges[r.IntN(len(ranges))]
		b.WriteRune(g[0] + rune(r.IntN(int(g[1]-g[0]+1))))
	}
	return b.String()
}

// writeString writes s as a JSON string, escaping some runes it need not: \uXXXX (a pair for a rune past the BMP),
// \/ and the short escapes.
func writeString(r *rand.Rand, b *strings.Builder, s string) {
	b.WriteByte('"')
	for _, c := range s {
		switch {
		case c == '"' || c == '\\':
			b.WriteByte('\\')
			b.WriteRune(c)
		case c == '/' && r.IntN(2) == 0:
			b.WriteString(`\/`)
		case c == '\n' && r.IntN(2) == 0:
			b.WriteString(`\n`)
		case c < 0x20 || r.IntN(4) == 0:
			if c > 0xffff {
				c -= 0x10000
				fmt.Fprintf(b, `\u%04x\u%04X`, 0xd800+(c>>10), 0xdc00+(c&0x3ff))
			} else {
				fmt.Fprintf(b, `\u%04x`, c)
			}
		default:
			b.WriteRune(c)
		}
	}
	b.WriteByte('"')
}

// randNumber is a JSON number: integers, fractions, exponents, negative zero, subnormals and float64's extremes, and
// now and then one past its range.
func randNumber(r *rand.Rand) string {
	switch r.IntN(8) {
	case 0:
		return strconv.FormatInt(r.Int64N(1<<62)-(1<<61), 10)
	case 1:
		return strconv.FormatFloat(r.NormFloat64()*math.Pow(10, float64(r.IntN(40)-20)), 'g', -1, 64)
	case 2:
		return strconv.FormatFloat(r.Float64()*math.Pow(10, float64(r.IntN(600)-300)), 'e', -1, 64)
	case 3:
		return []string{"-0", "0", "-0.0", "1E400", "5e-324", "1.7976931348623157e308", "9007199254740993", "1e21", "1e-7", "0.000001"}[r.IntN(10)]
	case 4:
		return strconv.Itoa(r.IntN(1000)) + "." + strconv.Itoa(r.IntN(1000)) + "e" + strconv.Itoa(r.IntN(40)-20)
	default:
		return strconv.Itoa(r.IntN(100000) - 50000)
	}
}

// pageKinds are the kinds tables.gen.js carries: those of the templates of the ops a phone may approve.
func pageKinds() map[ops.Kind]bool {
	k := map[ops.Kind]bool{}
	for _, o := range ops.Registry {
		for _, f := range o.Fields {
			if o.Reversible {
				k[f.Kind] = true
			}
		}
	}
	return k
}

// kindCases are values for each kind the page carries with ops.Kind's verdict: each kind's own good values and their
// variants, and other kinds' values.
func kindCases(t *testing.T) []map[string]any {
	good := map[ops.Kind][]any{
		ops.KindHost: {"example.com", "a", "xn--bcher-kva.example", "a-b.c-d.e", strings.Repeat("a.", 126) + "a", "proxy.golang.org"},
		ops.KindPort: {1, 443, 65535}, ops.KindHostPort: {"example.com:443", "a:1", "a.b:65535", strings.Repeat("a.", 126) + "a:9"},
		ops.KindOID: {strings.Repeat("a", 40), strings.Repeat("0", 64)}, ops.KindDigest: {strings.Repeat("f", 64)},
		ops.KindRemote: {"origin", "a.b_c-d", "0"}, ops.KindRef: {"refs/heads/main", "refs/heads/agent/claude/fix-1", "refs/heads/a.b"},
		ops.KindNumber: {1, 7, ops.MaxSafe}, ops.KindCount: {0, 1, ops.MaxSafe}, ops.KindSnapshot: {"snap_01JF0000000000000000000000"},
		ops.KindAgent: {"claude", "a", "a-1"}, ops.KindTask: {"task_01JF0000000000000000000000"},
		ops.KindIdent: {"/srv/web/index.html", "https://github.com/acme/app", "R_kgDOAbc", "a@b+c=d:e", "private"},
		ops.KindSSHKey: {"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl",
			"sk-ssh-ed25519@openssh.com AAAAGnNrLXNzaC1lZDI1NTE5QG9wZW5zc2guY29tAAAAIA=="},
		ops.KindFingerprint: {"SHA256:" + strings.Repeat("A", 43), "SHA256:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU"},
		ops.KindText:        {map[string]any{"sha256": strings.Repeat("a", 64), "len": 0}, map[string]any{"sha256": strings.Repeat("b", 64), "len": ops.MaxSafe}},
		// #737
		ops.KindApp:        {"web", "a", "a" + strings.Repeat("b", 31)},
		ops.KindPath:       {"/srv/web/index.html", "/srv/a/.git/x", "/srv/a/b~c=d+e", "/srv/a/" + strings.Repeat("p", 255), "/srv/a/..x/...", "/srv/a/x.."},
		ops.KindPrevDigest: {strings.Repeat("c", 64), "absent"},
	}
	page := pageKinds()
	for k := range page {
		if len(good[k]) == 0 {
			t.Fatalf("no good values for kind %s, which the page carries", k)
		}
	}
	var vals []any
	for _, l := range good {
		for _, v := range l {
			vals = append(vals, v)
			switch x := v.(type) {
			case string:
				vals = append(vals, x+"x", x+".", x+"/", x+".lock", x+"..", "x"+x, "-"+x, strings.ToUpper(x), x[:len(x)-1], x+"\x00", x+"\u00e9", x+" ",
					strings.Replace(x, "/", "//", 1), x+"=", x+":0", x+":65536", x+":99999", strings.Repeat(x, 300), "")
			case int:
				vals = append(vals, x-1, x+1, -x, 65536, 1<<53)
			case int64:
				vals = append(vals, x+1)
			case map[string]any:
				vals = append(vals, map[string]any{"sha256": x["sha256"]}, map[string]any{"sha256": strings.ToUpper(x["sha256"].(string)), "len": 1},
					map[string]any{"sha256": x["sha256"], "len": -1}, map[string]any{"sha256": x["sha256"], "len": 1, "x": 1}, "x", 1)
			}
		}
	}
	vals = append(vals, true, nil, []any{}, map[string]any{}, 1.5, "/srv/a/./b", "/srv/a/../b", "/srv/a/.", "/srv/a/..", "/srv/a//b",
		"/srv/a"+strings.Repeat("/"+strings.Repeat("p", 200), 6), "Absent", "absent ")
	var out []map[string]any
	for k := range page {
		for _, v := range vals {
			b, _ := json.Marshal(v)
			d, err := ops.Decode(b)
			if err != nil {
				panic(err)
			}
			out = append(out, map[string]any{"kind": string(k), "v": v, "ok": k.Valid(d)})
		}
	}
	return out
}

type single struct {
	Name      string            `json:"name"`
	P         string            `json:"p"`
	Plaintext map[string]string `json:"plaintext"`
	Related   bool              `json:"related"`
}

func singles(t *testing.T) []single {
	b, err := os.ReadFile("../render/testdata/single.json")
	if err != nil {
		t.Fatal(err)
	}
	var s []single
	if err := json.Unmarshal(b, &s); err != nil {
		t.Fatal(err)
	}
	return s
}

// renderCase is one P with render.Single's Doc of it, or a nil Doc where the page must refuse it: Single refuses it, or
// no phone may approve its op (#737).
type renderCase struct {
	Name      string            `json:"name"`
	P         string            `json:"p"`
	Plaintext map[string]string `json:"plaintext"`
	Related   bool              `json:"related"`
	Doc       *render.Doc       `json:"doc"`
}

// pOf is P's canonical text after edit changes its decoded tree, with each hash-class field's {sha256, len} made
// to match plaintext again.
func pOf(t *testing.T, p string, plaintext map[string]string, edit func(m map[string]any)) string {
	v, err := ops.Decode([]byte(p))
	if err != nil {
		t.Fatal(err)
	}
	m := v.(map[string]any)
	edit(m)
	for _, from := range []string{"args", "bound"} {
		f, _ := m[from].(map[string]any)
		for k, x := range f {
			if h, ok := x.(map[string]any); ok && len(h) == 2 && plaintext != nil {
				if s, ok := plaintext[k]; ok {
					sum := sha256.Sum256([]byte(s))
					h["sha256"], h["len"] = hex.EncodeToString(sum[:]), json.Number(strconv.Itoa(len(s)))
				}
			}
		}
	}
	b, _ := json.Marshal(m)
	c, err := jcs.Canonical(b)
	if err != nil {
		t.Fatal(err)
	}
	return string(c)
}

// renderCases are the renderer's own cases, then variants: agent text full of what the escaper must catch, the fixed
// lines' triggers, values outside their kinds, keys no line places, plaintext that is not its text, expiry past 9999.
func renderCases(t *testing.T) []renderCase {
	hostile := []string{"<img src=x onerror=alert(1)>", "<script>fetch('/canary')</script>", "[ok](https://evil.example)", "\x1b[2J\x1b]52;c;ZXZpbA==\x07",
		"csi\u009b31m", "abc\u202ecba", "\u2066x\u2069", "zero\u200bwidth", "line\u2028para\u2029", "\ufeffbom", "tag\U000E0001", "o\u0336u\u0336t",
		"heart \u2764\ufe0f", "a\tb\rc", "two\nlines\n", "", "\x00", "e\u0301 \u00e9", "\u3164\u115f", "\U0001F600 emoji", "\ud7ff\ufffd"}
	r := rand.New(rand.NewPCG(354, 9))
	var out []renderCase
	add := func(name, p string, plain map[string]string, related bool) {
		c := renderCase{Name: name, P: p, Plaintext: plain, Related: related}
		if pp, err := approval.ParseP([]byte(p)); err == nil {
			if o, _ := ops.Lookup(pp.Name); o.Reversible {
				if d, err := render.Single(o, pp, plain, related); err == nil {
					c.Doc = &d
				}
			}
		}
		out = append(out, c)
	}
	for _, s := range singles(t) {
		add(s.Name, s.P, s.Plaintext, s.Related)
		var named struct{ Name string }
		json.Unmarshal([]byte(s.P), &named)
		if o, _ := ops.Lookup(named.Name); !o.Reversible {
			continue // the page refuses it, and each variant
		}
		add(s.Name+", related flipped", s.P, s.Plaintext, !s.Related)
		v, _ := ops.Decode([]byte(s.P))
		m := v.(map[string]any)
		args, bound := m["args"].(map[string]any), m["bound"].(map[string]any)
		for i, h := range append(hostile, randString(r), randString(r), randString(r)) {
			// each text: as a hash-class field's plaintext, or as a free-text arg itself
			plain := map[string]string{}
			for k := range s.Plaintext {
				plain[k] = h
			}
			ed := func(m map[string]any) {
				for k, x := range m["args"].(map[string]any) {
					if _, ok := x.(string); ok && (k == "reason" || k == "title" || k == "body") {
						m["args"].(map[string]any)[k] = h
					}
				}
			}
			if len(s.Plaintext) == 0 {
				plain = nil
			}
			add(fmt.Sprintf("%s, text %d", s.Name, i), pOf(t, s.P, plain, ed), plain, s.Related)
		}
		for k, x := range args {
			for _, bad := range []any{"", "a\nb", "x\u202e", json.Number("0"), json.Number("70000"), true, map[string]any{"a": "b"}, "refs/heads/a/../b"} {
				add(fmt.Sprintf("%s, args/%s %v", s.Name, k, bad), pOf(t, s.P, s.Plaintext, func(m map[string]any) {
					if _, ok := x.(map[string]any); !ok {
						m["args"].(map[string]any)[k] = bad
					}
				}), s.Plaintext, s.Related)
			}
		}
		for k := range bound {
			for _, bad := range []any{"", "x y", "proxy.golang.org", "public", "internal", "private", json.Number("1"), false} {
				add(fmt.Sprintf("%s, bound/%s %v", s.Name, k, bad), pOf(t, s.P, s.Plaintext, func(m map[string]any) {
					if _, ok := m["bound"].(map[string]any)[k].(map[string]any); !ok {
						m["bound"].(map[string]any)[k] = bad
					}
				}), s.Plaintext, s.Related)
			}
			add(s.Name+", bound/"+k+" gone", pOf(t, s.P, s.Plaintext, func(m map[string]any) { delete(m["bound"].(map[string]any), k) }), s.Plaintext, s.Related)
		}
		add(s.Name+", an extra bound key", pOf(t, s.P, s.Plaintext, func(m map[string]any) { m["bound"].(map[string]any)["zz"] = "x" }), s.Plaintext, s.Related)
		add(s.Name+", expiry past 9999", pOf(t, s.P, s.Plaintext, func(m map[string]any) { m["expiresAt"] = json.Number("253402300800000") }), s.Plaintext, s.Related)
		add(s.Name+", expiry at 9999's end", pOf(t, s.P, s.Plaintext, func(m map[string]any) { m["expiresAt"] = json.Number("253402300799999") }), s.Plaintext, s.Related)
		if len(s.Plaintext) > 0 {
			wrong := map[string]string{}
			for k, v := range s.Plaintext {
				wrong[k] = v + "x"
			}
			add(s.Name+", plaintext not its text", s.P, wrong, s.Related)
			add(s.Name+", no plaintext", s.P, nil, s.Related)
			extra := map[string]string{"zz": "x"}
			for k, v := range s.Plaintext {
				extra[k] = v
			}
			add(s.Name+", an extra plaintext", s.P, extra, s.Related)
		} else {
			add(s.Name+", a plaintext no field names", s.P, map[string]string{"zz": "x"}, s.Related)
		}
	}
	if n := slices.IndexFunc(out, func(c renderCase) bool { return c.Doc == nil }); n < 0 {
		t.Fatal("no refused render case")
	}
	return out
}

// reviewCase is one pending.get reply text the page reviews for id at host: ok when it must take it, with its Doc.
type reviewCase struct {
	Name string      `json:"name"`
	Text string      `json:"text"`
	ID   string      `json:"id"`
	Host string      `json:"host"`
	OK   bool        `json:"ok"`
	Doc  *render.Doc `json:"doc,omitempty"`
	H    string      `json:"h,omitempty"`
}

// reviewCases are a good reply of a task's file.write, then the replies the page must refuse: each key wrong, missing
// or extra, a P that is not canonical, holds other keys or an unsafe number, an op no phone approves, a human's ask,
// a batch member's, plaintext that is not its text, and a reply rootd refused.
func reviewCases(t *testing.T) []reviewCase {
	const box = "agentbox.tail1234.ts.net"
	byName := map[string]single{}
	for _, s := range singles(t) {
		byName[s.Name] = s
	}
	fw := byName["file.write"]
	reply := func(p string, edit func(m map[string]any)) string {
		sum := sha256.Sum256([]byte(p))
		m := map[string]any{"ok": true, "id": pnd, "p": p, "h": hex.EncodeToString(sum[:]), "plaintext": fw.Plaintext, "related": false, "rpId": box,
			"allow": []string{"AQID"}, "label": nil, "tainted": false}
		if edit != nil {
			edit(m)
		}
		b, _ := json.Marshal(m)
		return string(b)
	}
	pp, _ := approval.ParseP([]byte(fw.P))
	o, _ := ops.Lookup(pp.Name)
	doc, err := render.Single(o, pp, fw.Plaintext, false)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256([]byte(fw.P))
	out := []reviewCase{{Name: "a task's file.write", Text: reply(fw.P, nil), ID: pnd, Host: box, OK: true, Doc: &doc, H: hex.EncodeToString(sum[:])}}
	set := func(k string, v any) func(m map[string]any) { return func(m map[string]any) { m[k] = v } }
	// #31: decide's label after the footer, render.Summary's lines, or the tainted line for a tainted task's ask
	for name, c := range map[string]struct {
		label   *ops.Label
		tainted bool
	}{"with decide's label": {&ops.Label{Choice: "suspicious", P: 0.875}, false}, "from a tainted task": {nil, true}} {
		d := doc
		var err error
		if d.Summary, err = render.Summary(c.label, c.tainted); err != nil {
			t.Fatal(err)
		}
		text := reply(fw.P, func(m map[string]any) { m["label"], m["tainted"] = c.label, c.tainted })
		out = append(out, reviewCase{Name: "a task's file.write, " + name, Text: text, ID: pnd, Host: box, OK: true, Doc: &d, H: hex.EncodeToString(sum[:])})
	}
	bad := func(name, text string) { out = append(out, reviewCase{Name: name, Text: text, ID: pnd, Host: box}) }
	for _, k := range []string{"ok", "id", "p", "h", "plaintext", "related", "rpId", "allow", "label", "tainted"} {
		bad("no "+k, reply(fw.P, func(m map[string]any) { delete(m, k) }))
	}
	for name, l := range map[string]any{"another word": map[string]any{"choice": "safe", "p": 0.5}, "a p over 1": map[string]any{"choice": "routine", "p": 1.5},
		"a p below 0": map[string]any{"choice": "routine", "p": -0.1}, "a p that is a string": map[string]any{"choice": "routine", "p": "0.5"},
		"no p": map[string]any{"choice": "routine"}, "an extra key": map[string]any{"choice": "routine", "p": 0.5, "why": "trust me"}, "a string": "routine"} {
		bad("a label with "+name, reply(fw.P, set("label", l)))
	}
	bad("tainted a string", reply(fw.P, set("tainted", "false")))
	for name, e := range map[string]func(map[string]any){
		"an extra key": set("x", 1), "ok false": set("ok", false), "another id": set("id", "pnd_01M90Q8680Y1Y2C05BDH67YDC0"),
		"another rpId": set("rpId", "evil.tail1234.ts.net"), "the rpId with a dot": set("rpId", box+"."), "an upper-case rpId": set("rpId", strings.ToUpper(box)),
		"another h": set("h", strings.Repeat("0", 64)), "an upper-case h": set("h", strings.ToUpper(hex.EncodeToString(sum[:]))),
		"related a string": set("related", "false"), "no passkey": set("allow", []string{}), "a padded credential id": set("allow", []string{"AQI="}),
		"a credential id of 1024 bytes": set("allow", []string{strings.Repeat("A", 1366)}), "plaintext not its text": set("plaintext", map[string]string{"content": "x"}),
		"plaintext an extra key": set("plaintext", map[string]any{"content": fw.Plaintext["content"], "x": "y"}),
		"plaintext a number":     set("plaintext", map[string]any{"content": 1}), "no plaintext": set("plaintext", nil),
	} {
		bad(name, reply(fw.P, e))
	}
	bad("a name twice", strings.Replace(reply(fw.P, nil), `"ok":true`, `"ok":true,"ok":true`, 1))
	bad("not JSON", reply(fw.P, nil)[1:])
	bad("rootd's not_found", `{"ok":false,"reason":"not_found"}`)
	edit := func(e func(m map[string]any)) string { return pOf(t, fw.P, fw.Plaintext, e) }
	bad("P not canonical", reply(" "+fw.P, nil))
	bad("P with an extra key", reply(edit(func(m map[string]any) { m["x"] = "y" }), nil))
	bad("P without its nonce", reply(edit(func(m map[string]any) { delete(m, "nonce") }), nil))
	bad("P in a batch", reply(edit(func(m map[string]any) {
		m["batch"] = map[string]any{"id": pnd, "idx": json.Number("0"), "n": json.Number("2")}
	}), nil))
	bad("P with an unsafe integer", reply(edit(func(m map[string]any) { m["expiresAt"] = json.Number("9007199254740992") }), nil))
	bad("P with a fraction", reply(edit(func(m map[string]any) { m["quotes"].(map[string]any)["taskItems"] = json.Number("1.5") }), nil))
	bad("P with a negative number", reply(edit(func(m map[string]any) { m["quotes"].(map[string]any)["taskItems"] = json.Number("-1") }), nil))
	bad("P with a lone surrogate", reply(strings.Replace(fw.P, `"claude"`, `"\ud800"`, 1), nil))
	bad("a human-started P", reply(edit(func(m map[string]any) { m["task"], m["trace"], m["chain"] = "", "", []any{"human:boxadmin"} }), nil))
	bad("a chain that ends with another agent", reply(edit(func(m map[string]any) { m["chain"] = []any{"human:boxadmin", "agent:codex"} }), nil))
	bad("an agent outside the grammar", reply(edit(func(m map[string]any) {
		m["agent"], m["chain"] = "Claude\u202e", []any{"human:boxadmin", "agent:Claude\u202e"}
	}), nil))
	bad("quotes with an extra key", reply(edit(func(m map[string]any) { m["quotes"].(map[string]any)["x"] = json.Number("1") }), nil))
	bad("expiry past 9999", reply(edit(func(m map[string]any) { m["expiresAt"] = json.Number("253402300800000") }), nil))
	push := byName["repo.push to a public remote"]
	bad("a repo.push, which no phone approves", reply(push.P, set("plaintext", nil)))
	ws := byName["workspace.restore, human-started"]
	bad("a workspace.restore a human asked for", reply(ws.P, set("plaintext", ws.Plaintext)))
	// the page carries no CLI-only op's template (#737), so it shows none: a typed value would be one
	bad("a net.allow_domain, which asks a human to type a value", reply(byName["net.allow_domain"].P, set("plaintext", nil)))
	return out
}
