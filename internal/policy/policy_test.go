package policy

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"syscall"
	"testing"

	"agentbox/internal/ops"
)

// defaultDigest is Appendix D's policyDigest. A change to a default policy, to MarshalCedar's output (a cedar-go
// upgrade) or to the digest's form moves it, and every pending approval binds it: change it only on purpose.
const defaultDigest = "f2f84b9b853595076ed6b3c9eea8a985dcae274aaafa361f4c11532f43be0e13"

// TestDefaultIsAppendixD: the embedded set is the ```cedar block of the design's Appendix D, byte for byte, with its
// 26 policies.
func TestDefaultIsAppendixD(t *testing.T) {
	b, err := os.ReadFile("../../docs/design/ARCHITECTURE.md")
	if err != nil {
		t.Fatal(err)
	}
	doc := string(b)
	i, j := strings.Index(doc, "\n## Appendix D: Cedar\n"), strings.Index(doc, "\n## Appendix E")
	if i < 0 || j < i {
		t.Fatal("no Appendix D in the design")
	}
	m := regexp.MustCompile("(?s)\n```cedar\n(.*?\n)```\n").FindAllStringSubmatch(doc[i:j], -1)
	if len(m) != 1 {
		t.Fatalf("Appendix D has %d cedar blocks, want 1", len(m))
	}
	if m[0][1] != string(appD) {
		t.Fatal("default/app-d.cedar is not Appendix D's cedar block byte for byte")
	}
	pl, err := Load(nil)
	if err != nil {
		t.Fatal(err)
	}
	if n := count(pl.ps); n != 26 || pl.def != 26 || pl.custom != 0 {
		t.Fatalf("%d policies (%d default, %d custom), want Appendix D's 26", n, pl.def, pl.custom)
	}
}

// TestDefaultDigest pins Appendix D's policyDigest: no custom file, an empty one and one with only comments and
// blank lines all load Appendix D alone.
func TestDefaultDigest(t *testing.T) {
	for _, c := range []string{"", "\n", "// no custom policies yet\r\n\t\n"} {
		s, err := Load([]byte(c))
		if err != nil {
			t.Fatalf("%q: %v", c, err)
		}
		if s.Digest() != defaultDigest {
			t.Fatalf("%q: policyDigest %s, want %s", c, s.Digest(), defaultDigest)
		}
	}
	if s, _ := Load(nil); !strings.Contains(s.String(), "26 Appendix D and 0 custom policies, policyDigest "+defaultDigest) {
		t.Fatalf("log line %q", s)
	}
}

// validationCases are custom files whose @id, effect and text pass Load's own rules, so Load's verdict is strict
// validation's alone. TestRustValidator holds the reference validator to the same verdicts.
var validationCases = []struct {
	name, src string
	ok        bool
}{
	{"a forbid on a tainted push", `@id("no-tainted-push") forbid(principal, action == Agentbox::Action::"repo.push", resource) when { context.tainted };`, true},
	{"a forbid on a group, with comments", "// the box's own rule\n@id(\"no-os\") forbid (principal is Agentbox::Agent, action in Agentbox::Action::\"SideEffect\", resource is Agentbox::Package); // os\n", true},
	{"a forbid on an attribute after has", `@id("no-foreign-memory") forbid(principal is Agentbox::Agent, action == Agentbox::Action::"memory.write", resource is Agentbox::MemoryScope) unless { resource has owner && resource.owner == context.executor };`, true},
	{"a forbid on a hop count", `@id("short-chains") forbid(principal, action == Agentbox::Action::"bus.task.send", resource) when { context.hop > 1 };`, true},
	{"a forbid on a path pattern", `@id("no-etc") forbid(principal, action == Agentbox::Action::"file.write", resource is Agentbox::Path) when { resource.path like "/srv/*/etc/*" };`, true},
	{"two forbids", "@id(\"a\") forbid(principal, action == Agentbox::Action::\"gh.pr.create\", resource);\n@id(\"b\") forbid(principal, action == Agentbox::Action::\"gh.issue.comment\", resource) when { context.budgetLeftCents < 100 };\n", true},
	{"a misspelled context key", `@id("typo") forbid(principal, action == Agentbox::Action::"repo.push", resource) when { context.taintd };`, false},
	{"an action the registry lacks", `@id("gone") forbid(principal, action == Agentbox::Action::"repo.delete", resource);`, false},
	{"an entity type the schema lacks", `@id("nope") forbid(principal is Agentbox::Robot, action, resource);`, false},
	{"an attribute the entity lacks", `@id("no-attr") forbid(principal, action == Agentbox::Action::"repo.push", resource) when { resource.owner == context.executor };`, false},
	{"an optional attribute without has", `@id("unsafe") forbid(principal, action == Agentbox::Action::"memory.write", resource is Agentbox::MemoryScope) when { resource.owner == context.executor };`, false},
	{"a type error", `@id("types") forbid(principal, action, resource) when { context.hop == "3" || context.tainted + 1 > 0 };`, false},
	{"an action outside the namespace", `@id("bare") forbid(principal, action == Action::"repo.push", resource);`, false},
}

func TestLoadValidates(t *testing.T) {
	for _, c := range validationCases {
		s, err := Load([]byte(c.src))
		if (err == nil) != c.ok {
			t.Errorf("%s: Load = %v, want ok=%v", c.name, err, c.ok)
			continue
		}
		if c.ok && (s.custom == 0 || s.Digest() == defaultDigest) {
			t.Errorf("%s: loaded %d custom policies, digest %s", c.name, s.custom, s.Digest())
		}
		if !c.ok && (s != nil || !strings.Contains(err.Error(), "custom.cedar:1:1: ")) {
			t.Errorf("%s: set %v, error %q names no custom.cedar position", c.name, s, err)
		}
	}
}

// Each refusal names its file and position, and none returns a set.
func TestLoadRefuses(t *testing.T) {
	forbid := `forbid(principal, action == Agentbox::Action::"repo.push", resource);`
	long := []byte("@id(\"x\") " + forbid + "\n")
	long = append(long, bytes.Repeat([]byte("/"), MaxCustom+1-len(long))...)
	for _, c := range []struct {
		name, src, want string
	}{
		{"a permit", `@id("let-push") permit(principal, action == Agentbox::Action::"repo.push", resource);`, "custom.cedar:1:1: a custom policy may only forbid"},
		{`@id("tainted-ask")`, `@id("tainted-ask") forbid(principal, action, resource) when { context.hop > 9 };`, `custom.cedar:1:1: @id "tainted-ask" is repeated`},
		{"a misspelled context key", `@id("typo") ` + strings.Replace(forbid, ");", ") when { context.tainted && context.aproved };", 1), "custom.cedar:1:1: for policy `typo`, attribute `aproved` in context"},
		{"U+202E", "@id(\"x\") " + forbid + "\n// \u202edeirppa", "custom.cedar:2:4: U+202E is not allowed"},
		{"32 KiB + 1", string(long), "custom.cedar: 32769 bytes, over the 32768-byte limit"},
		{"no @id", forbid, "custom.cedar:1:1: no @id"},
		{"an @id twice in the file", "@id(\"x\") " + forbid + "\n\n@id(\"x\") " + forbid, `custom.cedar:3:1: @id "x" is repeated`},
		{"an upper-case @id", `@id("No-Push") ` + forbid, `custom.cedar:1:1: @id "No-Push" is not ^[a-z][a-z0-9-]{0,63}$`},
		{"an @id with a digit first", `@id("1st") ` + forbid, `@id "1st" is not`},
		{"an @id of 65 runes", `@id("` + strings.Repeat("a", 65) + `") ` + forbid, `is not ^[a-z][a-z0-9-]{0,63}$`},
		{"an empty @id", `@id("") ` + forbid, `@id "" is not`},
		{"two @id annotations", `@id("a") @id("b") ` + forbid, "custom.cedar:1:13"},
		{"a policy that names a missing action (§5.1)", `@id("x") forbid(principal, action == Agentbox::Action::"file.delete", resource);`, "unrecognized action `Agentbox::Action::\"file.delete\"`"},
		{"a parse error", `@id("x") forbid(principal, action, resource) when { context.hop > };`, "parser error: parse error at custom.cedar:1:"},
		{"a template", `@id("x") forbid(principal == ?principal, action, resource);`, "parse error at custom.cedar:1:"},
		{"invalid UTF-8", "@id(\"x\") " + forbid + "\n// \xff", "custom.cedar:2:4: invalid UTF-8"},
		{"a surrogate's UTF-8", "// \xed\xa0\x80\n" + `@id("x") ` + forbid, "custom.cedar:1:4: invalid UTF-8"},
		{"NUL", "@id(\"x\")\x00 " + forbid, "custom.cedar:1:9: U+0000 is not allowed"},
		{"ESC in a string", `@id("x") forbid(principal, action, resource) when { context.executor == Agentbox::Agent::"a` + "\x1b" + `[2J" };`, "U+001B is not allowed"},
		{"NBSP, a separator", "@id(\"x\")\u00a0" + forbid, "custom.cedar:1:9: U+00A0 is not allowed"},
		{"U+2028", "@id(\"x\") " + forbid + "\u2028", "U+2028 is not allowed"},
		{"a zero-width space", "@id(\"x\") " + forbid + " // a\u200bb", "U+200B is not allowed"},
		{"U+2066, an isolate", "// \u2066\n@id(\"x\") " + forbid, "custom.cedar:1:4: U+2066 is not allowed"},
		{"a private-use rune", "// \ue000\n@id(\"x\") " + forbid, "U+E000 is not allowed"},
		{"an unassigned rune", "// \U000e0080\n@id(\"x\") " + forbid, "U+E0080 is not allowed"},
		{"a tag rune", "// \U000e0041\n@id(\"x\") " + forbid, "U+E0041 is not allowed"},
		{"DEL", "// \x7f\n@id(\"x\") " + forbid, "U+007F is not allowed"},
		{"a C1 control", "// \u009b\n@id(\"x\") " + forbid, "U+009B is not allowed"},
	} {
		s, err := Load([]byte(c.src))
		var pe *Error
		if s != nil || !errors.As(err, &pe) || len(pe.Problems) == 0 {
			t.Errorf("%s: Load = %v, %v; want an *Error", c.name, s, err)
			continue
		}
		if !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %q lacks %q", c.name, err, c.want)
		}
	}
}

// Every problem in one file is reported, policy by policy in file order, up to MaxProblems; past them the last says
// there are more.
func TestLoadProblems(t *testing.T) {
	const forbid, permit = `@id("x") forbid(principal, action == Agentbox::Action::"repo.push", resource);`,
		`@id("x") permit(principal, action == Agentbox::Action::"repo.push", resource) when { context.nope };`
	_, err := Load([]byte(strings.Repeat(forbid+"\n"+permit+"\n", 3)))
	var want []string
	for l := 2; l <= 6; l++ {
		want = append(want, fmt.Sprintf(`custom.cedar:%d:1: @id "x" is repeated: each policy needs its own, and a custom one can't take a default's`, l))
		if l%2 == 0 {
			want = append(want, fmt.Sprintf("custom.cedar:%d:1: a custom policy may only forbid", l),
				fmt.Sprintf("custom.cedar:%d:1: for policy `x`, attribute `nope` in context for Agentbox::Action::\"repo.push\" not found", l))
		}
	}
	if got := Problems(err); !slices.Equal(got, want) {
		t.Fatalf("problems:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	// an unconstrained action fails once for each action the schema declares, in a fixed order
	_, err = Load([]byte(`@id("x") forbid(principal, action, resource) when { context.nope };`))
	n := strings.Count(string(ops.Generate(ops.Registry)[ops.CedarFile]), "\n  action \"")
	if p := Problems(err); len(p) != n || !slices.IsSorted(p) || len(slices.Compact(slices.Clone(p))) != n {
		t.Fatalf("%d problems for %d actions, sorted %v", len(p), n, slices.IsSorted(p))
	}
	_, err = Load(bytes.Repeat([]byte("\x01"), 60))
	if p := Problems(err); len(p) != MaxProblems || p[MaxProblems-2] != "custom.cedar:1:49: U+0001 is not allowed: only tab, LF, CR, space, letters, marks, numbers, punctuation and symbols" ||
		p[MaxProblems-1] != "more problems: fix these and check again" {
		t.Fatalf("%d problems, last two %q", len(p), p[len(p)-2:])
	}
	if p := Problems(errors.New("x")); len(p) != 1 || p[0] != "x" {
		t.Fatalf("Problems of a plain error: %q", p)
	}
	_, err = Load(bytes.Repeat([]byte("\x01"), MaxProblems))
	if p := Problems(err); len(p) != MaxProblems || !strings.HasPrefix(p[MaxProblems-1], "custom.cedar:1:50: U+0001") {
		t.Fatalf("exactly %d problems: %q", MaxProblems, p[len(p)-1])
	}
}

// policyDigest covers the policies, not their text: layout, comments, line ends and order leave it alone, and a
// changed condition, effect scope or annotation moves it.
func TestDigestLayout(t *testing.T) {
	base := "@id(\"no-push\") forbid(principal, action == Agentbox::Action::\"repo.push\", resource) when { context.tainted };\n" +
		"@id(\"no-pr\") forbid(principal, action == Agentbox::Action::\"gh.pr.create\", resource);\n"
	d := func(src string) string {
		t.Helper()
		s, err := Load([]byte(src))
		if err != nil {
			t.Fatalf("%q: %v", src, err)
		}
		return s.Digest()
	}
	want := d(base)
	if want == defaultDigest {
		t.Fatal("custom forbids left the default digest")
	}
	for _, same := range []string{
		strings.ReplaceAll(base, "\n", "\r\n"),
		"// header\n\n" + strings.ReplaceAll(strings.ReplaceAll(base, ", ", ",\n\t  "), " when", " // why\n  when") + "\n// end",
		"@id(\"no-pr\")\tforbid ( principal , action == Agentbox::Action::\"gh.pr.create\" , resource ) ;\n" +
			"@id(\"no-push\") forbid(principal, action == Agentbox::Action::\"repo.push\", resource) when { (context.tainted) };",
	} {
		if got := d(same); got != want {
			t.Errorf("%q: digest %s, want %s", same, got, want)
		}
	}
	for _, other := range []string{
		strings.Replace(base, "context.tainted", "!context.tainted", 1),
		strings.Replace(base, `"repo.push"`, `"repo.merge"`, 1),
		strings.Replace(base, `@id("no-pr")`, `@id("no-prs")`, 1),
		strings.Replace(base, `@id("no-pr")`, `@id("no-pr") @why("reviews")`, 1),
		base + `@id("third") forbid(principal, action == Agentbox::Action::"repo.merge", resource);`,
	} {
		if got := d(other); got == want {
			t.Errorf("%q: digest unchanged", other)
		}
	}
}

// TestReadCustomChecks: only ENOENT means none; a symlink, a FIFO, a dir, a file or dir writable by group or others,
// and a file or dir owned by another uid are errors. Tests run unprivileged, so the owner is this process's uid.
func TestReadCustomChecks(t *testing.T) {
	me := uint32(os.Getuid())
	dir := filepath.Join(t.TempDir(), "policy")
	p := filepath.Join(dir, "custom.cedar")
	if b, err := readCustom(p, me); b != nil || err != nil {
		t.Fatalf("no dir: %q, %v", b, err)
	}
	if err := os.Mkdir(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if b, err := readCustom(p, me); b != nil || err != nil {
		t.Fatalf("no file: %q, %v", b, err)
	}
	src := `@id("x") forbid(principal, action == Agentbox::Action::"repo.push", resource);`
	write := func(mode os.FileMode) {
		t.Helper()
		os.Remove(p)
		if err := os.WriteFile(p, []byte(src), mode); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(p, mode); err != nil {
			t.Fatal(err)
		}
	}
	write(0o644)
	if b, err := readCustom(p, me); string(b) != src || err != nil {
		t.Fatalf("a good file: %q, %v", b, err)
	}
	write(0o600)
	if _, err := readCustom(p, me); err != nil {
		t.Fatalf("0600: %v", err)
	}
	refused := func(what, want string) {
		t.Helper()
		if b, err := readCustom(p, me); b != nil || err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %q, %v; want an error with %q", what, b, err, want)
		}
	}
	write(0o664)
	refused("a group-writable file", "mode 0664 is writable by group or others")
	write(0o646)
	refused("an other-writable file", "mode 0646 is writable by group or others")
	write(0o644)
	if fi, err := os.Stat(p); err != nil {
		t.Fatal(err)
	} else if err := owned(p, fi, false, me+1); err == nil || err.Error() != p+": not owned by root" {
		t.Errorf("another owner's file: %v", err) // readCustom checks the dir, which only root can give another owner, first
	}
	if err := os.Chmod(dir, 0o775); err != nil {
		t.Fatal(err)
	}
	refused("a group-writable dir", dir+": mode 0775 is writable by group or others")
	if err := os.Chmod(dir, 0o757); err != nil {
		t.Fatal(err)
	}
	refused("an other-writable dir", "mode 0757 is writable by group or others")
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := readCustom(p, me+1); err == nil || !strings.Contains(err.Error(), dir+": not owned by root") {
		t.Errorf("another owner's dir: %v", err) // the dir is checked first
	}
	real := filepath.Join(filepath.Dir(dir), "real.cedar")
	if err := os.WriteFile(real, []byte(src), 0o644); err != nil {
		t.Fatal(err)
	}
	os.Remove(p)
	if err := os.Symlink(real, p); err != nil {
		t.Fatal(err)
	}
	refused("a symlink", "custom.cedar: a symlink")
	os.Remove(p)
	if err := syscall.Mkfifo(p, 0o644); err != nil {
		t.Fatal(err)
	}
	refused("a FIFO", "custom.cedar: not a regular file")
	os.Remove(p)
	if err := os.Mkdir(p, 0o755); err != nil {
		t.Fatal(err)
	}
	refused("a dir", "custom.cedar: not a regular file")
	os.Remove(p)
	link := filepath.Join(filepath.Dir(dir), "link")
	if err := os.Symlink(dir, link); err != nil {
		t.Fatal(err)
	}
	if _, err := readCustom(filepath.Join(link, "custom.cedar"), me); err == nil || !strings.Contains(err.Error(), "link: a symlink; it must be a directory") {
		t.Errorf("a symlinked dir: %v", err)
	}
	if _, err := readCustom(filepath.Join(real, "custom.cedar"), me); err == nil {
		t.Error("a file as the dir: no error") // ENOTDIR is not ENOENT
	}
	// a file over the limit is read one byte past it, so Load refuses it
	if err := os.WriteFile(p, bytes.Repeat([]byte("/"), MaxCustom+100), 0o644); err != nil {
		t.Fatal(err)
	}
	b, err := readCustom(p, me)
	if err != nil || len(b) != MaxCustom+1 {
		t.Fatalf("an oversize file: %d bytes, %v", len(b), err)
	}
	if _, err := Load(b); err == nil || !strings.Contains(err.Error(), "over the 32768-byte limit") {
		t.Fatalf("an oversize file loads: %v", err)
	}
	if _, err := ReadCustom(p); os.Getuid() != 0 && (err == nil || !strings.Contains(err.Error(), "not owned by root")) {
		t.Fatalf("ReadCustom takes a file root doesn't own: %v", err)
	}
}

// LoadFile is ReadCustom and Load: none is Appendix D, a refused file's problems come back, and so does a file error.
func TestLoadFile(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("LoadFile needs root-owned files, and as root every temp file is")
	}
	s, err := LoadFile(filepath.Join(t.TempDir(), "none", "custom.cedar"))
	if err != nil || s.Digest() != defaultDigest {
		t.Fatalf("no file: %v, %v", s, err)
	}
	if _, err := LoadFile(filepath.Join(t.TempDir(), "custom.cedar")); err == nil || !strings.Contains(err.Error(), "not owned by root") {
		t.Fatalf("a dir root doesn't own: %v", err) // the temp dir is this process's
	}
}

// TestRustValidator: the reference validator, cedar-policy-cli 4.15.0 in strict mode with --deny-warnings, passes
// Appendix D against the generated schema and agrees with Load on each validation case, each checked with Appendix D
// as one file. CI's cedar job installs it and requires this test's PASS; the unit legs list its skip in
// hack/testdata/ci-skips.txt.
func TestRustValidator(t *testing.T) {
	bin, err := exec.LookPath("cedar")
	if err != nil {
		t.Skip("cedar (cedar-policy-cli 4.15.0) is not on PATH")
	}
	if v, err := exec.Command(bin, "--version").Output(); err != nil || strings.TrimSpace(string(v)) != "cedar-policy-cli 4.15.0" {
		t.Fatalf("%s --version: %q, %v; want cedar-policy-cli 4.15.0", bin, v, err)
	}
	dir := t.TempDir()
	schemaFile := filepath.Join(dir, ops.CedarFile)
	if err := os.WriteFile(schemaFile, ops.Generate(ops.Registry)[ops.CedarFile], 0o644); err != nil {
		t.Fatal(err)
	}
	validate := func(name string, policies []byte) (bool, string) {
		f := filepath.Join(dir, name+".cedar")
		if err := os.WriteFile(f, policies, 0o644); err != nil {
			t.Fatal(err)
		}
		out, err := exec.Command(bin, "validate", "--schema", schemaFile, "--schema-format", "cedar", "--policies", f,
			"--validation-mode", "strict", "--deny-warnings", "--error-format", "plain").CombinedOutput()
		var ee *exec.ExitError
		if err != nil && !errors.As(err, &ee) {
			t.Fatalf("%s: %v", bin, err)
		}
		return err == nil, string(out)
	}
	if ok, out := validate("app-d", appD); !ok {
		t.Fatalf("Appendix D fails the reference validator:\n%s", out)
	}
	for i, c := range validationCases {
		_, lerr := Load([]byte(c.src))
		ok, out := validate("case"+string(rune('a'+i)), append(append(bytes.Clone(appD), '\n'), c.src...))
		if ok != (lerr == nil) || ok != c.ok {
			t.Errorf("%s: the reference validator says ok=%v, Load %v, want ok=%v\n%s", c.name, ok, lerr, c.ok, out)
		}
	}
}
