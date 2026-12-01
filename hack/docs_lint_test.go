package hack

import (
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"testing"
)

// runDocsLint runs docs-lint.sh under dash on the given files and returns its findings, one "file:line: rule" each.
func runDocsLint(t *testing.T, files ...string) []string {
	t.Helper()
	dash, err := exec.LookPath("dash")
	if err != nil {
		t.Skip("dash not installed")
	}
	out, err := exec.Command(dash, append([]string{"docs-lint.sh"}, files...)...).Output()
	if _, ok := err.(*exec.ExitError); err != nil && !ok {
		t.Fatal(err)
	}
	if (err == nil) != (len(out) == 0) {
		t.Fatalf("exit status %v does not match the findings:\n%s", err, out)
	}
	lines := strings.Split(strings.TrimSpace(string(out)), "\n")
	if lines[0] == "" {
		return nil
	}
	return lines
}

// TestDocsLintRules: each rule fires on its bad line, and only there. Evidence in a fenced code block or in
// Testing-and-Gates.md passes.
func TestDocsLintRules(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "exists.md"), nil, 0o644)
	bad := []struct{ rule, line string }{
		{"plan-version", "This follows design v5.3."},
		{"staffing", "Two engineers build it."},
		{"schedule", "The 16-week plan ends in March."},
		{"phase-weeks", "The rows are phases, not weeks."},
		{"proposal-letter", "Proposal B adds a cache."},
		{"planning-record", "See LEDGER.md for the reason."},
		{"finding-id", "This fixes finding-12."},
		{"plan-section", "As in plan §4.2."},
		{"author-path", "Run it from /" + "Users/someone/src."},
		{"private-key", "-----BEGIN " + "OPENSSH PRIVATE KEY-----"},
		{"commit-evidence", "The gate passed at `fb89de4`."},
		{"suite-id", "The w3-firewall suite runs it."},
		{"gate-count", "All 54 checks passed."},
		{"broken-link", "Read [the guide](missing.md)."},
	}
	good := []string{
		"# A page",
		"Read [the guide](exists.md#a-heading), [the site](https://example.com) and [the top](#a-page).",
		"<img src=\"exists.md\" alt=\"\">",
		"Install Ubuntu Server 26.04.1 with agentbox v0.0.1. The taint ledger keeps every row.",
		"```sh",
		"git show fb89de4 # at `fb89de4`, the w3-firewall suite: 54 checks passed",
		"[nothing](missing-in-code.md)",
		"```",
		"[ref]: exists.md",
	}
	var text []string
	var want []string
	for i, b := range bad {
		text = append(text, b.line)
		f := filepath.Join(dir, "page.md") + ":" + strconv.Itoa(i+1) + ": " + b.rule
		if b.rule == "broken-link" {
			f += " missing.md"
		}
		want = append(want, f)
	}
	text = append(text, good...)
	page := filepath.Join(dir, "page.md")
	os.WriteFile(page, []byte(strings.Join(text, "\n")+"\n"), 0o644)
	got := runDocsLint(t, page)
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Errorf("findings:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}

	tg := filepath.Join(dir, "Testing-and-Gates.md")
	os.WriteFile(tg, []byte("| `w3-firewall` | Passed: 54 checks passed | at `fb89de4` |\n"), 0o644)
	if got := runDocsLint(t, tg); got != nil {
		t.Errorf("evidence in Testing-and-Gates.md must pass: %q", got)
	}
}

// TestDocsLintFirstReadme: the first public README is the reference. Only its schedule lines break the standard.
func TestDocsLintFirstReadme(t *testing.T) {
	f := filepath.Join("testdata", "docs-lint", "readme-first.md")
	var got []string
	for _, l := range runDocsLint(t, f) {
		if !strings.Contains(l, ": broken-link ") { // its links point at files that have moved since
			got = append(got, l)
		}
	}
	sort.Strings(got)
	want := []string{f + ":23: schedule", f + ":265: schedule", f + ":267: schedule"}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Errorf("findings:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

// TestDocsLintUnreadable: a page the lint can't read is a finding, not a pass. A missing file, a directory and a file
// with mode 000 each print one line and exit 1, whether named as an argument or found under docs/design.
func TestDocsLintUnreadable(t *testing.T) {
	dir := t.TempDir()
	os.Mkdir(filepath.Join(dir, "dir.md"), 0o755)
	os.WriteFile(filepath.Join(dir, "mode000.md"), nil, 0)
	for _, name := range []string{"missing.md", "dir.md", "mode000.md"} {
		if name == "mode000.md" && os.Geteuid() == 0 {
			continue // root reads it
		}
		f := filepath.Join(dir, name)
		if got := runDocsLint(t, f); strings.Join(got, "\n") != f+": missing or unreadable" {
			t.Errorf("%s: findings %q, want one missing-or-unreadable line", name, got)
		}
	}

	// with no arguments: the pages STYLE.md covers are there, and one design page is a directory
	src, err := os.ReadFile("docs-lint.sh")
	if err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	for _, f := range []string{"README.md", "SECURITY.md", "docs/THREAT-MODEL.md", "docs/wiki/Home.md", "mascot/README.md", "docs/design/PLAN.md"} {
		os.MkdirAll(filepath.Join(root, filepath.Dir(f)), 0o755)
		os.WriteFile(filepath.Join(root, f), nil, 0o644)
	}
	os.Mkdir(filepath.Join(root, "docs/design/x.md"), 0o755)
	os.Mkdir(filepath.Join(root, "hack"), 0o755)
	os.WriteFile(filepath.Join(root, "hack/docs-lint.sh"), src, 0o755)
	dash, _ := exec.LookPath("dash") // runDocsLint skipped the test if it is missing
	out, err := exec.Command(dash, filepath.Join(root, "hack/docs-lint.sh")).Output()
	if want := "docs/design/x.md: missing or unreadable\n"; err == nil || string(out) != want {
		t.Errorf("no arguments: %v, findings %q; want exit 1 and %q", err, out, want)
	}
}

// TestDocsLintTestCount: a page's "<n> top-level tests and <m> fuzz tests" must be what go test finds in the code, so
// the count in Testing and Gates can't go stale (#214). Functions in files that aren't _test.go, in testdata, vendor,
// dot and underscore dirs, TestMain, a lowercase letter after Test and methods don't count; an unnamed parameter and
// a bare Test do. A count in a code block is not a claim.
func TestDocsLintTestCount(t *testing.T) {
	dash, err := exec.LookPath("dash")
	if err != nil {
		t.Skip("dash not installed")
	}
	src, err := os.ReadFile("docs-lint.sh")
	if err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	for f, b := range map[string]string{
		"hack/docs-lint.sh": string(src),
		"a/a_test.go": "package a\n\nfunc TestOne(t *testing.T) {}\nfunc Test_two(t *testing.T) {}\nfunc Test(t *testing.T) {}\n" +
			"func TestUnnamed(*testing.T) {}\nfunc TestMain(m *testing.M) {}\nfunc Testlower(t *testing.T) {}\n" +
			"func (s *suite) TestMethod(t *testing.T) {}\nfunc FuzzOne(f *testing.F) {}\n",
		"a/b/b_test.go":        "package b\n\nfunc TestThree(tt *testing.T) {}\nfunc FuzzTwo(f *testing.F) {}\n",
		"a/c.go":               "package a\n\nfunc TestNotInATestFile(t *testing.T) {}\n",
		"a/testdata/x_test.go": "func TestInTestdata(t *testing.T) {}\n",
		"a/.hidden/x_test.go":  "func TestInDotDir(t *testing.T) {}\n",
		"a/_skip/x_test.go":    "func TestInUnderscoreDir(t *testing.T) {}\n",
		"a/.x_test.go":         "func TestInDotFile(t *testing.T) {}\n",
		"vendor/v/x_test.go":   "func TestVendored(t *testing.T) {}\n",
		"README.md":            "",
		"SECURITY.md":          "",
		"docs/THREAT-MODEL.md": "",
		"mascot/README.md":     "",
		"docs/design/PLAN.md":  "",
		"docs/wiki/Home.md":    "",
	} {
		os.MkdirAll(filepath.Join(root, filepath.Dir(f)), 0o755)
		if err := os.WriteFile(filepath.Join(root, f), []byte(b), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	page := "docs/wiki/Testing-and-Gates.md"
	for _, c := range []struct{ line, want string }{
		{"There are 5 top-level tests and 2 fuzz tests.", ""},
		{"There are 435 top-level tests and 2 fuzz tests.", page + ":3: test-count (the code has 5 top-level tests and 2 fuzz tests)"},
		{"At the time of writing there are 5 top-level tests and 63 fuzz tests.", page + ":3: test-count (the code has 5 top-level tests and 2 fuzz tests)"},
		{"```\nThere are 9 top-level tests and 9 fuzz tests.\n```", ""},
	} {
		os.WriteFile(filepath.Join(root, page), []byte("# Testing\n\n"+c.line+"\n"), 0o644)
		out, err := exec.Command(dash, filepath.Join(root, "hack/docs-lint.sh")).Output()
		if got := strings.TrimSpace(string(out)); got != c.want || (err == nil) != (c.want == "") {
			t.Errorf("%q: %v, findings %q; want %q", c.line, err, got, c.want)
		}
	}

	// named as an argument and run from elsewhere, the page is still checked against the script's own tree
	os.WriteFile(filepath.Join(root, page), []byte("# Testing\n\nThere are 4 top-level tests and 2 fuzz tests.\n"), 0o644)
	cmd := exec.Command(dash, filepath.Join(root, "hack/docs-lint.sh"), filepath.Join(root, page))
	cmd.Dir = t.TempDir()
	out, err := cmd.Output()
	if want := filepath.Join(root, page) + ":3: test-count (the code has 5 top-level tests and 2 fuzz tests)"; err == nil || strings.TrimSpace(string(out)) != want {
		t.Errorf("as an argument from another dir: %v, findings %q; want %q", err, out, want)
	}
}

// TestDocsLintUnitRows: on a page with a "## Unit tests" section, every package that go test finds a test in has a row
// in the first column of its table, so a new package can't go unlisted in Testing and Gates (#456). testdata, vendor,
// dot and underscore dirs don't count, and neither does a name outside that column, in a code block or outside the
// section. A page with no such section is not checked.
func TestDocsLintUnitRows(t *testing.T) {
	dash, err := exec.LookPath("dash")
	if err != nil {
		t.Skip("dash not installed")
	}
	src, err := os.ReadFile("docs-lint.sh")
	if err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	for f, b := range map[string]string{
		"hack/docs-lint.sh":    string(src),
		"a/a_test.go":          "package a\n",
		"a/b/b_test.go":        "package b\n",
		"c/c.go":               "package c\n",
		"a/testdata/x_test.go": "package x\n",
		"a/.hidden/x_test.go":  "package x\n",
		"a/_skip/x_test.go":    "package x\n",
		"vendor/v/x_test.go":   "package v\n",
	} {
		os.MkdirAll(filepath.Join(root, filepath.Dir(f)), 0o755)
		if err := os.WriteFile(filepath.Join(root, f), []byte(b), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	page := filepath.Join(root, "docs/wiki/Testing-and-Gates.md")
	os.MkdirAll(filepath.Dir(page), 0o755)
	head := "# Testing\n\n## Unit tests\n\n| Package | Its tests check |\n|---|---|\n"
	for _, c := range []struct{ text, want string }{
		{head + "| `a`, `a/b` | both |\n", ""},
		{head + "| `a` | one |\n", page + ": unit-row a/b"},
		{head + "| `a` | names `a/b` in the second column |\n", page + ": unit-row a/b"},
		{head + "| `a` | one |\n```\n| `a/b` | in a code block |\n```\n", page + ": unit-row a/b"},
		{head + "| `a` | one |\n\n## Fuzz tests\n\n| `a/b` | another table |\n", page + ": unit-row a/b"},
		{"# Testing\n\n| `a`, `a/b` | before the section |\n\n## Unit tests\n", page + ": unit-row a\n" + page + ": unit-row a/b"},
		{"# Testing\n\nNo unit test section.\n", ""},
	} {
		os.WriteFile(page, []byte(c.text), 0o644)
		out, err := exec.Command(dash, filepath.Join(root, "hack/docs-lint.sh"), page).Output()
		if got := strings.TrimSpace(string(out)); got != c.want || (err == nil) != (c.want == "") {
			t.Errorf("%q: %v, findings %q; want %q", c.text, err, got, c.want)
		}
	}
}

// TestDocsLintRepo: the docs in this checkout pass.
func TestDocsLintRepo(t *testing.T) {
	if got := runDocsLint(t); got != nil {
		t.Errorf("hack/docs-lint.sh fails on the repo docs:\n%s", strings.Join(got, "\n"))
	}
}
