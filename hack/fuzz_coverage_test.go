package hack

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// m6Fuzz are milestone 6's parsers' fuzz tests (#361): P's JSON and its canonical form, the signatures and passkeys,
// the policies, the approve and phone paths, the renderer and its escaper, the laptop's replies and heads, the audit
// export, the MCP server and budgets.toml.
var m6Fuzz = []string{
	"agentbox/cmd/agentbox FuzzHeads",
	"agentbox/cmd/agentbox FuzzPendingReply",
	"agentbox/internal/approval FuzzParseP",
	"agentbox/internal/approvald FuzzRequest",
	"agentbox/internal/audit FuzzExport",
	"agentbox/internal/budgets FuzzParse",
	"agentbox/internal/escape FuzzEscape",
	"agentbox/internal/jcs FuzzCanonical",
	"agentbox/internal/mcp FuzzServe",
	"agentbox/internal/policy FuzzLoad",
	"agentbox/internal/render FuzzRender",
	"agentbox/internal/rootd FuzzApproveLine",
	"agentbox/internal/rootd FuzzBuildP",
	"agentbox/internal/rootd FuzzPhoneCheck",
	"agentbox/internal/rootd FuzzRequest",
	"agentbox/internal/sshsig FuzzVerify",
	"agentbox/internal/webauthn FuzzAssertion",
	"agentbox/internal/webauthn FuzzRegistration",
}

// TestFuzzCoverage: each of milestone 6's fuzz tests stays, under its name and in its package, so the nightly and the
// 24 h gate fuzz it. hack/testdata/fuzz-m6.ere, the filter of the gate's runs, selects exactly those tests. FuzzRequest
// in internal/rootd keeps rootd.sock in its sockets and the shapes of its task ops in its seeds (#361).
func TestFuzzCoverage(t *testing.T) {
	all, _ := fuzzTargets(t)
	for _, w := range m6Fuzz {
		if !slices.Contains(all, w) {
			t.Errorf("no fuzz test %s", w)
		}
	}
	b, err := os.ReadFile("testdata/fuzz-m6.ere")
	if err != nil {
		t.Fatal(err)
	}
	re, err := regexp.CompilePOSIX(strings.TrimSpace(string(b)))
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, l := range all {
		if re.MatchString(l) {
			got = append(got, l)
		}
	}
	slices.Sort(got)
	if !slices.Equal(got, m6Fuzz) {
		t.Errorf("fuzz-m6.ere selects %q, want %q", got, m6Fuzz)
	}
	src, err := os.ReadFile("../internal/rootd/fuzz_test.go")
	if err != nil {
		t.Fatal(err)
	}
	body := regexp.MustCompile(`(?s)\nfunc FuzzRequest\(f \*testing\.F\) \{\n(.*?)\n\}\n`).FindSubmatch(src)
	if body == nil {
		t.Fatal("internal/rootd has no FuzzRequest")
	}
	if !regexp.MustCompile(`socks := \[\]string\{[^}\n]*\bsockGate\b`).Match(body[1]) {
		t.Error("internal/rootd's FuzzRequest sends no line to rootd.sock (sockGate)")
	}
	for _, s := range []string{`"cedar":`, `"taintEpochs":{`, `"itemsCedar":[`, `"membersCedar":[`, `"name":"ask.quote"`, `"name":"ask.batch"`, `"name":"ask.status"`} {
		if !strings.Contains(string(body[1]), s) {
			t.Errorf("internal/rootd's FuzzRequest has no seed with %s", s)
		}
	}
}

// TestFuzzWorkflowFilter: a manual fuzz run's filter input runs only the tests whose "<package> <target>" line matches
// it, as hack/fuzz-all.sh's FUZZ_FILTER does, and one that matches none fails the run. The inputs reach the steps only
// through env, never inside a script. A run of another ref keeps its corpus under its own cache key (#361).
func TestFuzzWorkflowFilter(t *testing.T) {
	bash, err := exec.LookPath("bash")
	if err != nil {
		t.Skip("bash not installed")
	}
	if _, err := exec.LookPath("jq"); err != nil {
		t.Skip("jq not installed")
	}
	y, err := os.ReadFile("../.github/workflows/fuzz.yml")
	if err != nil {
		t.Fatal(err)
	}
	step := func(id string) string {
		m := regexp.MustCompile(`(?m)^      - id: ` + id + `\n(?:        .*\n)*?        run: \|.*\n((?:          .*\n)+)`).FindSubmatch(y)
		if m == nil {
			t.Fatalf("fuzz.yml has no %s step", id)
		}
		return regexp.MustCompile(`(?m)^ {10}`).ReplaceAllString(string(m[1]), "")
	}
	if !regexp.MustCompile(`(?m)^      - id: list\n        env:\n          FUZZ_FILTER: \$\{\{ inputs\.filter \}\}\n`).Match(y) {
		t.Error("the list step does not take FUZZ_FILTER from the filter input")
	}
	// run runs a step's script as GitHub does (bash -e) in dir, with env; it returns the step's output
	run := func(script, dir string, env ...string) (string, error) {
		cmd := exec.Command(bash, "-e", "-c", script)
		cmd.Dir = dir
		cmd.Env = append(append(os.Environ(), "RUNNER_TEMP="+dir, "GITHUB_OUTPUT="+filepath.Join(dir, "out")), env...)
		b, err := cmd.CombinedOutput()
		out, _ := os.ReadFile(filepath.Join(dir, "out"))
		if err != nil {
			return string(out), fmt.Errorf("%v: %s", err, b)
		}
		return string(out), nil
	}
	list := step("list")
	lists := func(filter string) (string, error) {
		dir := t.TempDir()
		os.MkdirAll(filepath.Join(dir, "hack"), 0o755)
		os.WriteFile(filepath.Join(dir, "hack", "fuzz-all.sh"), []byte("#!/bin/sh\n[ \"$1\" = -l ] && exec cat list\n"), 0o755)
		os.WriteFile(filepath.Join(dir, "list"), []byte("agentbox/x/a FuzzA\nagentbox/x/b FuzzB\nagentbox/y FuzzA\n"), 0o644)
		return run(list, dir, "FUZZ_FILTER="+filter)
	}
	for filter, want := range map[string]string{
		"":                        `"target":"FuzzA".*"target":"FuzzB".*"target":"FuzzA"`,
		"^agentbox/x/":            `^matrix=\[\{"pkg":"agentbox/x/a",.*\},\{"pkg":"agentbox/x/b",.*\}\]\n$`,
		"^agentbox/(y|x/b) FuzzA": `^matrix=\[\{"pkg":"agentbox/y","target":"FuzzA",[^]]*\}\]\n$`,
	} {
		if out, err := lists(filter); err != nil || !regexp.MustCompile(want).MatchString(out) {
			t.Errorf("filter %q: %v\n%s", filter, err, out)
		}
	}
	if out, err := lists("^agentbox/z "); err == nil || !strings.Contains(err.Error(), "fuzz: no target matches the filter ^agentbox/z ") {
		t.Errorf("a filter that matches no target: %v\n%s", err, out)
	}
	// the corpus key: FUZZ_REF's is the nightly's, fuzz-<pkg>-<target>-; another ref's begins with that ref
	corpus := step("corpus")
	for ref, want := range map[string]string{"": "key=fuzz-agentbox/x/a-FuzzA-\n", "m6-rc1": "key=fuzz-m6-rc1-agentbox/x/a-FuzzA-\n"} {
		dir := t.TempDir()
		out, err := run("go() { echo /cache; }\n"+corpus, dir, "PKG=agentbox/x/a", "TARGET=FuzzA", "REF="+ref)
		if err != nil || out != "dir=/cache/fuzz/agentbox/x/a/FuzzA\n"+want {
			t.Errorf("ref %q: the corpus step's output %q, %v", ref, out, err)
		}
	}
	// no script names an input: a run's text is its own, and an input in it could run code (passed only through env).
	// A script is a run key's line and the lines indented deeper than the key after it.
	lines := strings.Split(string(y), "\n")
	for i, l := range lines {
		m := regexp.MustCompile(`^( *(?:- )?)run: `).FindStringSubmatch(l)
		if m == nil {
			continue
		}
		s := l
		for _, c := range lines[i+1:] {
			if len(c)-len(strings.TrimLeft(c, " ")) <= len(m[1]) && strings.TrimSpace(c) != "" {
				break
			}
			s += "\n" + c
		}
		if strings.Contains(s, "inputs.") {
			t.Errorf("a script names an input:\n%s", s)
		}
	}
	for _, in := range []string{"filter", "ref", "minutes"} {
		if !strings.Contains(string(y), "${{ inputs."+in) {
			t.Errorf("fuzz.yml does not use the %s input", in)
		}
	}
}
