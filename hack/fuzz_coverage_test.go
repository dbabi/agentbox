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

// m7Fuzz are the fuzz tests of milestone 7's 24 h gate (#745): each one that is new since m6-rc2, and each older one
// whose fuzzed input runs through a function or a table that changed since then.
var m7Fuzz = []string{
	"agentbox/cmd/agentbox FuzzPendingReply",
	"agentbox/hack/clifloor FuzzAdvisoryFloor",
	"agentbox/internal/applog FuzzAppLog",
	"agentbox/internal/approval FuzzParseP",
	"agentbox/internal/appspec FuzzContainerfile",
	"agentbox/internal/appspec FuzzManifest",
	"agentbox/internal/audit FuzzHandle",
	"agentbox/internal/broker FuzzAdmission",
	"agentbox/internal/broker FuzzReadBody",
	"agentbox/internal/budgets FuzzParse",
	"agentbox/internal/controlpaths FuzzFindRoots",
	"agentbox/internal/decide FuzzDecideReply",
	"agentbox/internal/devcontainer FuzzDevcontainer",
	"agentbox/internal/fw FuzzParseTable",
	"agentbox/internal/gate FuzzAppControl",
	"agentbox/internal/gate FuzzCall",
	"agentbox/internal/gate FuzzConnAdmission",
	"agentbox/internal/gate FuzzControl",
	"agentbox/internal/git FuzzWants",
	"agentbox/internal/image FuzzCheck",
	"agentbox/internal/image FuzzCheckOn",
	"agentbox/internal/image FuzzCheckParts",
	"agentbox/internal/image FuzzPlatform",
	"agentbox/internal/image FuzzReadFile",
	"agentbox/internal/image FuzzRef",
	"agentbox/internal/image/pull FuzzChallenge",
	"agentbox/internal/keys FuzzValidate",
	"agentbox/internal/mcp FuzzServe",
	"agentbox/internal/onfailure FuzzShow",
	"agentbox/internal/onfailure FuzzStruct",
	"agentbox/internal/ops FuzzBatchArgs",
	"agentbox/internal/ops FuzzCheckArgs",
	"agentbox/internal/ops FuzzCheckDenial",
	"agentbox/internal/ops FuzzDenialHeader",
	"agentbox/internal/ops FuzzDeny",
	"agentbox/internal/ops FuzzDenyRecord",
	"agentbox/internal/ops FuzzParseDenial",
	"agentbox/internal/ops FuzzQuoteReply",
	"agentbox/internal/ops FuzzStatusReply",
	"agentbox/internal/ops FuzzWitness",
	"agentbox/internal/policy FuzzLoad",
	"agentbox/internal/proxy/gocache FuzzSumdb",
	"agentbox/internal/proxy/gocache FuzzZip",
	"agentbox/internal/render FuzzRender",
	"agentbox/internal/rootd FuzzApproveLine",
	"agentbox/internal/rootd FuzzBuildP",
	"agentbox/internal/rootd FuzzPhoneCheck",
	"agentbox/internal/rootd FuzzRequest",
	"agentbox/internal/rootd FuzzRootdDeny",
	"agentbox/internal/rootd FuzzServeApps",
	"agentbox/internal/rootd FuzzUpdatePolicy",
	"agentbox/internal/rootd/attach FuzzFilter",
	"agentbox/internal/rootd/attach FuzzInPack",
	"agentbox/internal/rootd/gens FuzzDefaultRoute",
	"agentbox/internal/rootd/gens FuzzEndState",
	"agentbox/internal/rootd/gens FuzzInstallDevices",
	"agentbox/internal/rootd/gens FuzzParseSim",
	"agentbox/internal/rootd/gens FuzzRecordedDrivers",
	"agentbox/internal/rootd/gens FuzzServiceSnapshotName",
	"agentbox/internal/rootd/gens FuzzUnitExecs",
	"agentbox/internal/rootd/osfloor FuzzParseStatus",
	"agentbox/internal/rootd/osfloor/units FuzzUnitState",
	"agentbox/internal/rootd/osplan FuzzOrigin",
	"agentbox/internal/rootd/quota FuzzParseShow",
	"agentbox/internal/rootd/resolve FuzzAppLists",
	"agentbox/internal/rootd/resolve FuzzLoadLists",
	"agentbox/internal/rootd/witness FuzzLines",
	"agentbox/internal/secrets FuzzFind",
	"agentbox/internal/seed FuzzValidate",
	"agentbox/internal/taskrun FuzzCLIVersion",
	"agentbox/internal/wsfs FuzzWritePath",
}

// m8Fuzz are the fuzz tests of milestone 8's 24 h gate (#949): each one that is new since milestone 7, and each older one
// whose fuzzed input runs through a function or a table that changed since then.
var m8Fuzz = []string{
	"agentbox/cmd/agentbox FuzzPendingReply",
	"agentbox/internal/approval FuzzParseP",
	"agentbox/internal/audit FuzzExport",
	"agentbox/internal/audit FuzzHandle",
	"agentbox/internal/audit FuzzScanSegment",
	"agentbox/internal/budgets FuzzParse",
	"agentbox/internal/bus FuzzBusObject",
	"agentbox/internal/controlpaths FuzzFindRoots",
	"agentbox/internal/depcheck FuzzGoSum",
	"agentbox/internal/depcheck FuzzLockfile",
	"agentbox/internal/depcheck FuzzRecord",
	"agentbox/internal/depreport FuzzReport",
	"agentbox/internal/dial FuzzParseReply",
	"agentbox/internal/escape FuzzEscape",
	"agentbox/internal/gate FuzzAppControl",
	"agentbox/internal/gate FuzzCall",
	"agentbox/internal/gate FuzzConnAdmission",
	"agentbox/internal/gate FuzzControl",
	"agentbox/internal/gate FuzzSmallGrammars",
	"agentbox/internal/git FuzzWants",
	"agentbox/internal/gitdir FuzzGitDir",
	"agentbox/internal/mcp FuzzServe",
	"agentbox/internal/ops FuzzBatchArgs",
	"agentbox/internal/ops FuzzCheckArgs",
	"agentbox/internal/ops FuzzCheckDenial",
	"agentbox/internal/ops FuzzDenialHeader",
	"agentbox/internal/ops FuzzDeny",
	"agentbox/internal/ops FuzzDenyRecord",
	"agentbox/internal/ops FuzzParseDenial",
	"agentbox/internal/ops FuzzQuoteReply",
	"agentbox/internal/ops FuzzStatusReply",
	"agentbox/internal/ops FuzzWitness",
	"agentbox/internal/proxy/gocache FuzzSumdb",
	"agentbox/internal/proxy/gocache FuzzZip",
	"agentbox/internal/render FuzzRender",
	"agentbox/internal/rootd FuzzBuildP",
	"agentbox/internal/rootd FuzzRequest",
	"agentbox/internal/rootd FuzzRootdDeny",
	"agentbox/internal/rootd/osfloor FuzzParseStatus",
	"agentbox/internal/rootd/osfloor/units FuzzUnitState",
	"agentbox/internal/seed FuzzValidate",
}

// m9Fuzz are the fuzz tests of milestone 9's 24 h gate (#969): each one that is new since milestone 8, and each older one
// whose fuzzed input runs through a function or a table that changed since then.
var m9Fuzz = []string{
	"agentbox/cmd/agentbox FuzzPendingReply",
	"agentbox/internal/approval FuzzParseP",
	"agentbox/internal/audit FuzzHandle",
	"agentbox/internal/budgets FuzzParse",
	"agentbox/internal/canary FuzzScan",
	"agentbox/internal/depcheck FuzzLockfile",
	"agentbox/internal/depcheck FuzzTOML",
	"agentbox/internal/depreport FuzzReport",
	"agentbox/internal/gate FuzzAppControl",
	"agentbox/internal/gate FuzzCall",
	"agentbox/internal/gate FuzzControl",
	"agentbox/internal/mcp FuzzServe",
	"agentbox/internal/ops FuzzBatchArgs",
	"agentbox/internal/ops FuzzCheckArgs",
	"agentbox/internal/ops FuzzCheckDenial",
	"agentbox/internal/ops FuzzDenialHeader",
	"agentbox/internal/ops FuzzDeny",
	"agentbox/internal/ops FuzzDenyRecord",
	"agentbox/internal/ops FuzzParseDenial",
	"agentbox/internal/ops FuzzQuoteReply",
	"agentbox/internal/ops FuzzStatusReply",
	"agentbox/internal/ops FuzzWitness",
	"agentbox/internal/recovery FuzzDecrypt",
	"agentbox/internal/render FuzzRender",
	"agentbox/internal/rootd FuzzBuildP",
	"agentbox/internal/rootd FuzzRequest",
	"agentbox/internal/rootd FuzzRootdDeny",
	"agentbox/internal/seed FuzzValidate",
}

// fuzzListErrs says what is wrong with list, the fuzz tests of a milestone's 24 h gate, and filter, the regular
// expression that picks them for the gate's runs. all are the repo's fuzz tests, and old those that may stay off the list.
func fuzzListErrs(all, old, list []string, filter string) (errs []string) {
	re, err := regexp.CompilePOSIX(strings.TrimSpace(filter))
	if err != nil {
		return []string{err.Error()}
	}
	for _, l := range list {
		if !slices.Contains(all, l) {
			errs = append(errs, "no fuzz test "+l)
		}
	}
	for _, l := range all {
		on := slices.Contains(list, l)
		if !on && !slices.Contains(old, l) {
			errs = append(errs, "the list lacks "+l)
		}
		if re.MatchString(l) != on {
			errs = append(errs, fmt.Sprintf("the filter picks %s: %v, the list has it: %v", l, !on, on))
		}
	}
	return errs
}

// readList reads a file of testdata/: the lines of a list, or a filter.
func readList(t *testing.T, name string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(string(b))
}

// TestFuzzCoverage: each of milestone 6's fuzz tests stays, under its name and in its package, so the nightly and the
// 24 h gate fuzz it. hack/testdata/fuzz-m6.ere, the filter of the gate's runs, selects exactly those tests. FuzzRequest
// in internal/rootd keeps rootd.sock in its sockets and the shapes of its task ops in its seeds (#361).
func TestFuzzCoverage(t *testing.T) {
	all, _ := fuzzTargets(t)
	for _, e := range fuzzListErrs(all, all, m6Fuzz, readList(t, "fuzz-m6.ere")) {
		t.Errorf("m6Fuzz and fuzz-m6.ere: %s", e)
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
	for _, s := range []string{`"cedar":`, `"taintEpochs":{`, `"itemsCedar":[`, `"membersCedar":[`, `"name":"ask.quote"`, `"name":"ask.batch"`, `"name":"ask.status"`,
		`"name":"bus.agents.list"`, `"name":"bus.task.send"`, `"price":{`} {
		if !strings.Contains(string(body[1]), s) {
			t.Errorf("internal/rootd's FuzzRequest has no seed with %s", s)
		}
	}
}

// TestFuzzCoverageM7: each of milestone 7's fuzz tests stays, and hack/testdata/fuzz-m7.ere, the filter of its 24 h
// gate's runs, selects exactly m7Fuzz (#745).
func TestFuzzCoverageM7(t *testing.T) {
	all, _ := fuzzTargets(t)
	for _, e := range fuzzListErrs(all, all, m7Fuzz, readList(t, "fuzz-m7.ere")) {
		t.Errorf("m7Fuzz and fuzz-m7.ere: %s", e)
	}
}

// TestFuzzCoverageM8: the same for milestone 8's (#949). A new fuzz test is TestFuzzCoverageM9's to ask for (#969).
func TestFuzzCoverageM8(t *testing.T) {
	all, _ := fuzzTargets(t)
	for _, e := range fuzzListErrs(all, all, m8Fuzz, readList(t, "fuzz-m8.ere")) {
		t.Errorf("m8Fuzz and fuzz-m8.ere: %s", e)
	}
}

// TestFuzzCoverageM9: milestone 9's 24 h gate fuzzes each fuzz test that milestone 8 did not have: hack/testdata/
// fuzz-m6-rc2.txt names the tests of the tag m6-rc2, and m7Fuzz and m8Fuzz those that milestones 7 and 8 added. A new one
// fails here until m9Fuzz has it and hack/testdata/fuzz-m9.ere, the filter of the gate's runs, selects it. The filter selects
// exactly m9Fuzz. No test sees that the code an older one fuzzes changed: the pull request that changes it adds that test to
// both lists (docs/wiki/Testing-and-Gates.md, #745, #969).
func TestFuzzCoverageM9(t *testing.T) {
	all, _ := fuzzTargets(t)
	old := strings.Split(readList(t, "fuzz-m6-rc2.txt"), "\n")
	if len(old) != 85 {
		t.Errorf("fuzz-m6-rc2.txt has %d tests, and m6-rc2 has 85", len(old))
	}
	old = append(append(old, m7Fuzz...), m8Fuzz...)
	filter := readList(t, "fuzz-m9.ere")
	for _, e := range fuzzListErrs(all, old, m9Fuzz, filter) {
		t.Errorf("m9Fuzz and fuzz-m9.ere: %s", e)
	}
	const dummy = "agentbox/internal/x FuzzNewParser" // on no milestone's list
	if got := fuzzListErrs(append(slices.Clone(all), dummy), old, m9Fuzz, filter); !slices.Equal(got, []string{"the list lacks " + dummy}) {
		t.Errorf("a new fuzz test that is on no list: %q", got)
	}
	// a test that is new since the old list, FuzzNewParser, must be in the list and in the filter
	old, all = []string{"x/a FuzzOld"}, []string{"x/a FuzzOld", "x/b FuzzNewParser"}
	lacks, off, on := "the list lacks x/b FuzzNewParser", "the filter picks x/b FuzzNewParser: false, the list has it: true",
		"the filter picks x/b FuzzNewParser: true, the list has it: false"
	for _, c := range []struct {
		list   []string
		filter string
		want   []string
	}{
		{nil, "^$", []string{lacks}},
		{[]string{"x/b FuzzNewParser"}, "^$", []string{off}},
		{nil, "^x/b FuzzNewParser$", []string{lacks, on}},
		{[]string{"x/b FuzzNewParser"}, "^x/b FuzzNewParser$", nil},
		{[]string{"x/b FuzzGone", "x/b FuzzNewParser"}, "^x/b FuzzNewParser$", []string{"no fuzz test x/b FuzzGone"}},
	} {
		if got := fuzzListErrs(all, old, c.list, c.filter); !slices.Equal(got, c.want) {
			t.Errorf("list %q, filter %q: %q, want %q", c.list, c.filter, got, c.want)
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
	// the corpus key: the nightly's is fuzz-<pkg>-<target>-; the ref input's begins with that ref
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
