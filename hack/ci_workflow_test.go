package hack

import (
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"agentbox/internal/ops"
)

// TestCISkipGate: ci.yml's skip gate (hack/ciskips) reads a go test run that ran every test, not one that replays
// cached results: a cached pass or skip from before a tool left the runner would hide that the tool is gone (#212).
// The step runs in bash, whose -o pipefail fails it when go test fails.
//
// The unit job has two legs on each runner: the plain tests, and every test under the race detector (#852). GitHub skips
// a step whose leg does not exist, and the job would pass without that step's tests. So each step that runs go test
// names its leg here. The race step has its own time limit: go test's is 10 minutes a package, and internal/rootd comes
// near it. Only a new push to the same pull request cancels these jobs: with a group that pushes to main shared, a run
// would lose them, and its BIOS gates, which wait for them.
func TestCISkipGate(t *testing.T) {
	y, err := os.ReadFile("../.github/workflows/ci.yml")
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, step := range regexp.MustCompile(`(?m)^      - .*\n(?:        .*\n)*`).FindAllString(string(y), -1) {
		cmd, _, ok := strings.Cut(step, "| go run ./hack/ciskips ")
		if !ok {
			continue
		}
		n++
		i := strings.LastIndex(cmd, "go test ")
		if i < 0 || !strings.Contains(cmd[i:], " -count=1 ") || !strings.Contains(cmd[i:], " -json ") {
			t.Errorf("the skip gate reads go test without -count=1 and -json:\n%s", step)
		}
		if !regexp.MustCompile(`(?m)^        shell: bash( |$)`).MatchString(step) {
			t.Errorf("the skip gate's step does not run in bash, so a failing go test passes it:\n%s", step)
		}
	}
	if n == 0 {
		t.Fatal("no ci.yml step pipes go test into hack/ciskips")
	}
	if !strings.Contains(string(y), "\n    concurrency:\n      group: unit-${{ matrix.os }}-${{ matrix.tests }}-${{ github.event.pull_request.number || github.run_id }}\n      cancel-in-progress: true\n") {
		t.Error("the unit job's concurrency group is not one for each leg of a pull request and one for each leg of any other run")
	}

	unit := regexp.MustCompile(`(?m)^  unit:\n(?:(?:    .*)?\n)*`).FindString(string(y))
	if !strings.Contains(unit, "\n      matrix: {os: [ubuntu-26.04, ubuntu-26.04-arm], tests: [plain, race]}\n") {
		t.Fatalf("the unit job does not run a plain and a race leg on each runner:\n%s", unit)
	}
	legs := map[string]int{}
	for _, step := range regexp.MustCompile(`(?m)^      - .*\n(?:        .*\n)*`).FindAllString(unit, -1) {
		if !strings.Contains(step, "go test -") {
			continue
		}
		leg := "plain"
		if strings.Contains(step, "\n        run: go test -race -gcflags=modernc.org/sqlite/lib=-race=false -count=1 -timeout 20m ./internal/rootd ./...\n") {
			leg = "race"
		}
		legs[leg]++
		if !strings.Contains(step, "\n        if: matrix.tests == '"+leg+"'\n") {
			t.Errorf("the step does not run in the %s leg:\n%s", leg, step)
		}
	}
	if legs["plain"] < 4 || legs["race"] != 1 {
		t.Errorf("the unit job has %d plain go test steps and %d race steps, want at least 4 and 1", legs["plain"], legs["race"])
	}
}

// TestAllPackagesTimeout: go test stops a package after 10 minutes, and internal/rootd comes near that on a slow runner
// (#1025). So each line of ci.yml and release.yml that tests every package gives it more.
func TestAllPackagesTimeout(t *testing.T) {
	for name, want := range map[string]int{"ci.yml": 2, "release.yml": 1} {
		y, err := os.ReadFile("../.github/workflows/" + name)
		if err != nil {
			t.Fatal(err)
		}
		n := 0
		for _, cmd := range regexp.MustCompile(`(?m)^ *(?:- )?run: .*\bgo test .* \./\.\.\..*$`).FindAllString(string(y), -1) {
			n++
			if !strings.Contains(cmd[strings.LastIndex(cmd, "go test "):], " -timeout 20m ") {
				t.Errorf("%s tests every package with go test's own limit of 10 minutes:\n%s", name, cmd)
			}
		}
		if n != want {
			t.Errorf("%s has %d lines that test every package, want %d", name, n, want)
		}
	}
}

// TestRaceLeavesOutSQLite: the race run compiles modernc.org/sqlite/lib without the race detector (#937). That is sound
// only while the package shares no code with others. A package that uses sync.Map compiles a copy of its functions, and
// the linker keeps one copy for the whole program. If that is one without the detector, the detector no longer sees the
// map's locks, and it reports races that aren't there. modernc.org/sqlite and libc have such copies, so they stay in.
// Comparisons of structs and arrays (type:.eq.) are shared too, and hold no lock.
func TestRaceLeavesOutSQLite(t *testing.T) {
	const pkg = "modernc.org/sqlite/lib"
	a, err := exec.Command("go", "list", "-export", "-f", "{{.Export}}", pkg).Output()
	if err != nil {
		t.Fatal(err)
	}
	nm, err := exec.Command("go", "tool", "nm", strings.TrimSpace(string(a))).Output()
	if err != nil {
		t.Fatal(err)
	}
	own := 0
	for _, m := range regexp.MustCompile(`(?m)^ *[0-9a-f]* [Tt] (.*)$`).FindAllStringSubmatch(string(nm), -1) {
		if strings.HasPrefix(m[1], pkg+".") {
			own++
		} else if !strings.HasPrefix(m[1], "type:.eq.") {
			t.Errorf("%s has a copy of %.200s, so the race run can't leave it out", pkg, m[1])
		}
	}
	if own < 1000 {
		t.Errorf("%s has %d functions of its own: go tool nm's output changed", pkg, own)
	}
}

// TestCodesGolden runs ci.yml's codes.golden step as GitHub does (bash -e) in a shallow clone, as actions/checkout
// leaves it. Codes are append-only, and an admin can push to main past the pull request rule (#212). So the step runs
// on a pull request, against its base branch, and on a push, against the commit before it. It skips only a push that
// made the branch, which has no commit before it, and it fails when there is no base or it cannot fetch the base.
// Each line holds a code, its next, and its whats with their nexts. The step passes only if each line of the base
// begins the same line here, field by field, which is the check opsgen runs (ops.AppendOnly, #221 R167).
func TestCodesGolden(t *testing.T) {
	bash, err := exec.LookPath("bash")
	if err != nil {
		t.Skip("bash not installed")
	}
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed")
	}
	y, err := os.ReadFile("../.github/workflows/ci.yml")
	if err != nil {
		t.Fatal(err)
	}
	m := regexp.MustCompile(`(?m)^      - name: codes\.golden.*\n((?:        .*\n)+)`).FindStringSubmatch(string(y))
	if m == nil {
		t.Fatal("ci.yml has no codes.golden step")
	}
	for _, want := range []string{
		"        if: github.event_name == 'pull_request' || github.event_name == 'push'\n",
		`        env: {BASE: "${{ github.event_name == 'push' && github.event.before || github.base_ref }}"}` + "\n",
	} {
		if !strings.Contains(m[1], want) {
			t.Errorf("the codes.golden step lacks %s", strings.TrimSpace(want))
		}
	}
	_, script, ok := strings.Cut(m[1], "        run: |\n")
	if !ok {
		t.Fatal("the codes.golden step has no run: | block")
	}
	script = regexp.MustCompile(`(?m)^ {10}`).ReplaceAllString(script, "")

	env := append(os.Environ(), "GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_NOSYSTEM=1",
		"GIT_AUTHOR_NAME=t", "GIT_AUTHOR_EMAIL=t@example.com", "GIT_COMMITTER_NAME=t", "GIT_COMMITTER_EMAIL=t@example.com")
	git := func(dir string, args ...string) string {
		c := exec.Command("git", args...)
		c.Dir, c.Env = dir, env
		out, err := c.CombinedOutput()
		if err != nil {
			t.Fatalf("git %s: %v\n%s", strings.Join(args, " "), err, out)
		}
		return strings.TrimSpace(string(out))
	}
	dir := t.TempDir()
	src, origin, work := filepath.Join(dir, "src"), filepath.Join(dir, "origin.git"), filepath.Join(dir, "work")
	git(dir, "init", "-q", "-b", "main", src)
	if err := os.MkdirAll(filepath.Join(src, "gen"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(src, "gen", "codes.golden"), []byte("A\nB\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	git(src, "add", ".")
	git(src, "commit", "-qm", "before") // a list from before the lines held nexts and whats
	before := git(src, "rev-parse", "HEAD")
	const tip = "A fix\nB stop x:fix\n"
	if err := os.WriteFile(filepath.Join(src, "gen", "codes.golden"), []byte(tip), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(src, "x"), nil, 0o644); err != nil {
		t.Fatal(err)
	}
	git(src, "add", ".")
	git(src, "commit", "-qm", "pushed") // so the commit before the push is no branch's tip
	bases := map[string]string{before: "A\nB\n", "main": tip}
	git(dir, "clone", "-q", "--bare", src, origin)
	git(origin, "config", "uploadpack.allowReachableSHA1InWant", "true") // as GitHub: a fetch by commit id
	git(dir, "clone", "-q", "--depth=1", "file://"+origin, work)         // the pushed commit only
	for _, c := range []struct {
		name, base, golden string
		ok                 bool
	}{
		{"a push that appends", before, "A\nB\nC\n", true},
		{"a push that adds nexts and whats", before, "A fix\nB stop x:fix\n", true},
		{"a push that changes a line", before, "A\nX\nC\n", false},
		{"a push that drops a line", before, "A\n", false},
		{"a pull request that appends", "main", tip + "C fix\n", true},
		{"a pull request that appends a what", "main", "A fix\nB stop x:fix y:retry\n", true},
		{"a pull request that changes a line", "main", "X fix\nB stop x:fix\n", false},
		{"a pull request that changes a code's next", "main", "A human\nB stop x:fix\n", false},
		{"a pull request that renames a what", "main", "A fix\nB stop y:fix\n", false},
		{"a pull request that changes a what's next", "main", "A fix\nB stop x:stop\n", false},
		{"a pull request that drops a what", "main", "A fix\nB stop\n", false},
		{"a pull request that puts a what first", "main", "A fix\nB stop y:fix x:fix\n", false},
		{"a pull request that extends a what's text", "main", "A fix\nB stop x:fixed\n", false},
		{"a pull request that drops a line", "main", "A fix\n", false},
		{"a push that made the branch", strings.Repeat("0", 40), "X\n", true},
		{"a base the remote lacks", strings.Repeat("1", 40), "A\nB\n", false},
		{"no base", "", "A\nB\n", false},
	} {
		t.Run(c.name, func(t *testing.T) {
			if err := os.WriteFile(filepath.Join(work, "gen", "codes.golden"), []byte(c.golden), 0o644); err != nil {
				t.Fatal(err)
			}
			cmd := exec.Command(bash, "-e", "-c", script)
			cmd.Dir, cmd.Env = work, append(env, "BASE="+c.base, "RUNNER_TEMP="+t.TempDir())
			if b, err := cmd.CombinedOutput(); (err == nil) != c.ok {
				t.Errorf("the step exited %v, want ok=%v:\n%s", err, c.ok, b)
			}
			if base, ok := bases[c.base]; ok && (ops.AppendOnly([]byte(base), []byte(c.golden)) == nil) != c.ok {
				t.Errorf("opsgen's check disagrees with the step: want ok=%v", c.ok)
			}
		})
	}
}

// TestGofactsWorkflow: gofacts.yml runs the Go module cache's live tests against the real proxy.golang.org (#309).
// Only their build tag compiles them, so a renamed tag or test would pass the job as "no tests to run": the job's
// step must check that each test passed. ci.yml's lint job vets the tagged file, so a change to the cache can't leave
// the live tests broken until the next dispatch.
func TestGofactsWorkflow(t *testing.T) {
	src, err := os.ReadFile("../internal/proxy/gocache/live_test.go")
	if err != nil {
		t.Fatal(err)
	}
	wf, err := os.ReadFile("../.github/workflows/gofacts.yml")
	if err != nil {
		t.Fatal(err)
	}
	ci, err := os.ReadFile("../.github/workflows/ci.yml")
	if err != nil {
		t.Fatal(err)
	}
	tag := regexp.MustCompile(`(?m)\A//go:build (\w+)\n`).FindSubmatch(src)
	tests := regexp.MustCompile(`(?m)^func (Test\w+)\(t \*testing\.T\) \{$`).FindAllSubmatch(src, -1)
	if tag == nil || len(tests) == 0 {
		t.Fatal("live_test.go has no //go:build tag on its first line, or no test")
	}
	for _, want := range []string{
		"\npermissions:\n  contents: read\n",
		"\n  workflow_dispatch:\n",
		"\n        shell: bash ", // -o pipefail: a failing go test fails the step
		"go test -tags " + string(tag[1]) + " -count=1 -v -run '^TestLive' ./internal/proxy/gocache/ 2>&1 | tee live.log\n",
	} {
		if !strings.Contains(string(wf), want) {
			t.Errorf("gofacts.yml lacks %q", want)
		}
	}
	for _, m := range tests {
		if !strings.HasPrefix(string(m[1]), "TestLive") {
			t.Errorf("%s: the job runs only ^TestLive", m[1])
		}
		if !strings.Contains(string(wf), "grep -q -- '--- PASS: "+string(m[1])+" ' live.log\n") {
			t.Errorf("gofacts.yml does not check that %s passed", m[1])
		}
	}
	if !strings.Contains(string(ci), "go vet -tags "+string(tag[1])+" ./internal/proxy/gocache/\n") {
		t.Error("ci.yml does not vet live_test.go with its tag")
	}
}

// TestWikiSyncMain: the wiki workflow pushes docs/wiki to the GitHub wiki and deletes the pages docs/wiki lacks, so a
// manual dispatch on another branch must not run its job (#212).
func TestWikiSyncMain(t *testing.T) {
	y, err := os.ReadFile("../.github/workflows/wiki.yml")
	if err != nil {
		t.Fatal(err)
	}
	if !regexp.MustCompile(`(?m)^  sync:\n(?:    .*\n)*?    if: github\.ref == 'refs/heads/main'\n`).Match(y) {
		t.Error("wiki.yml's sync job runs on any ref; want if: github.ref == 'refs/heads/main' on it")
	}
}

// TestDockerMirror (#886): Docker Hub limits the pulls of an address without a login, and the runners share theirs. So
// each workflow job that uses podman, or a script that does, has it ask Google's mirror first, over TLS. The runners
// have a podman of their own, so a job that installs none counts too. A job that only installs it, as release.yml's does
// for a test, pulls no image.
func TestDockerMirror(t *testing.T) {
	conf, err := os.ReadFile("docker-mirror.conf")
	if err != nil {
		t.Fatal(err)
	}
	const want = "[[registry]]\nlocation = \"docker.io\"\n[[registry.mirror]]\nlocation = \"mirror.gcr.io\"\n"
	if got := regexp.MustCompile(`(?m)^#.*\n`).ReplaceAllString(string(conf), ""); got != want {
		t.Errorf("docker-mirror.conf sets\n%swant\n%s", got, want)
	}
	const mirror = " sudo install -D -m 0644 hack/docker-mirror.conf /etc/containers/registries.conf.d/50-docker-mirror.conf\n"
	skip := regexp.MustCompile(`(?m)(^| +)#.*|^      - run: hack/ci-apt\.sh .*`) // comments, and what a job installs
	uses := regexp.MustCompile(`\bpodman\b|\btang\b|hack/(powercut|apply-gate)\.sh`)
	fs, err := filepath.Glob("../.github/workflows/*.y*ml")
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, f := range fs {
		y, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		_, jobs, _ := strings.Cut(skip.ReplaceAllString(string(y), ""), "\njobs:\n")
		for _, job := range regexp.MustCompile(`(?m)^  [\w-]+:$`).Split(jobs, -1) {
			if !uses.MatchString(job) {
				continue
			}
			if n++; !strings.Contains(job, mirror) {
				t.Errorf("%s: a job uses podman and lacks%s", filepath.Base(f), mirror)
			}
		}
	}
	if n < 4 { // unit and bios in ci.yml, fidelity and apply in powercut.yml
		t.Errorf("%d jobs use podman, want 4 or more", n)
	}
}

// TestImagePackages (#890): while Ubuntu's archive syncs, its package lists don't match its release file, and apt-get
// update fails. The same servers answer for archive.ubuntu.com and security.ubuntu.com, so either can fail, and so can a
// package's download. The images that CI's jobs build then take all their packages from a second mirror.
func TestImagePackages(t *testing.T) {
	dash, err := exec.LookPath("dash")
	if err != nil {
		t.Skip("dash not installed")
	}
	bin := t.TempDir() // an apt-get that prints its command and its mirrors; $FAIL fails while $BAD is one of them
	apt := `#!/bin/sh
echo "$1 $2 from" $(grep -o '//[a-z.]*' "$SRC")
[ "$1" != "$FAIL" ] || ! grep -qE "//($BAD)\." "$SRC"
`
	if err := os.WriteFile(filepath.Join(bin, "apt-get"), []byte(apt), 0o755); err != nil {
		t.Fatal(err)
	}
	fs, err := filepath.Glob("*/Containerfile")
	if err != nil || len(fs) < 2 {
		t.Fatal(fs, err)
	}
	const lists, files = "update --error-on=any from ", "install -y from "
	const first, second = "//archive.ubuntu.com //security.ubuntu.com\n", "//azure.archive.ubuntu.com //azure.archive.ubuntu.com\n"
	for _, f := range fs {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		m := regexp.MustCompile(`(?ms)^RUN (get\(\) \{ apt-get update .*?&& get; \}) \\$`).FindSubmatch(b)
		if m == nil {
			t.Errorf("%s: no packages from a second mirror", f)
			continue
		}
		for _, c := range []struct {
			name, fail, bad, want string
			ok                    bool
		}{
			{"good mirrors", "", "", lists + first + files + first, true},
			{"archive.ubuntu.com in a sync", "update", "archive", lists + first + lists + second + files + second, true},
			{"security.ubuntu.com in a sync", "update", "security", lists + first + lists + second + files + second, true},
			{"a package is missing", "install", "archive", lists + first + files + first + lists + second + files + second, true},
			{"the second mirror fails too", "update", "archive|azure", lists + first + lists + second, false},
		} {
			src := filepath.Join(t.TempDir(), "ubuntu.sources")
			if err := os.WriteFile(src, []byte("URIs: http://archive.ubuntu.com/ubuntu/\nURIs: http://security.ubuntu.com/ubuntu/\n"), 0o644); err != nil {
				t.Fatal(err)
			}
			// macOS's sed wants a suffix after -i
			cmd := exec.Command(dash, "-c", strings.NewReplacer("/etc/apt/sources.list.d/ubuntu.sources", src, "sed -i ", "sed -i.bak ").Replace(string(m[1])))
			cmd.Env = append(os.Environ(), "PATH="+bin+":"+os.Getenv("PATH"), "SRC="+src, "FAIL="+c.fail, "BAD="+c.bad)
			if out, err := cmd.CombinedOutput(); (err == nil) != c.ok || string(out) != c.want {
				t.Errorf("%s, %s: %v\n%swant\n%s", f, c.name, err, out, c.want)
			}
		}
	}
}

// TestPowercutWorkflow: TestPowercutCheck needs root, so the unprivileged run skips it and ci-skips.txt allows that.
// ci.yml's root step then builds the image and fails unless the test passed, so the skip never hides it (#127).
// powercut.yml runs the three power-cut suites under KVM: vm.sh cut needs nc, and powercut.sh writes needs Go.
func TestPowercutWorkflow(t *testing.T) {
	ci, err := os.ReadFile("../.github/workflows/ci.yml")
	if err != nil {
		t.Fatal(err)
	}
	pc, err := os.ReadFile("../.github/workflows/powercut.yml")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"          sudo podman build -q -t agentbox-powercut hack/powercut\n",
		` go test -count=1 -v -run '^TestPowercutCheck$' ./hack/ > powercut-root.log 2>&1 || { cat powercut-root.log; exit 1; }` + "\n",
		"          grep -q -- '--- PASS: TestPowercutCheck' powercut-root.log\n",
	} {
		if !strings.Contains(string(ci), want) {
			t.Errorf("ci.yml lacks %q", strings.TrimSpace(want))
		}
	}
	for _, want := range []string{
		"\npermissions:\n  contents: read\n", "\n  workflow_dispatch:\n", "\n  schedule:\n", " netcat-openbsd podman\n",
		"uses: actions/setup-go@", "sudo chmod 666 /dev/kvm && test -w /dev/kvm\n", "hack/gate.sh none bios\n",
		"hack/powercut.sh writes 100 | tee ", "hack/powercut.sh check 0 ", "hack/powercut.sh boot $(",
		"hack/apply-gate.sh ${{ matrix.mode }} bios install setup ${{ matrix.scenario }}\n",
		"          - {scenario: cuts, mode: tpm2}\n", "          - {scenario: bootchain, mode: none}\n",
	} {
		if !strings.Contains(string(pc), want) {
			t.Errorf("powercut.yml lacks %q", strings.TrimSpace(want))
		}
	}
}

// TestReviewWorkflow: the two tests of a workspace review and the one of an export that need real btrfs snapshots need root, so the
// unprivileged run skips them and ci-skips.txt allows that. ci.yml's root step then runs them on a btrfs image and fails unless each
// passed, so the skips never hide them (#165, #117).
func TestReviewWorkflow(t *testing.T) {
	ci, err := os.ReadFile("../.github/workflows/ci.yml")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"          sudo mount -o loop \"$RUNNER_TEMP/review.img\" /mnt/review\n",
		` go test -exec 'sudo env TMPDIR=/mnt/review' -count=1 -timeout 30m -v -run '^(TestReviewTable|TestReviewBounds|TestExportBtrfs)$' ./internal/rootd/ > review-root.log 2>&1 || { cat review-root.log; exit 1; }` + "\n",
		"          for t in TestReviewTable TestReviewBounds TestExportBtrfs; do\n            grep -q -- \"--- PASS: $t \" review-root.log || {",
	} {
		if !strings.Contains(string(ci), want) {
			t.Errorf("ci.yml lacks %q", strings.TrimSpace(want))
		}
	}
}

// TestBiosGateMatrix: ci.yml's bios job runs gate.sh in every mode gate.sh takes on BIOS, tpm2+tang with its Tang-down
// boots included (#128). That mode needs podman for vm.sh's Tang container and netcat-openbsd for nc -U, which types
// the recovery key at the console. The job installs both, so it does not depend on what the runner image ships.
func TestBiosGateMatrix(t *testing.T) {
	gate, err := os.ReadFile("gate.sh")
	if err != nil {
		t.Fatal(err)
	}
	ci, err := os.ReadFile("../.github/workflows/ci.yml")
	if err != nil {
		t.Fatal(err)
	}
	c := regexp.MustCompile(`(?m)^case "\$MODE/\$BOOT" in ([^)]+)\)`).FindSubmatch(gate)
	job := regexp.MustCompile(`(?m)^  bios:\n(?:(?:    .*)?\n)*`).Find(ci)
	if c == nil || job == nil {
		t.Fatal("no mode/boot case in gate.sh, or no bios job in ci.yml")
	}
	var want []string
	for _, mb := range strings.Split(string(c[1]), "|") {
		if m, ok := strings.CutSuffix(mb, "/bios"); ok {
			want = append(want, m)
		}
	}
	m := regexp.MustCompile(`(?m)^      matrix: \{mode: \[([^\]]*)\]\}$`).FindSubmatch(job)
	apt := regexp.MustCompile(`(?m)^      - run: hack/ci-apt\.sh ([^#\n]*)`).FindSubmatch(job)
	if m == nil || apt == nil {
		t.Fatal("the bios job has no mode matrix, or no ci-apt.sh step")
	}
	got := strings.Split(string(m[1]), ", ")
	slices.Sort(got)
	slices.Sort(want)
	if !slices.Equal(got, want) {
		t.Errorf("the bios job runs modes %q; gate.sh takes %q on BIOS", got, want)
	}
	for _, p := range []string{"podman", "netcat-openbsd"} {
		if !slices.Contains(strings.Fields(string(apt[1])), p) {
			t.Errorf("the bios job does not install %s", p)
		}
	}
	if !strings.Contains(string(job), "\n      - run: hack/gate.sh ${{ matrix.mode }} bios\n") {
		t.Error("the bios job does not run hack/gate.sh ${{ matrix.mode }} bios")
	}
}

// TestDarwinJob: ci.yml's darwin job vets the module and builds agentbox on macOS, then runs the laptop CLI's tests
// (#352) with macOS's own ssh-keygen, and its step fails unless each of them passed: every TestLaptop test and
// FuzzPendingReply in cmd/agentbox is in its -run pattern and its loop. test needs the job and checks its result.
func TestDarwinJob(t *testing.T) {
	ci, err := os.ReadFile("../.github/workflows/ci.yml")
	if err != nil {
		t.Fatal(err)
	}
	job := regexp.MustCompile(`(?m)^  darwin:\n(?:(?:    .*)?\n)*`).Find(ci)
	test := regexp.MustCompile(`(?m)^  test:\n(?:(?:    .*)?\n)*`).Find(ci)
	run := regexp.MustCompile(`go test -count=1 -v -run '([^']+)' \./cmd/agentbox/ > laptop\.log 2>&1 \|\| \{ cat laptop\.log; exit 1; \}\n`).FindSubmatch(job)
	loop := regexp.MustCompile(`(?m)^          for t in ([A-Za-z ]+); do\n {12}grep -q -- "--- PASS: \$t " laptop\.log \|\| \{ echo "\$t did not pass" >&2; exit 1; \}\n {10}done\n`).FindSubmatch(job)
	if job == nil || run == nil || loop == nil {
		t.Fatalf("ci.yml has no darwin job that runs the laptop tests and checks each passed:\n%s", job)
	}
	for _, want := range []string{"    runs-on: macos-26-intel ", "      - run: go vet ./... && go build -o "} {
		if !strings.Contains(string(job), want) {
			t.Errorf("the darwin job lacks %q", strings.TrimSpace(want))
		}
	}
	var names []string
	files, _ := filepath.Glob("../cmd/agentbox/*_test.go")
	for _, f := range files {
		src, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range regexp.MustCompile(`(?m)^func ((TestLaptop\w+)\(t \*testing\.T\)|(FuzzPendingReply)\(f \*testing\.F\)) \{$`).FindAllSubmatch(src, -1) {
			names = append(names, string(m[2])+string(m[3]))
		}
	}
	re := regexp.MustCompile(string(run[1]))
	listed := strings.Fields(string(loop[1]))
	if len(names) < 10 {
		t.Fatalf("cmd/agentbox has %d laptop tests: %q", len(names), names)
	}
	for _, n := range names {
		if !re.MatchString(n) || !slices.Contains(listed, n) {
			t.Errorf("the darwin job does not run %s and check that it passed", n)
		}
	}
	if !needsJob(test, "darwin") {
		t.Errorf("the test job does not need the darwin job and check its result:\n%s", test)
	}
}

// needsJob: the test job, which the ruleset requires, needs job and passes only if its result is success.
func needsJob(test []byte, job string) bool {
	up := strings.ToUpper(job)
	return regexp.MustCompile(`(?m)^    needs: \[[^\]]*\b`+job+`\b[^\]]*\]\n`).Match(test) && strings.Contains(string(test), `test "$`+up+`" = success`) &&
		strings.Contains(string(test), up+": '${{ needs."+job+".result }}'")
}

// TestDepsJob: ci.yml's deps job checks the module set from scratch (#361): setup-go with no cache, so the module
// cache starts empty; every module fetched from its own repository (GOPROXY=direct); go mod verify; and go mod tidy
// -diff, which fails on an untidy go.mod or go.sum. test needs the job and checks its result. When a try fails, as when
// a module's host answers with an error once, the job tries all three again, twice at most (#893).
func TestDepsJob(t *testing.T) {
	ci, err := os.ReadFile("../.github/workflows/ci.yml")
	if err != nil {
		t.Fatal(err)
	}
	job := regexp.MustCompile(`(?m)^  deps:\n(?:(?:    .*)?\n)*`).Find(ci)
	test := regexp.MustCompile(`(?m)^  test:\n(?:(?:    .*)?\n)*`).Find(ci)
	if want := "        with: {go-version-file: go.mod, cache: false}\n"; !strings.Contains(string(job), want) {
		t.Errorf("the deps job lacks %q:\n%s", strings.TrimSpace(want), job)
	}
	if !needsJob(test, "deps") {
		t.Errorf("the test job does not need the deps job and check its result:\n%s", test)
	}
	step := regexp.MustCompile(`(?m)^      - run: (.*go mod .*)\n        env: \{GOPROXY: direct\}\n`).FindSubmatch(job)
	if step == nil {
		t.Fatalf("the deps job has no go mod step with GOPROXY=direct:\n%s", job)
	}
	bin := t.TempDir()
	for name, sh := range map[string]string{
		"go":    `echo "$*" >> "$CALLS"; [ "$(grep -cxF "$*" "$CALLS")" -gt "$FAILS" ] || [ "$2" != "$BAD" ]`,
		"sleep": `echo "sleep $*" >> "$CALLS"`,
	} {
		if err := os.WriteFile(filepath.Join(bin, name), []byte("#!/bin/sh\n"+sh+"\n"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	const whole = "mod download\nmod verify\nmod tidy -diff\n"
	for _, c := range []struct {
		bad, fails string // the go mod command that fails, and how many times
		want       string
		pass       bool
	}{
		{"", "0", whole, true},
		{"tidy", "1", whole + "sleep 30\n" + whole, true},
		{"download", "2", "mod download\nsleep 30\nmod download\nsleep 30\n" + whole, true},
		{"tidy", "9", strings.Repeat(whole+"sleep 30\n", 3), false},
		{"verify", "9", strings.Repeat("mod download\nmod verify\nsleep 30\n", 3), false},
	} {
		calls := filepath.Join(t.TempDir(), "calls")
		cmd := exec.Command("bash", "-e", "-c", string(step[1])) // as GitHub runs it
		cmd.Env = append(os.Environ(), "PATH="+bin+":"+os.Getenv("PATH"), "CALLS="+calls, "BAD="+c.bad, "FAILS="+c.fails)
		out, err := cmd.CombinedOutput()
		if got, _ := os.ReadFile(calls); (err == nil) != c.pass || string(got) != c.want {
			t.Errorf("go mod %s fails %s times: %v %s\n%swant pass %v,\n%s", c.bad, c.fails, err, out, got, c.pass, c.want)
		}
	}
}

// TestShellcheckCoversScripts: ci.yml's lint job runs shellcheck on every shell script in the repo, a *.sh file or one
// whose first line runs sh, bash or dash. Its globs once left out the gate scripts in hack's subdirectories, and a
// warning in one reached main unnoticed (#515).
func TestShellcheckCoversScripts(t *testing.T) {
	y, err := os.ReadFile("../.github/workflows/ci.yml")
	if err != nil {
		t.Fatal(err)
	}
	m := regexp.MustCompile(`(?m)^      - run: shellcheck -S warning (.+)$`).FindSubmatch(y)
	if m == nil {
		t.Fatal("ci.yml has no shellcheck -S warning step")
	}
	globs := strings.Fields(string(m[1]))
	c := exec.Command("git", "ls-files", "-z")
	c.Dir = ".."
	out, err := c.Output()
	if err != nil {
		t.Skipf("git ls-files: %v", err) // not a git checkout
	}
	shebang := regexp.MustCompile(`^#! ?/(usr/)?bin/(env )?(ba|da)?sh\b`)
	n := 0
	for _, f := range strings.Split(strings.TrimSuffix(string(out), "\x00"), "\x00") {
		if !strings.HasSuffix(f, ".sh") {
			head := make([]byte, 64)
			if r, err := os.Open(filepath.Join("..", f)); err == nil {
				k, _ := r.Read(head)
				r.Close()
				head = head[:k]
			}
			if !shebang.Match(head) {
				continue
			}
		}
		n++
		if !slices.ContainsFunc(globs, func(g string) bool { ok, _ := path.Match(g, f); return ok }) {
			t.Errorf("%s: the shellcheck step of ci.yml's lint job (%s) leaves it out", f, m[1])
		}
	}
	if n < 40 {
		t.Fatalf("git ls-files lists only %d shell scripts", n)
	}
}

// TestCVEWatchWorkflow: cve-watch.yml runs hack/cvewatch weekly and on dispatch (#110). Only its watch job may open an
// issue: it runs main's tool alone, so a dispatch on another branch opens nothing, it holds the one issues: write, and
// its runs queue, so two never open an issue for one change. A pull request that changes the tool or its triage runs
// the check job instead, which reads every source with a read-only token and opens nothing.
func TestCVEWatchWorkflow(t *testing.T) {
	y, err := os.ReadFile("../.github/workflows/cve-watch.yml")
	if err != nil {
		t.Fatal(err)
	}
	tool, err := os.ReadFile("cvewatch/main.go")
	if err != nil {
		t.Fatal(err)
	}
	wf := string(y)
	if !regexp.MustCompile(`(?m)^  schedule:\n    - cron: '([0-5]?[0-9]) (1?[0-9]|2[0-3]) \* \* [0-6]'`).MatchString(wf) {
		t.Error("cve-watch.yml has no weekly schedule: one cron line with a minute, an hour and a day of the week")
	}
	for _, want := range []string{
		"\n  workflow_dispatch:\n",
		"\n  pull_request:\n    paths: [.github/workflows/cve-watch.yml, hack/cvewatch/**]\n",
		"\npermissions:\n  contents: read\njobs:\n",
	} {
		if !strings.Contains(wf, want) {
			t.Errorf("cve-watch.yml lacks %q", want)
		}
	}
	job := func(name string) string {
		return regexp.MustCompile(`(?m)^  ` + name + `:\n(?:(?:    .*)?\n)*`).FindString(wf)
	}
	watch, check := job("watch"), job("check")
	if jobs := regexp.MustCompile(`(?m)^  [\w-]+:$`).FindAllString(wf[strings.Index(wf, "\njobs:\n"):], -1); !slices.Equal(jobs, []string{"  watch:", "  check:"}) {
		t.Errorf("cve-watch.yml has the jobs %q, not watch and check", jobs)
	}
	for j, wants := range map[string][]string{
		watch: {
			"    if: github.event_name != 'pull_request' && github.ref == 'refs/heads/main'\n",
			"    permissions:\n      contents: read\n      issues: write\n    concurrency: {group: cve-watch, cancel-in-progress: false}",
			"      - run: go run ./hack/cvewatch -open\n        env: {GH_TOKEN: '${{ github.token }}'}\n",
		},
		check: {
			"    if: github.event_name == 'pull_request'\n",
			"    permissions:\n      contents: read\n      issues: read\n    steps:\n",
			"      - run: go run ./hack/cvewatch\n        env: {GH_TOKEN: '${{ github.token }}'}\n",
		},
	} {
		for _, want := range wants {
			if !strings.Contains(j, want) {
				t.Errorf("the job lacks %q:\n%s", strings.TrimSpace(want), j)
			}
		}
		uses := regexp.MustCompile(`(?m)^      - uses: [\w./-]+@[0-9a-f]{40} # v[0-9.]+\n`).FindAllString(j, -1)
		if strings.Count(j, "uses:") != 2 || len(uses) != 2 || strings.Count(j, "        with: {persist-credentials: false}\n") != 1 {
			t.Errorf("the job's two actions are not each pinned by commit, or checkout keeps its credentials:\n%s", j)
		}
	}
	if strings.Count(wf, "issues: write") != 1 || strings.Count(wf, " -open") != 1 {
		t.Error("cve-watch.yml grants issues: write or runs -open outside the watch job")
	}
	if !strings.Contains(string(tool), `flag.Bool("open", false,`) {
		t.Error("hack/cvewatch has no -open flag, or it is on by default")
	}
}

// TestArm64InstallWorkflow (#1161): the weekly arm64 gate runs once more after one failure only, Ubuntu's installer giving up
// while it set up the network, and only once. bash runs the step's own lines, as GitHub does. Each run of the stand-in for
// gate.sh takes the next word of $RUNS: ok passes, and the others fail with the line that the console shows then.
func TestArm64InstallWorkflow(t *testing.T) {
	y, err := os.ReadFile("../.github/workflows/arm64-install.yml")
	if err != nil {
		t.Fatal(err)
	}
	step := regexp.MustCompile(`(?m)^      - name: hack/gate\.sh none\n        run: \|\n((?:          .*\n)+)`).FindSubmatch(y)
	if step == nil || !strings.Contains(string(y), "\n    runs-on: ubuntu-26.04-arm\n") {
		t.Fatal("arm64-install.yml has no step hack/gate.sh none, or it doesn't run on the arm64 machine")
	}
	for _, c := range []struct {
		runs        string
		calls, exit int
	}{
		{"ok", 1, 0},
		{"network ok", 2, 0},
		{"network network ok", 2, 1},
		{"network storage ok", 2, 1},
		{"storage ok", 1, 1},
		{"check ok", 1, 1}, // the install went well, and a check failed
	} {
		dir := t.TempDir()
		for _, d := range []string{"hack", ".vm"} {
			if err := os.Mkdir(filepath.Join(dir, d), 0o755); err != nil {
				t.Fatal(err)
			}
		}
		if err := os.WriteFile(filepath.Join(dir, "hack/gate.sh"), []byte(`#!/bin/sh
[ "$*" = none ] || exit 9
echo >> calls
set -- $RUNS
shift $(($(wc -l < calls) - 1))
case $1 in ok) exit 0 ;; network) s=Network/apply_autoinstall_config ;; storage) s=Filesystem/apply_autoinstall_config ;; esac
echo "agentbox: disk nvme0n1" > .vm/install.log
[ "$1" = check ] || printf 'agentbox: the install failed at subiquity/%s\r\n' "$s" >> .vm/install.log
exit 1
`), 0o755); err != nil {
			t.Fatal(err)
		}
		cmd := exec.Command("bash", "-e", "-c", string(step[1]))
		cmd.Dir, cmd.Env = dir, append(os.Environ(), "RUNS="+c.runs)
		out, _ := cmd.CombinedOutput()
		calls, _ := os.ReadFile(filepath.Join(dir, "calls"))
		if code := cmd.ProcessState.ExitCode(); code != c.exit || len(calls) != c.calls {
			t.Errorf("%s: exit %d after %d runs, want %d after %d\n%s", c.runs, code, len(calls), c.exit, c.calls, out)
		}
	}
}

// TestCLIFloorWorkflow: cli-floor.yml runs hack/clifloor each night, on dispatch, and for a pull request that changes
// one of its inputs (#122): the pins image/task builds from, the floors, the check or the workflow. Its token reads
// only. A dispatch with fixture runs the same step on the made-up advisory, which TestBreachFixture sees fail.
func TestCLIFloorWorkflow(t *testing.T) {
	y, err := os.ReadFile("../.github/workflows/cli-floor.yml")
	if err != nil {
		t.Fatal(err)
	}
	wf := string(y)
	if !regexp.MustCompile(`(?m)^  schedule:\n    - cron: '([0-5]?[0-9]) (1?[0-9]|2[0-3]) \* \* \*'`).MatchString(wf) {
		t.Error("cli-floor.yml has no nightly schedule: one cron line with a minute and an hour")
	}
	for _, want := range []string{
		"\n  workflow_dispatch:\n    inputs:\n      fixture:\n",
		"\n        type: boolean\n        default: false\n",
		"\npermissions:\n  contents: read\njobs:\n  check:\n    runs-on: ",
		"\n        with: {persist-credentials: false}\n",
	} {
		if !strings.Contains(wf, want) {
			t.Errorf("cli-floor.yml lacks %q", want)
		}
	}
	paths := regexp.MustCompile(`(?m)^  pull_request:\n    paths: \[(.*)\]$`).FindStringSubmatch(wf)
	if paths == nil {
		t.Fatal("cli-floor.yml checks no pull request")
	}
	for _, f := range []string{".github/workflows/cli-floor.yml", "hack/clifloor/**", "image/task/mise.lock", "image/task/archives", "internal/taskrun/clifloor.go"} {
		if !slices.Contains(strings.Split(paths[1], ", "), f) {
			t.Errorf("cli-floor.yml checks no pull request that changes %s", f)
		}
	}
	if uses := regexp.MustCompile(`(?m)^      - uses: [\w./-]+@[0-9a-f]{40} # v[0-9.]+\n`).FindAllString(wf, -1); len(uses) != 2 || strings.Count(wf, "uses:") != 2 {
		t.Errorf("cli-floor.yml's two actions are not each pinned by commit: %q", uses)
	}
	// the step as GitHub runs it, with a go that says what it was called with
	step := regexp.MustCompile(`(?m)^      - run: (.*)\n        env: \{GH_TOKEN: '\$\{\{ github\.token \}\}', FIXTURE: "\$\{\{ inputs\.fixture && 'on' \|\| '' \}\}"\}\n`).FindStringSubmatch(wf)
	if step == nil || strings.Count(wf, "run:") != 1 {
		t.Fatal("cli-floor.yml has another step than the check, or the check has another environment")
	}
	for fixture, want := range map[string]string{"": "run ./hack/clifloor\n", "on": "run ./hack/clifloor -fixtures hack/clifloor/testdata/breach\n"} {
		c := exec.Command("bash", "-e", "-c", `go() { echo "$*"; }; `+step[1])
		c.Env = append(os.Environ(), "FIXTURE="+fixture)
		if out, err := c.CombinedOutput(); err != nil || string(out) != want {
			t.Errorf("fixture %q runs go %q (%v), want %q", fixture, out, err, want)
		}
	}
	if _, err := os.Stat("clifloor/testdata/breach"); err != nil {
		t.Error(err)
	}
}
