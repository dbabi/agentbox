package hack

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"testing"
)

// TestFuzzAll runs fuzz-all.sh under dash with a fake go: every listed target runs at the test's own nice value plus 10
// (#310) for the given time, under GOMEMLIMIT, one at a time with FUZZ_JOBS=1; a crash fails the run, and the summary
// names the crasher and each target's CPU seconds. A crash does not end its lane: the targets after it still run
// (#216). Without FUZZ_JOBS, the run picks at least one job and at most one per CPU. FUZZ_FILTER runs and sums only the
// targets whose "<package> <target>" line matches it.
func TestFuzzAll(t *testing.T) {
	dash, err := exec.LookPath("dash")
	if err != nil {
		t.Skip("dash not installed")
	}
	src, err := os.ReadFile("fuzz-all.sh")
	if err != nil {
		t.Fatal(err)
	}
	root, bin := t.TempDir(), t.TempDir()
	os.MkdirAll(filepath.Join(root, "hack"), 0o755)
	os.WriteFile(filepath.Join(root, "hack", "fuzz-all.sh"), src, 0o755)
	os.WriteFile(filepath.Join(bin, "go"), []byte(`#!/bin/sh
case "$1 $2" in
"list ./...") echo x/a; echo x/b ;;
"test -list") [ "$4" = x/a ] && { echo FuzzA; echo TestNot; } || echo FuzzB; echo "ok $4 0.1s" ;;
*) echo "$* nice=$(ps -o nice= -p $$ | tr -d ' ') mem=$GOMEMLIMIT start" >> "$OUT/calls"
   sleep 1; echo end >> "$OUT/calls"
   case "$*" in *"$CRASH"*) echo "    Failing input written to testdata/fuzz/$CRASH/abc"; exit 1 ;; esac
   echo "fuzz: elapsed: 1s, execs: 42 (42/sec)" ;;
esac
`), 0o755)
	// fuzz runs fuzz-all.sh 3s one target at a time; CRASH names the target that crashes
	fuzz := func(out, crash string, env ...string) ([]byte, error) {
		cmd := exec.Command(dash, filepath.Join(root, "hack", "fuzz-all.sh"), "3s")
		cmd.Env = append(append(os.Environ(), "PATH="+bin+":"+os.Getenv("PATH"), "OUT="+out, "FUZZ_JOBS=1", "FUZZ_MEM=300MiB", "CRASH="+crash, "FUZZ_FILTER="), env...)
		return cmd.CombinedOutput()
	}
	// nice -n 10 adds 10 to the nice it starts at, up to the system's cap: 19 on Linux, 20 on macOS
	n, err := exec.Command("nice", "-n", "10", "sh", "-c", "ps -o nice= -p $$").Output()
	if err != nil {
		t.Fatal(err)
	}
	nice := strings.TrimSpace(string(n))
	out := filepath.Join(t.TempDir(), "out")
	b, err := fuzz(out, "FuzzB")
	if err == nil {
		t.Fatalf("a crash must fail the run:\n%s", b)
	}
	sum, _ := os.ReadFile(filepath.Join(out, "summary.txt"))
	calls, _ := os.ReadFile(filepath.Join(out, "calls"))
	for _, want := range []string{"targets=2 fails=1", "1 at a time, GOMEMLIMIT=300MiB", "PASS x/a FuzzA execs=42 cpu_s=0\n",
		"FAIL x/b FuzzB execs=0 cpu_s=0 crasher=testdata/fuzz/FuzzB/abc"} {
		if !strings.Contains(string(sum), want) {
			t.Errorf("summary lacks %q:\n%s", want, sum)
		}
	}
	for _, re := range []string{`test -run=\^\$ -fuzz=\^FuzzA\$ -fuzztime=3s -parallel=1 x/a nice=` + nice + ` mem=300MiB start`, `-fuzz=\^FuzzB\$ -fuzztime=3s -parallel=1 x/b nice=` + nice + ` mem=300MiB start`} {
		if !regexp.MustCompile(re).Match(calls) {
			t.Errorf("no call matching %s:\n%s", re, calls)
		}
	}
	if !regexp.MustCompile(`^[^\n]* start\nend\n[^\n]* start\nend\n$`).Match(calls) {
		t.Errorf("FUZZ_JOBS=1 must run one target at a time:\n%s", calls)
	}
	// the first target of the lane crashes: the lane goes on, and the next target runs and passes
	out = filepath.Join(t.TempDir(), "out")
	if b, err = fuzz(out, "FuzzA"); err == nil {
		t.Fatalf("a crash must fail the run:\n%s", b)
	}
	sum, _ = os.ReadFile(filepath.Join(out, "summary.txt"))
	for _, want := range []string{"targets=2 fails=1", "FAIL x/a FuzzA execs=0 cpu_s=0 crasher=testdata/fuzz/FuzzA/abc", "PASS x/b FuzzB execs=42 cpu_s=0\n"} {
		if !strings.Contains(string(sum), want) {
			t.Errorf("a crash first in its lane: summary lacks %q:\n%s\n%s", want, sum, b)
		}
	}
	// a lane that dies anyway (here FuzzA's .rc is a dir, so writing it fails) still gets summary.txt, with FuzzB FAIL
	out = filepath.Join(t.TempDir(), "out")
	os.MkdirAll(filepath.Join(out, "x_a.FuzzA.log.rc"), 0o755)
	if b, err = fuzz(out, "none"); err == nil {
		t.Fatalf("a target with no rc must fail the run:\n%s", b)
	}
	sum, _ = os.ReadFile(filepath.Join(out, "summary.txt"))
	for _, want := range []string{"targets=2 fails=2", "FAIL x/a FuzzA execs=42 cpu_s=0\n", "FAIL x/b FuzzB execs=0 cpu_s=0\n"} {
		if !strings.Contains(string(sum), want) {
			t.Errorf("a dead lane: summary lacks %q:\n%s\n%s", want, sum, b)
		}
	}
	// an earlier run's .rc files must not count for this one: a run into a used OUT refuses and runs nothing
	calls, _ = os.ReadFile(filepath.Join(out, "calls"))
	if b, err = fuzz(out, "none"); err == nil || !strings.Contains(string(b), "holds an earlier run") {
		t.Errorf("a run into a used OUT: %v\n%s", err, b)
	}
	if again, _ := os.ReadFile(filepath.Join(out, "calls")); string(again) != string(calls) {
		t.Errorf("a run into a used OUT ran targets:\n%s", again)
	}
	// FUZZ_FILTER: only the targets whose "<package> <target>" line matches the ERE run, and the summary lists only them
	out = filepath.Join(t.TempDir(), "out")
	if b, err = fuzz(out, "none", "FUZZ_FILTER=^x/b Fuzz"); err != nil {
		t.Fatalf("FUZZ_FILTER=^x/b Fuzz: %v\n%s", err, b)
	}
	sum, _ = os.ReadFile(filepath.Join(out, "summary.txt"))
	calls, _ = os.ReadFile(filepath.Join(out, "calls"))
	if !strings.Contains(string(sum), "GOMEMLIMIT=300MiB, FUZZ_FILTER=^x/b Fuzz, commit ") || !strings.Contains(string(sum), "\ntargets=1 fails=0\nPASS x/b FuzzB execs=42 cpu_s=0\n") ||
		strings.Contains(string(sum)+string(calls), "FuzzA") {
		t.Errorf("FUZZ_FILTER=^x/b Fuzz: summary or calls:\n%s\n%s\n%s", sum, calls, b)
	}
	// one that matches no target fails, runs nothing and says why
	out = filepath.Join(t.TempDir(), "out")
	if b, err = fuzz(out, "none", "FUZZ_FILTER=FuzzC"); err == nil || !strings.Contains(string(b), "fuzz-all: no target matches FUZZ_FILTER=FuzzC") {
		t.Errorf("FUZZ_FILTER=FuzzC: %v\n%s", err, b)
	}
	if _, err := os.Stat(filepath.Join(out, "calls")); err == nil {
		t.Errorf("FUZZ_FILTER=FuzzC ran targets")
	}
	cmd := exec.Command(dash, filepath.Join(root, "hack", "fuzz-all.sh"), "1s")
	cmd.Env = append(os.Environ(), "PATH="+bin+":"+os.Getenv("PATH"), "OUT="+filepath.Join(t.TempDir(), "out2"), "FUZZ_JOBS=")
	b, _ = cmd.CombinedOutput()
	if m := regexp.MustCompile(`targets for 1s each, ([0-9]+) at a time, GOMEMLIMIT=1GiB`).FindSubmatch(b); m == nil {
		t.Errorf("no default job count:\n%s", b)
	} else if n, _ := strconv.Atoi(string(m[1])); n < 1 || n > runtime.NumCPU() {
		t.Errorf("default FUZZ_JOBS=%d, want 1 to %d", n, runtime.NumCPU())
	}
	cmd = exec.Command(dash, filepath.Join(root, "hack", "fuzz-all.sh"), "-l")
	cmd.Env = append(os.Environ(), "PATH="+bin+":"+os.Getenv("PATH"))
	if l, err := cmd.Output(); err != nil {
		t.Fatal(err)
	} else if string(l) != "x/a FuzzA\nx/b FuzzB\n" {
		t.Errorf("-l lists %q", l)
	}
}

// TestFuzzAllListFails: a package whose tests do not build, a failing go list, or no targets at all must fail both -l
// and the run, not shrink the target list.
func TestFuzzAllListFails(t *testing.T) {
	dash, err := exec.LookPath("dash")
	if err != nil {
		t.Skip("dash not installed")
	}
	src, err := os.ReadFile("fuzz-all.sh")
	if err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	os.MkdirAll(filepath.Join(root, "hack"), 0o755)
	os.WriteFile(filepath.Join(root, "hack", "fuzz-all.sh"), src, 0o755)
	for name, fake := range map[string]string{
		"test build fails": `case "$1 $2" in
"list ./...") echo x/a; echo x/b ;;
"test -list") [ "$4" = x/a ] && { echo "x/a/broken_test.go:1: undefined: undefinedThing" >&2; exit 1; }; echo FuzzB ;;
*) echo "fuzz: elapsed: 1s, execs: 42 (42/sec)" ;;
esac`,
		"go list fails": `case "$1 $2" in
"list ./...") echo x/a; exit 1 ;;
"test -list") echo FuzzA ;;
*) echo "fuzz: elapsed: 1s, execs: 42 (42/sec)" ;;
esac`,
		"no targets": `case "$1 $2" in
"list ./...") echo x/a ;;
"test -list") echo TestNot; echo "ok $4 0.1s" ;;
*) echo "fuzz: elapsed: 1s, execs: 42 (42/sec)" ;;
esac`,
	} {
		bin := t.TempDir()
		os.WriteFile(filepath.Join(bin, "go"), []byte("#!/bin/sh\n"+fake+"\n"), 0o755)
		for _, arg := range []string{"-l", "1s"} {
			cmd := exec.Command(dash, filepath.Join(root, "hack", "fuzz-all.sh"), arg)
			cmd.Env = append(os.Environ(), "PATH="+bin+":"+os.Getenv("PATH"), "OUT="+filepath.Join(t.TempDir(), "out"))
			if b, err := cmd.CombinedOutput(); err == nil {
				t.Errorf("%s: fuzz-all.sh %s exited 0:\n%s", name, arg, b)
			} else if !strings.Contains(string(b), "fuzz-all: ") {
				t.Errorf("%s: fuzz-all.sh %s gave no reason:\n%s", name, arg, b)
			}
		}
	}
}

// #185, #294: the nightly fuzz run fits in a day however many targets there are, so runs don't overlap and every job
// starts within 24 h of the run (GitHub cancels a self-hosted job queued for 24 h; we assume hosted jobs alike): the
// time step gives each of the ceil(targets / max-parallel) waves 24 h / waves, less 15 min for the build and
// queueing, at most 330 min, and the concurrency group fuzz queues a run that is late anyway. A dispatch that sets a
// filter, such as a gate's run at its regression tag, has a group of its own, fuzz-filtered, and runs beside the
// nightly: in fuzz, the next nightly run would cancel it while it waits (#780). At main's count each target gets at
// least 125 min, so three nights give a target that keeps its 4 workers busy the 24 CPU-hours of the 24 h gate
// (docs/wiki/Testing-and-Gates.md).
func TestFuzzWorkflowDay(t *testing.T) {
	bash, err := exec.LookPath("bash")
	if err != nil {
		t.Skip("bash not installed")
	}
	y, err := os.ReadFile("../.github/workflows/fuzz.yml")
	if err != nil {
		t.Fatal(err)
	}
	find := func(re string) string {
		m := regexp.MustCompile(re).FindSubmatch(y)
		if m == nil {
			t.Fatalf("fuzz.yml has no match for %s", re)
		}
		return string(m[1])
	}
	// fuzz for scheduled runs and dispatches with no filter, so no two of them overlap; fuzz-filtered for the rest
	const group = `${{ github.event_name == 'workflow_dispatch' && inputs.filter != '' && 'fuzz-filtered' || 'fuzz' }}`
	if g := find(`(?m)^concurrency:\n  group: (.+?)(?: #.*)?\n  cancel-in-progress: false$`); g != group {
		t.Fatalf("the concurrency group is %s, want %s", g, group)
	}
	par, _ := strconv.Atoi(find(`(?m)^\s+max-parallel: (\d+)`))
	if par < 1 {
		t.Fatal("max-parallel is 0")
	}
	if env := find(`(?m)^\s+PAR: (\d+)\b`); env != strconv.Itoa(par) {
		t.Fatalf("the time step's PAR is %s, max-parallel %d", env, par)
	}
	// the fuzz jobs take their time and timeout from the time step
	if find(`(?m)^    timeout-minutes: (.+?)(?: #.*)?$`) != "${{ fromJSON(needs.targets.outputs.timeout) }}" ||
		find(`(?m)^\s+FUZZTIME: (.+)$`) != "${{ needs.targets.outputs.minutes }}m" {
		t.Fatal("the fuzz job's timeout-minutes or FUZZTIME is not the time step's")
	}
	m := regexp.MustCompile(`(?m)^      - id: time\n(?:        .*\n)*?        run: \|\n((?:          .*\n)+)`).FindSubmatch(y)
	if m == nil {
		t.Fatal("fuzz.yml has no time step")
	}
	script := regexp.MustCompile(`(?m)^ {10}`).ReplaceAllString(string(m[1]), "")
	// minutes runs the step as GitHub does (bash -e) for n targets, with the dispatch input in
	minutes := func(n int, in string) (mins, timeout int, err error) {
		dir := t.TempDir()
		os.WriteFile(filepath.Join(dir, "targets"), []byte(strings.Repeat("x/a FuzzA\n", n)), 0o644)
		cmd := exec.Command(bash, "-e", "-c", script)
		cmd.Env = append(os.Environ(), "RUNNER_TEMP="+dir, "GITHUB_OUTPUT="+filepath.Join(dir, "out"), "PAR="+strconv.Itoa(par), "MINUTES="+in)
		b, err := cmd.CombinedOutput()
		if err != nil {
			return 0, 0, fmt.Errorf("%v: %s", err, b)
		}
		out, _ := os.ReadFile(filepath.Join(dir, "out"))
		if _, err := fmt.Sscanf(string(out), "minutes=%d\ntimeout=%d\n", &mins, &timeout); err != nil {
			return 0, 0, fmt.Errorf("output %q: %v", out, err)
		}
		// the log shows them too: GitHub does not log what a step writes to $GITHUB_OUTPUT
		if want := fmt.Sprintf("%d targets, %d at a time: %d min each, timeout %d min\n", n, par, mins, timeout); !strings.Contains(string(b), want) {
			return 0, 0, fmt.Errorf("the step's log lacks %q: %q", want, b)
		}
		return mins, timeout, nil
	}
	for n := 1; n <= 256; n += par { // one count for each number of waves; a matrix makes at most 256 jobs
		mins, timeout, err := minutes(n, "")
		if waves := (n + par - 1) / par; err != nil || mins < 1 || mins > 330 || timeout != mins+20 || waves*(mins+15) > 24*60 {
			t.Fatalf("%d targets, %d at a time: %d min each, timeout %d, %v", n, par, mins, timeout, err)
		}
	}
	if mins, _, err := minutes(63, "10"); err != nil || mins != 10 {
		t.Errorf("a dispatch's 10 minutes gave %d: %v", mins, err)
	}
	for _, in := range []string{"0", "010", "1h", "-5", "331", "3 0"} {
		if _, _, err := minutes(63, in); err == nil {
			t.Errorf("a dispatch's %q minutes passed", in)
		}
	}
	l, _ := fuzzTargets(t)
	n := len(l)
	mins, _, err := minutes(n, "")
	t.Logf("%d targets, %d at a time: %d min each a night", n, par, mins)
	if n == 0 || err != nil || mins < 125 {
		t.Fatalf("%d targets, %d at a time get %d min each a night, so three nights give under 24 CPU-hours: %v", n, par, mins, err)
	}
}

// #550: the nightly fuzzes the one ref FUZZ_REF names, a tag held until the 24 h gate passes at its commit, so the
// nights add up there while main moves on. Both jobs check it out, so the matrix lists the tests the jobs build; a
// manual run's ref input stands in for it in both (#361).
func TestFuzzWorkflowRef(t *testing.T) {
	y, err := os.ReadFile("../.github/workflows/fuzz.yml")
	if err != nil {
		t.Fatal(err)
	}
	if !regexp.MustCompile(`(?m)^env:\n(?:  .*\n)*?  FUZZ_REF: \S+`).Match(y) {
		t.Fatal("fuzz.yml has no top-level FUZZ_REF")
	}
	co := regexp.MustCompile(`(?m)^      - uses: actions/checkout@.*\n        with: (.*)$`).FindAllSubmatch(y, -1)
	if len(co) != 2 {
		t.Fatalf("fuzz.yml has %d checkouts, want one in each of its two jobs", len(co))
	}
	for _, m := range co {
		if !strings.Contains(string(m[1]), "ref: '${{ inputs.ref || env.FUZZ_REF }}'") {
			t.Errorf("a checkout takes %s, not the ref input or FUZZ_REF", m[1])
		}
	}
}

// fuzzTargets reads the repo's fuzz tests from the source, as the "<package> <target>" lines hack/fuzz-all.sh -l prints,
// and each one's package dir in the repo.
func fuzzTargets(t *testing.T) (l, dirs []string) {
	filepath.WalkDir("..", func(p string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() && p != ".." && (strings.HasPrefix(d.Name(), ".") || d.Name() == "testdata") {
			return filepath.SkipDir
		}
		if strings.HasSuffix(p, "_test.go") {
			b, _ := os.ReadFile(p)
			dir := filepath.ToSlash(filepath.Dir(strings.TrimPrefix(p, "../")))
			for _, m := range regexp.MustCompile(`(?m)^func (Fuzz\w*)\(\w+ \*testing\.F\)`).FindAllSubmatch(b, -1) {
				l, dirs = append(l, path.Join("agentbox", dir)+" "+string(m[1])), append(dirs, dir)
			}
		}
		return nil
	})
	if len(l) == 0 {
		t.Fatal("no fuzz tests found")
	}
	return l, dirs
}

// Fuzz tests can share a name: FuzzRequest in internal/rootd, internal/approvald and internal/taskrun/gomodfilter,
// FuzzValidate in internal/keys and internal/seed, FuzzParse in internal/rootd/nl and internal/budgets. The fuzz workflow
// names each job and crasher artifact after the test and its package dir, so no two collide (upload-artifact refuses a second artifact of the same name), and the artifact holds
// only that package's testdata/fuzz/<test>/. The list step runs as GitHub does (bash -e), on the repo's own tests.
func TestFuzzWorkflowNames(t *testing.T) {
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
	find := func(re string) []string {
		m := regexp.MustCompile(re).FindStringSubmatch(string(y))
		if m == nil {
			t.Fatalf("fuzz.yml has no match for %s", re)
		}
		return m[1:]
	}
	script := regexp.MustCompile(`(?m)^ {10}`).ReplaceAllString(find(`(?m)^      - id: list\n(?:        .*\n)*?        run: \|.*\n((?:          .*\n)+)`)[0], "")
	job := find(`(?m)^  fuzz:\n(?:    .*\n)*?    name: (.+?)(?: #.*)?\n`)[0]
	art := find(`(?m)^        uses: actions/upload-artifact@.*\n        with:\n          name: (.+)\n          path: (.+)\n`)
	targets, dirs := fuzzTargets(t)
	dir := t.TempDir()
	os.MkdirAll(filepath.Join(dir, "hack"), 0o755)
	os.WriteFile(filepath.Join(dir, "hack", "fuzz-all.sh"), []byte("#!/bin/sh\n[ \"$1\" = -l ] && exec cat list\n"), 0o755)
	os.WriteFile(filepath.Join(dir, "list"), []byte(strings.Join(targets, "\n")+"\n"), 0o644)
	cmd := exec.Command(bash, "-e", "-c", script)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "RUNNER_TEMP="+dir, "GITHUB_OUTPUT="+filepath.Join(dir, "out"))
	if b, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("the list step: %v\n%s", err, b)
	}
	out, _ := os.ReadFile(filepath.Join(dir, "out"))
	var matrix []map[string]string
	if err := json.Unmarshal(bytes.TrimPrefix(bytes.TrimSpace(out), []byte("matrix=")), &matrix); err != nil || len(matrix) != len(targets) {
		t.Fatalf("the list step's matrix for %d tests: %v\n%s", len(targets), err, out)
	}
	// render fills in a ${{ matrix.<key> }} template as GitHub does
	re := regexp.MustCompile(`\$\{\{ matrix\.(\w+) \}\}`)
	render := func(s string, e map[string]string) string {
		return re.ReplaceAllStringFunc(strings.Trim(s, `'"`), func(k string) string {
			v, ok := e[re.FindStringSubmatch(k)[1]]
			if !ok {
				t.Fatalf("%s: the matrix has no %s", s, k)
			}
			return v
		})
	}
	seen := map[string]string{}
	for i, e := range matrix {
		pkg, target, _ := strings.Cut(targets[i], " ")
		if e["pkg"] != pkg || e["target"] != target {
			t.Fatalf("matrix entry %d is %v, want %s", i, e, targets[i])
		}
		if p, want := render(art[1], e), dirs[i]+"/testdata/fuzz/"+target+"/"; p != want {
			t.Errorf("%s uploads %s, want %s", targets[i], p, want)
		}
		a := render(art[0], e)
		if strings.ContainsAny(a, "\"/:<>|*?\\\r\n") {
			t.Errorf("%s: upload-artifact refuses the name %q", targets[i], a)
		}
		for _, n := range []string{"job " + render(job, e), "artifact " + a} {
			if other, ok := seen[n]; ok {
				t.Errorf("%s and %s share the %s", other, targets[i], n)
			}
			seen[n] = targets[i]
		}
	}
}

// #673: a job whose hosted runner GitHub loses leaves no log, and hack/fuzz-job.sh goes with the runner. The lost job
// runs after the fuzz jobs whatever they did, reads the run's jobs with nothing but actions: read, and names each one
// that GitHub ended with a step still in progress or pending: GitHub infra, not a hang or a crash. Its step runs as
// GitHub does (bash -e), with a fake gh that serves two pages of jobs.
func TestFuzzWorkflowLost(t *testing.T) {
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
	if !regexp.MustCompile(`(?m)^  lost:\n    needs: fuzz\n    if: always\(\)\n(?:    .*\n)*?    permissions:\n      actions: read\n    steps:\n`).Match(y) {
		t.Fatal("fuzz.yml has no lost job that runs after the fuzz jobs, always, with only actions: read")
	}
	m := regexp.MustCompile(`(?m)^      - id: lost\n(?:        .*\n)*?        run: \|\n((?:          .*\n)+)`).FindSubmatch(y)
	if m == nil || !strings.Contains(string(y), "          JOBS: repos/${{ github.repository }}/actions/runs/${{ github.run_id }}/jobs?per_page=100\n") {
		t.Fatal("fuzz.yml has no lost step that reads this run's jobs")
	}
	script := regexp.MustCompile(`(?m)^ {10}`).ReplaceAllString(string(m[1]), "")
	dir := t.TempDir()
	// a page of jobs as the API lists them: each step's status, in order
	page := func(jobs ...string) string { return `{"total_count":7,"jobs":[` + strings.Join(jobs, ",") + "]}\n" }
	job := func(id int, name, status, conclusion, steps string) string {
		return fmt.Sprintf(`{"id":%d,"name":%q,"status":%q,"conclusion":%q,"steps":%s}`, id, name, status, conclusion, steps)
	}
	steps := func(st ...string) string {
		var l []string
		for i, s := range st {
			l = append(l, fmt.Sprintf(`{"number":%d,"status":%q}`, i+1, s))
		}
		return "[" + strings.Join(l, ",") + "]"
	}
	os.WriteFile(filepath.Join(dir, "pages"), []byte(page(
		job(1, "targets", "completed", "success", steps("completed", "completed")),
		job(2, "FuzzA (x/a)", "completed", "failure", steps("completed", "completed", "completed")), // a crash
		job(3, "FuzzB (x/b)", "completed", "failure", steps("completed", "in_progress", "pending")), // lost in a step
		job(4, "FuzzC (x/c)", "completed", "cancelled", steps("completed", "completed")),
	)+page(
		job(5, "FuzzD (x/d)", "completed", "failure", steps("completed", "completed", "pending")), // lost between steps
		job(6, "FuzzE (x/e)", "completed", "skipped", "null"),
		job(7, "lost", "in_progress", "", steps("in_progress")),
	)), 0o644)
	os.WriteFile(filepath.Join(dir, "gh"), []byte("#!/bin/sh\necho \"$*\" >\"$RUNNER_TEMP/args\"\ncat \"$RUNNER_TEMP/pages\"\n"), 0o755)
	cmd := exec.Command(bash, "-e", "-c", script)
	cmd.Env = append(os.Environ(), "PATH="+dir+":"+os.Getenv("PATH"), "RUNNER_TEMP="+dir, "JOBS=repos/o/r/actions/runs/42/jobs?per_page=100")
	b, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("the lost step: %v\n%s", err, b)
	}
	if args, _ := os.ReadFile(filepath.Join(dir, "args")); string(args) != "api --paginate repos/o/r/actions/runs/42/jobs?per_page=100\n" {
		t.Errorf("gh was called with %q", args)
	}
	want := "::error::FuzzB (x/b) lost its hosted runner and left no log: GitHub infra, not a hang or a crash. Its CPU time does not count; rerun it with gh run rerun --job 3 (issue #673)\n" +
		"::error::FuzzD (x/d) lost its hosted runner and left no log: GitHub infra, not a hang or a crash. Its CPU time does not count; rerun it with gh run rerun --job 5 (issue #673)\n" +
		"fuzz: 2 of the run's jobs lost their runner\n"
	if string(b) != want {
		t.Errorf("the lost step logged\n%s\nwant\n%s", b, want)
	}
}
