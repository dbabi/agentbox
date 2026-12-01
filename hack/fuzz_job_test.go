package hack

import (
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

// TestFuzzJob runs the fuzz workflow's fuzz step as GitHub does (bash -e) with a fake go (#337). A job whose only error
// is "context deadline exceeded", with no new input under its testdata/fuzz/, passes with a warning: go1.26.11 can
// end -fuzztime with that error (golang/go#75804). A crash fails, and so does the deadline when go test also wrote an
// input or logged a failing input: go1.26.11 returns the deadline for a crash it was minimizing. Every path logs go
// test's output, the corpus size at the start and the end, and go test's CPU time. A failure that wrote an input
// replays it once, alone, and the log says which it was (#367): a crash fails again, and a hang passes (a fuzz worker
// hung or died). The job fails either way.
func TestFuzzJob(t *testing.T) {
	bash, err := exec.LookPath("bash")
	if err != nil {
		t.Skip("bash not installed")
	}
	y, err := os.ReadFile("../.github/workflows/fuzz.yml")
	if err != nil {
		t.Fatal(err)
	}
	m := regexp.MustCompile(`(?m)^      - name: fuzz\n(?:        .*\n)*?        run: (?:\|\n((?:          .*\n)+)|(.+?)(?: #.*)?\n)`).FindSubmatch(y)
	if m == nil {
		t.Fatal("fuzz.yml has no fuzz step")
	}
	script := string(m[2])
	if m[1] != nil {
		script = regexp.MustCompile(`(?m)^ {10}`).ReplaceAllString(string(m[1]), "")
	}
	bin := t.TempDir()
	// go list prints the package dir. go test -fuzz burns some CPU, adds a corpus entry, writes INPUT if set, then prints
	// OUT and exits RC. Any other go test is a replay: it prints "replay" and exits REPLAY
	os.WriteFile(filepath.Join(bin, "go"), []byte(`#!/bin/sh
case $1 in
list) echo "$PKGDIR" ;;
test) echo "$* GOTRACEBACK=$GOTRACEBACK" >>"$PKGDIR/calls"
	case $* in *-fuzz=*) ;; *) echo replay; exit "$REPLAY" ;; esac
	i=0; while [ $i -lt 200000 ]; do i=$((i + 1)); done
	echo new >"$DIR/new"
	[ -z "$INPUT" ] || echo input >"$PKGDIR/testdata/fuzz/FuzzA/$INPUT"
	printf '%s' "$OUT"; exit "$RC" ;;
esac
`), 0o755)
	deadline := "fuzz: elapsed: 3m0s, execs: 4242 (0/sec), new interesting: 1 (total: 3)\n--- FAIL: FuzzA (180.12s)\n    context deadline exceeded\nFAIL\nexit status 1\nFAIL\tx/a\t180.164s\n"
	// what the log says after a new input's replay: it fails again, or it passes
	crash := "::error::FuzzA: 1f2e fails again when replayed alone: a crash\n"
	hang := "::error::FuzzA: 1f2e passes when replayed alone: a hang, which counts as a crash until its cause is found (issue #367)\n"
	for _, c := range []struct {
		name, out, input string
		rc, replay       int
		ok               bool
		replayed         string
	}{
		{"pass", "fuzz: elapsed: 3m0s, execs: 4242 (0/sec), new interesting: 1 (total: 3)\nPASS\nok  \tx/a\t180.352s\n", "", 0, 0, true, ""},
		{"deadline", deadline, "", 1, 0, true, ""},
		{"crash", "--- FAIL: FuzzA (1.20s)\n    --- FAIL: FuzzA (0.00s)\n        a_test.go:9: boom\n    \n    Failing input written to testdata/fuzz/FuzzA/1f2e\n    To re-run:\n    go test -run=FuzzA/1f2e\nFAIL\nexit status 1\nFAIL\tx/a\t1.3s\n", "1f2e", 1, 1, false, crash},
		// a fuzz worker ran one call past go1.26.11's 10 s watchdog, or died, on an input that passes alone
		{"hang", "--- FAIL: FuzzA (1017.99s)\n    fuzzing process hung or terminated unexpectedly: exit status 2\n    Failing input written to testdata/fuzz/FuzzA/1f2e\n    To re-run:\n    go test -run=FuzzA/1f2e\nFAIL\nexit status 1\nFAIL\tx/a\t1018.03s\n", "1f2e", 1, 0, false, hang},
		{"deadline with a new input", deadline, "1f2e", 1, 1, false, crash},
		// the time ran out while a crash was minimized, and go test could not write its input
		{"deadline after a failing input", "fuzz: minimizing 12-byte failing input file\n" + strings.Replace(deadline, "exceeded\n", "exceeded\n    open testdata/fuzz/FuzzA/1f2e: no space left on device\n", 1), "", 1, 0, false, ""},
		{"a seed's own deadline error", "failure while testing seed corpus entry: FuzzA/seed\n--- FAIL: FuzzA (0.05s)\n    --- FAIL: FuzzA (0.00s)\n        a_test.go:9: dial: context deadline exceeded\nFAIL\nexit status 1\nFAIL\tx/a\t0.1s\n", "", 1, 0, false, ""},
		{"build failure", "x/a/a_test.go:3:2: undefined: nope\nFAIL\tx/a [build failed]\n", "", 1, 0, false, ""},
	} {
		pkg, corpus := t.TempDir(), t.TempDir()
		os.MkdirAll(filepath.Join(pkg, "testdata", "fuzz", "FuzzA"), 0o755)
		os.WriteFile(filepath.Join(pkg, "testdata", "fuzz", "FuzzA", "seed"), []byte("seed"), 0o644) // a committed seed
		os.WriteFile(filepath.Join(corpus, "a"), nil, 0o644)
		os.WriteFile(filepath.Join(corpus, "b"), nil, 0o644)
		cmd := exec.Command(bash, "-e", "-c", script)
		cmd.Dir = ".." // GitHub runs the step in the checkout
		cmd.Env = append(os.Environ(), "PATH="+bin+":"+os.Getenv("PATH"), "PKG=x/a", "TARGET=FuzzA", "FUZZTIME=3m", "DIR="+corpus,
			"PKGDIR="+pkg, "OUT="+c.out, "INPUT="+c.input, "RC="+strconv.Itoa(c.rc), "REPLAY="+strconv.Itoa(c.replay), "GOTRACEBACK=")
		b, err := cmd.CombinedOutput()
		if (err == nil) != c.ok {
			t.Errorf("%s: the step exited %v, want ok=%v:\n%s", c.name, err, c.ok, b)
		}
		if warn := strings.Contains(string(b), "::warning::"); warn != (c.ok && c.rc != 0) {
			t.Errorf("%s: warning=%v:\n%s", c.name, warn, b)
		}
		calls := "test -run=^$ -fuzz=^FuzzA$ -fuzztime=3m x/a GOTRACEBACK=\n"
		if c.replayed != "" { // once, alone, and a panic or the timeout prints every goroutine's stack
			calls += "test -count=1 -run=^FuzzA$/^1f2e$ -timeout=60s x/a GOTRACEBACK=all\n"
		}
		if got, _ := os.ReadFile(filepath.Join(pkg, "calls")); string(got) != calls {
			t.Errorf("%s: go was called with %q, want %q", c.name, got, calls)
		}
		if r := regexp.MustCompile(`(?m)^replay\n(.*\n)`).FindSubmatch(b); c.replayed != "" && (r == nil || string(r[1]) != c.replayed) ||
			c.replayed == "" && strings.Contains(string(b), "::error::") {
			t.Errorf("%s: the log does not say %q after the replay:\n%s", c.name, c.replayed, b)
		}
		if !regexp.MustCompile(`corpus at start: +2 entries\n`).Match(b) || !strings.Contains(string(b), c.out) {
			t.Errorf("%s: the log lacks the corpus size at the start or go test's output:\n%s", c.name, b)
		}
		// the second times line is the children's: go test's CPU, which counts toward the 24 h gate
		tm := regexp.MustCompile(`corpus at end: +3 entries; the second line is go test's CPU time \(user, sys\):\n\d+m[\d.]+s \d+m[\d.]+s\n0m([\d.]+)s \d+m[\d.]+s\n`).FindSubmatch(b)
		if tm == nil {
			t.Errorf("%s: the log lacks the corpus size at the end or the times:\n%s", c.name, b)
		} else if user, _ := strconv.ParseFloat(string(tm[1]), 64); user < 0.02 {
			t.Errorf("%s: the times give go test %.3f s of user CPU, less than its busy loop:\n%s", c.name, user, b)
		}
	}
}
