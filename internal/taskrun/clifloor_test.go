package taskrun

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

// fakeCLI puts cli, a sh script, on a PATH that holds nothing else but the system's.
func fakeCLI(t *testing.T, cli, script string) (dir string) {
	t.Helper()
	dir = t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, cli), []byte("#!/bin/sh\n"+script+"\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+":/usr/bin:/bin")
	return dir
}

// #122: each CLI's --version is one line in one form. Anything else is no version, and then the CLI may not run.
func TestCLIVersion(t *testing.T) {
	for _, c := range []struct{ cli, out, want string }{
		{"claude", "2.1.330 (Claude Code)\n", "2.1.330"},
		{"claude", "2.1.330 (Claude Code)", "2.1.330"},
		{"claude", "0.0.0 (Claude Code)\n", "0.0.0"},
		{"codex", "codex-cli 0.171.0\n", "0.171.0"},
		{"opencode", "opencode v2.6.6\n", "2.6.6"},
		{"claude", "", ""},
		{"claude", "2.1.330\n", ""},
		{"claude", "v2.1.330 (Claude Code)\n", ""},
		{"claude", " 2.1.330 (Claude Code)\n", ""},
		{"claude", "2.1.330 (Claude Code)\n\n", ""},
		{"claude", "2.1.330 (Claude Code)\nan update is ready\n", ""},
		{"claude", "a notice\n2.1.330 (Claude Code)\n", ""},
		{"claude", "2.1 (Claude Code)\n", ""},
		{"claude", "2.1.330.1 (Claude Code)\n", ""},
		{"claude", "2.1.330-beta.1 (Claude Code)\n", ""},
		{"claude", "2.1.0330 (Claude Code)\n", ""},
		{"claude", "2.1.9999999999 (Claude Code)\n", ""},
		{"claude", "2.1.٣٣٠ (Claude Code)\n", ""},
		{"claude", "codex-cli 0.171.0\n", ""},
		{"codex", "2.1.330 (Claude Code)\n", ""},
		{"codex", "codex-cli 0.171.0 (dev)\n", ""},
		{"opencode", "opencode 2.6.6\n", ""},
		{"opencode", "opencode v2.6.6 (dev)\n", ""},
		{"opencode", "new: opencode v2.6.6\n", ""},
		{"opencode", "2.6.6\n", ""},
		{"aider", "9.9.9\n", ""},
	} {
		if got := parseVersion(c.cli, []byte(c.out)); got != c.want {
			t.Errorf("%s printed %q: version %q, want %q", c.cli, c.out, got, c.want)
		}
	}

	// the run itself: the check's own empty HOME, no config of the task's or the session's, none of what the admin typed
	// ahead, and one bounded wait. Nothing of it is left. What it says on stderr is in the error, and never on the
	// admin's screen: Codex warns there of a home in /tmp.
	tmp, typed := t.TempDir(), filepath.Join(t.TempDir(), "typed")
	t.Setenv("TMPDIR", tmp)
	if err := os.WriteFile(typed, []byte("ls\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	stdin, err := os.Open(typed)
	if err != nil {
		t.Fatal(err)
	}
	defer stdin.Close()
	defer func(f *os.File) { os.Stdin = f }(os.Stdin)
	os.Stdin = stdin
	screen, err := os.Create(filepath.Join(t.TempDir(), "screen"))
	if err != nil {
		t.Fatal(err)
	}
	defer screen.Close()
	defer func(f *os.File) { os.Stderr = f }(os.Stderr)
	os.Stderr = screen
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("CODEX_HOME", home)
	log := filepath.Join(t.TempDir(), "log")
	t.Setenv("LOG", log)
	fakeCLI(t, "claude", `echo "$*" >> "$LOG"; [ "$PWD" -ef "$HOME" ] && [ "$HOME" = "$CODEX_HOME" ] && [ "$HOME" != "`+home+`" ] && [ -z "$(cat)" ] || exit 1
echo a warning >&2; echo "2.1.330 (Claude Code)"`)
	if s, err := CheckCLI("claude"); err != nil || s != (CLISeen{"claude", "2.1.330"}) {
		t.Errorf("%+v, %v", s, err)
	}
	if b, _ := os.ReadFile(log); string(b) != "--version\n" {
		t.Errorf("ran with the arguments %q", b)
	}
	old := versionWait
	defer func() { versionWait = old }()
	alive := filepath.Join(t.TempDir(), "alive")
	t.Setenv("ALIVE", alive)
	if err := syscall.Mkfifo(alive, 0o600); err != nil {
		t.Fatal(err)
	}
	fifo, err := syscall.Open(alive, syscall.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer syscall.Close(fifo)
	for name, c := range map[string]struct{ script, version, err string }{
		"below its floor":              {`echo "2.1.316 (Claude Code)"`, "2.1.316", "cli_below_floor: claude is version 2.1.316, and this release runs 2.1.317 or later"},
		"a version, then exit 1":       {`echo "2.1.330 (Claude Code)"; exit 1`, "", "exit status 1"},
		"a reason on stderr, exit 1":   {`printf "\033[2Jno libfoo" >&2; exit 1`, "", `exit status 1, and it said "\x1b[2Jno libfoo"`},
		"no version":                   {`echo hello; echo a warning >&2`, "", `it printed "hello\n", and it said "a warning\n"`},
		"more than a version":          {`echo "2.1.330 (Claude Code)"; yes | head -c 100000`, "", `it printed "2.1.330 (Claude Code)\ny\n`},
		"a run that doesn't end":       {`echo "2.1.330 (Claude Code)"; sleep 60`, "", "signal: killed"},
		"a child that keeps the pipe":  {`echo "2.1.330 (Claude Code)"; sleep 60 & exit 0`, "2.1.330", ""},
		"a run whose child won't stop": {`trap "" TERM; sleep 60 & wait`, "", "signal: killed"},
	} {
		versionWait = 30 * time.Second
		if strings.Contains(c.err, "killed") {
			versionWait = 200 * time.Millisecond
		}
		fakeCLI(t, "claude", `exec 3>"$ALIVE"; `+c.script)
		start := time.Now()
		s, err := CheckCLI("claude")
		for errors.Is(err, context.DeadlineExceeded) && versionWait < 10*time.Second { // it was over before the run began: the machine stood still
			versionWait *= 2
			s, err = CheckCLI("claude")
		}
		if s != (CLISeen{"claude", c.version}) || (err == nil) != (c.err == "") || err != nil && (!strings.HasPrefix(err.Error(), "cli_below_floor: claude") || !strings.Contains(err.Error(), c.err) || strings.HasSuffix(err.Error(), `said ""`)) {
			t.Errorf("%s: %+v, %v", name, s, err)
		}
		if d := time.Since(start); d > 20*time.Second {
			t.Errorf("%s: took %v", name, d)
		}
		// each process of the run holds the FIFO open: a read finds its end once none is left
		for end := time.Now().Add(10 * time.Second); ; time.Sleep(10 * time.Millisecond) {
			if n, err := syscall.Read(fifo, make([]byte, 1)); n == 0 && err == nil {
				break
			} else if time.Now().After(end) {
				t.Fatalf("%s: a process of the run is left (%v)", name, err)
			}
		}
	}
	if left, err := os.ReadDir(tmp); err != nil || len(left) > 0 {
		t.Errorf("the check left %v (%v)", left, err)
	}
	if b, err := os.ReadFile(screen.Name()); err != nil || len(b) > 0 {
		t.Errorf("the check showed %q (%v)", b, err)
	}
	t.Setenv("PATH", t.TempDir())
	if s, err := CheckCLI("codex"); err == nil || s != (CLISeen{"codex", ""}) || !strings.Contains(err.Error(), "executable file not found") {
		t.Errorf("no codex at all: %+v, %v", s, err)
	}
	if s, err := CheckCLI("aider"); err == nil || s != (CLISeen{"aider", ""}) || !strings.Contains(err.Error(), "no floor") {
		t.Errorf("a CLI with no floor: %+v, %v", s, err)
	}
	for _, sh := range []string{"sh", "bash"} { // no agent CLI: nothing to check
		if s, err := CheckCLI(sh); err != nil || s != (CLISeen{sh, ""}) {
			t.Errorf("%s: %+v, %v", sh, s, err)
		}
	}
}

// #122: every agent CLI has a floor in the one form versions have, and a --version line this release reads. What taskrun
// sends is checked again by agentboxd and rootd: a CLI they know, with a version in that form or none.
func TestCLIFloors(t *testing.T) {
	if len(CLIFloors) != len(versionLines) {
		t.Errorf("%d floors and %d version lines", len(CLIFloors), len(versionLines))
	}
	for cli, floor := range CLIFloors {
		if !version.MatchString(floor) || versionLines[cli] == nil {
			t.Errorf("%s: floor %q, version line %v", cli, floor, versionLines[cli])
		}
		if (CLISeen{cli, floor}).Below() {
			t.Errorf("%s is below its floor at the floor", cli)
		}
	}
	for _, c := range []struct {
		s            CLISeen
		valid, below bool
	}{
		{CLISeen{"claude", "2.1.317"}, true, false},
		{CLISeen{"claude", "2.1.1000"}, true, false}, // numbers, not text
		{CLISeen{"claude", "10.0.0"}, true, false},
		{CLISeen{"claude", "2.1.316"}, true, true},
		{CLISeen{"claude", "2.0.999"}, true, true},
		{CLISeen{"codex", "0.170.999"}, true, true},
		{CLISeen{"opencode", "2.6.5"}, true, true},
		{CLISeen{"claude", ""}, true, true},
		{CLISeen{"claude", "2.1.317-rc.1"}, false, true},
		{CLISeen{"claude", "v2.1.330"}, false, true},
		{CLISeen{"claude", "2.1.330\n"}, false, true},
		{CLISeen{"claude", "99"}, false, true},
		{CLISeen{"aider", "9.9.9"}, false, true},
		{CLISeen{"aider", ""}, false, true},
		{CLISeen{"", ""}, false, true},
		{CLISeen{"sh", ""}, true, false},
		{CLISeen{"bash", ""}, true, false},
		{CLISeen{"sh", "9.9.9"}, false, false},
	} {
		if v, b := c.s.Valid(), c.s.Below(); v != c.valid || b != c.below {
			t.Errorf("%+v: valid %v, below %v; want %v, %v", c.s, v, b, c.valid, c.below)
		}
	}
}

// FuzzCLIVersion: whatever a CLI prints, taskrun reads a version in the one form or none, and only from a line that
// holds it whole.
func FuzzCLIVersion(f *testing.F) {
	for _, s := range []string{"2.1.330 (Claude Code)\n", "codex-cli 0.171.0\n", "2.1.316 (Claude Code)", "2.1.330-beta.1 (Claude Code)\n",
		"v2.1.330\n", "2.1.330 (Claude Code)\nmore\n", "\x1b[1m2.1.330 (Claude Code)\n", "2.1.00 (Claude Code)", "codex-cli 0.171.0\r\n", "opencode v2.6.6\n", ""} {
		f.Add("claude", []byte(s))
		f.Add("codex", []byte(s))
		f.Add("opencode", []byte(s))
	}
	f.Fuzz(func(t *testing.T, cli string, out []byte) {
		v := parseVersion(cli, out)
		s := CLISeen{cli, v}
		if v == "" {
			if !s.Below() && cli != "sh" && cli != "bash" {
				t.Fatalf("%q printed %q, no version, and may run", cli, out)
			}
			return
		}
		if !version.MatchString(v) || !s.Valid() || strings.Count(string(out), v) != 1 {
			t.Fatalf("%q printed %q: version %q", cli, out, v)
		}
		if line := strings.TrimSuffix(string(out), "\n"); line != v+" (Claude Code)" && line != "codex-cli "+v && line != "opencode v"+v {
			t.Fatalf("%q printed %q: version %q from another line", cli, out, v)
		}
	})
}
