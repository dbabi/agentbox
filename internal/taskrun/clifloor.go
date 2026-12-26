package taskrun

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"regexp"
	"syscall"
	"time"

	"golang.org/x/mod/semver"
)

// CLIBelowFloor is the word an agent CLI below its floor is refused with: in the output of the task that ends there, in
// an attach session's last line, in rootd's reply and in its alert.
const CLIBelowFloor = "cli_below_floor"

// CLIFloors is each agent CLI's lowest allowed version (§4.2, §13, #122). An older CLI, or one whose version taskrun
// can't read, never runs: agent CLIs read untrusted text, and their vendors fix ways out of them often. No file, flag or
// budget key changes a floor, so a change needs a new release, which floorVersion covers as it does the protected
// floor's lists.
//
// A floor is at least the highest version that fixes a known high or critical advisory, which hack/clifloor checks each
// night. Each is higher than that today, for what else the box needs of the CLI:
var CLIFloors = map[string]string{
	"claude":   "2.1.317", // from it on, no request carries the account's email address (#137)
	"codex":    "0.171.0", // the oldest one hack/cli-gate.sh proved requirements.toml on: an older Codex may skip one of its keys
	"opencode": "2.6.6",   // the same, for opencode.json (#164)
}

const xyz = `(?:0|[1-9][0-9]{0,8})(?:\.(?:0|[1-9][0-9]{0,8})){2}`

// version is the one form a CLI version has here: x.y.z in decimal, with no leading zeros and nothing around it.
var version = regexp.MustCompile(`^` + xyz + `$`)

// versionLines are all that each agent CLI prints for --version.
var versionLines = map[string]*regexp.Regexp{
	"claude":   regexp.MustCompile(`^(` + xyz + `) \(Claude Code\)\n?$`),
	"codex":    regexp.MustCompile(`^codex-cli (` + xyz + `)\n?$`),
	"opencode": regexp.MustCompile(`^opencode v(` + xyz + `)\n?$`),
}

// CLISeen is a CLI and the version it printed: "" for one that taskrun could not read, and for a shell, which is no
// agent CLI (sh in the task of a workbench setup, or in a test box's, and bash in an attach session).
type CLISeen struct {
	CLI     string `json:"cli"`
	Version string `json:"version"`
}

func (c CLISeen) shell() bool { return c.CLI == "sh" || c.CLI == "bash" }

// Valid reports whether c, which a task or agentboxd sent, names a CLI of this release, with a version in the one form
// or none.
func (c CLISeen) Valid() bool {
	_, ok := CLIFloors[c.CLI]
	return ok && (c.Version == "" || version.MatchString(c.Version)) || c.shell() && c.Version == ""
}

// Below reports whether c may not run: its version is lower than its floor or in no form this release reads, or it is
// an agent CLI with no floor.
func (c CLISeen) Below() bool {
	floor, ok := CLIFloors[c.CLI]
	return !c.shell() && (!ok || !version.MatchString(c.Version) || semver.Compare("v"+c.Version, "v"+floor) < 0)
}

// CheckCLI runs cli --version and compares what it prints with cli's floor. After an error the CLI must not run: the
// error says why and starts with CLIBelowFloor.
func CheckCLI(cli string) (CLISeen, error) {
	c := CLISeen{CLI: cli}
	if c.shell() {
		return c, nil
	}
	v, err := runVersion(cli)
	if err != nil {
		return c, fmt.Errorf("%s: %s: its version can't be read, so it doesn't run: %w", CLIBelowFloor, cli, err)
	}
	if c.Version = v; c.Below() {
		return c, fmt.Errorf("%s: %s is version %s, and this release runs %s or later", CLIBelowFloor, cli, v, CLIFloors[cli])
	}
	return c, nil
}

// versionWait bounds cli --version. A var for tests.
var versionWait = time.Minute

// runVersion is the version cli --version prints. It runs in an empty dir that is its HOME too, so nothing in the
// workspace, or left in an attach session's home, has a say. It writes to files, not pipes, so no process it leaves can
// hold up the read, and its process group ends with it. What it says on stderr is in the error alone, quoted: Codex
// warns there of a home in /tmp, and a CLI that may not run writes nothing to the admin's screen itself.
func runVersion(cli string) (string, error) {
	if versionLines[cli] == nil {
		return "", errors.New("this release has no floor for it")
	}
	dir, err := os.MkdirTemp("", "cli-version-")
	if err != nil {
		return "", err
	}
	defer os.RemoveAll(dir)
	home := dir + "/home"
	if err := os.Mkdir(home, 0o700); err != nil {
		return "", err
	}
	out, err := os.Create(dir + "/out")
	if err != nil {
		return "", err
	}
	defer out.Close()
	says, err := os.Create(dir + "/err")
	if err != nil {
		return "", err
	}
	defer says.Close()
	ctx, cancel := context.WithTimeout(context.Background(), versionWait)
	defer cancel()
	cmd := exec.CommandContext(ctx, cli, "--version")
	cmd.Dir, cmd.Env, cmd.Stdout, cmd.Stderr = home, append(os.Environ(), "HOME="+home, "CODEX_HOME="+home), out, says
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if err := cmd.Start(); err != nil {
		return "", err
	}
	err = cmd.Wait()
	syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
	first := func(n int, f *os.File) []byte {
		b := make([]byte, n)
		n, _ = f.ReadAt(b, 0)
		return b[:n]
	}
	if err == nil {
		b := first(128, out) // more than any version line has
		if v := parseVersion(cli, b); v != "" {
			return v, nil
		}
		err = fmt.Errorf("it printed %q", b)
	}
	if b := first(512, says); len(b) > 0 {
		err = fmt.Errorf("%w, and it said %q", err, b)
	}
	return "", err
}

// parseVersion is the version in out, cli's reply to --version, or "" when out is anything but its one line.
func parseVersion(cli string, out []byte) string {
	if re := versionLines[cli]; re != nil {
		if m := re.FindSubmatch(out); m != nil {
			return string(m[1])
		}
	}
	return ""
}
