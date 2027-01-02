package hack

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// TestCIApt (#883): ci-apt.sh gives the first downloads 30 seconds each. When one is cut off or fails, the first mirror,
// Azure's or AWS's (#895), leaves the runner's list and the downloads start again with no limit. A mirror that keeps up
// stays, and so does the only one. apt-get installs last, outside timeout, and only when every download worked. The
// stand-in for timeout cuts the SLOW step off while it has a limit, or the list still has both mirrors. ci.yml,
// powercut.yml, release.yml, task-image.yml and arm64-install.yml install with this script alone. host-gates.yml and
// release-gate.yml call apt-get: no pull request waits for them, and release-gate.yml checks out the last release, which
// may be older than the script.
func TestCIApt(t *testing.T) {
	dash, err := exec.LookPath("dash")
	if err != nil {
		t.Skip("dash not installed")
	}
	bin := t.TempDir()
	for name, body := range map[string]string{
		"sudo":    `exec "$@"`,
		"apt-get": `echo "apt-get $*" >> "$CALLS"`,
		"timeout": `echo "$*" >> "$CALLS"
case "$*" in *no-such-package) exit 100 ;; esac
[ "$3" != "$SLOW" ] || { [ "$1" = 0 ] && [ "$(grep -c . "$APT_MIRRORS")" != 2 ]; } || exit 124`,
	} {
		if err := os.WriteFile(filepath.Join(bin, name), []byte("#!/bin/sh\n"+body+"\n"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	const azure, rest = "http://azure.archive.ubuntu.com/ubuntu/\tpriority:1\n", "https://archive.ubuntu.com/ubuntu/\tpriority:2\n"
	const aws = "http://us-west-2.ec2.archive.ubuntu.com/ubuntu/\tpriority:1\n"
	const lists, files, install = " apt-get update\n", " apt-get install -y --download-only a b\n", "apt-get install -y a b\n"
	for _, c := range []struct {
		name, slow, list, pkgs string
		calls, left            string
		exit                   int
	}{
		{"a mirror that keeps up", "", azure + rest, "a b", "30" + lists + "30" + files + install, azure + rest, 0},
		{"slow package lists", "update", azure + rest, "a b", "30" + lists + "0" + lists + "0" + files + install, rest, 0},
		{"slow packages", "install", azure + rest, "a b", "30" + lists + "30" + files + "0" + lists + "0" + files + install, rest, 0},
		{"slow packages on AWS", "install", aws + rest, "a b", "30" + lists + "30" + files + "0" + lists + "0" + files + install, rest, 0},
		{"a slow mirror alone on the list", "install", aws, "a b", "30" + lists + "30" + files + "0" + lists + "0" + files + install, aws, 0},
		{"no mirror list", "install", "", "a b", "30" + lists + "30" + files + "0" + lists + "0" + files + install, "", 0},
		{"no such package", "", azure + rest, "no-such-package", strings.ReplaceAll("30"+lists+"30"+files+"0"+lists+"0"+files, "a b", "no-such-package"), rest, 100},
	} {
		dir := t.TempDir()
		list, calls := filepath.Join(dir, "apt-mirrors.txt"), filepath.Join(dir, "calls")
		if c.list != "" {
			if err := os.WriteFile(list, []byte(c.list), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		cmd := exec.Command(dash, append([]string{"ci-apt.sh"}, strings.Fields(c.pkgs)...)...)
		cmd.Env = append(os.Environ(), "PATH="+bin+":"+os.Getenv("PATH"), "APT_MIRRORS="+list, "CALLS="+calls, "SLOW="+c.slow)
		out, _ := cmd.CombinedOutput()
		got, _ := os.ReadFile(calls)
		left, _ := os.ReadFile(list)
		if code := cmd.ProcessState.ExitCode(); code != c.exit || string(got) != c.calls || string(left) != c.left {
			t.Errorf("%s: exit %d, want %d\ncalls:\n%swant:\n%slist:\n%swant:\n%soutput:\n%s", c.name, code, c.exit, got, c.calls, left, c.left, out)
		}
	}

	for _, f := range []string{"ci.yml", "powercut.yml", "release.yml", "task-image.yml", "arm64-install.yml"} {
		y, err := os.ReadFile("../.github/workflows/" + f)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(y), "apt-get") || !strings.Contains(string(y), "- run: hack/ci-apt.sh ") {
			t.Errorf("%s does not install its packages with hack/ci-apt.sh alone", f)
		}
	}
}
