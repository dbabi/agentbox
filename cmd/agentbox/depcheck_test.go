package main

import (
	"errors"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"agentbox/internal/depreport"
)

// #35: depcheck writes one report of two trees, which rootd takes, and nothing else. After an error, or where it sees a network, it
// writes nothing on stdout and fails.
func TestDepcheck(t *testing.T) {
	base, snap := t.TempDir(), t.TempDir()
	at := filepath.Join(snap, "node_modules", "a", "x.js")
	if err := os.MkdirAll(filepath.Dir(at), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(at, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	lo := net.Interface{Name: "lo", Flags: net.FlagUp | net.FlagLoopback}
	for _, c := range []struct {
		name string
		args []string
		ifs  []net.Interface
		err  string
	}{
		{"in its unit", []string{"--base", base, "--snapshot", snap, "--cache", t.TempDir()}, []net.Interface{lo}, ""},
		{"with no cache", []string{"--base", base, "--snapshot", snap}, []net.Interface{lo}, ""},
		{"on the host", []string{"--base", base, "--snapshot", snap}, []net.Interface{lo, {Name: "eth0"}}, "it sees network interface eth0"},
		{"with no such tree", []string{"--base", base, "--snapshot", filepath.Join(snap, "none")}, []net.Interface{lo}, "no such file"},
		{"with no base", []string{"--snapshot", snap}, []net.Interface{lo}, "--base and --snapshot are required"},
		{"with no snapshot", []string{"--base", base}, []net.Interface{lo}, "--base and --snapshot are required"},
	} {
		t.Run(c.name, func(t *testing.T) {
			defer func(f func() ([]net.Interface, error)) { netInterfaces = f }(netInterfaces)
			netInterfaces = func() ([]net.Interface, error) { return c.ifs, nil }
			out, err := stdout(t, func() error { return run(append([]string{"depcheck"}, c.args...)) })
			if c.err != "" {
				if err == nil || !strings.Contains(err.Error(), c.err) || len(out) > 0 {
					t.Fatalf("%v, want %q; stdout: %s", err, c.err, out)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			r, err := depreport.Parse(out)
			if err != nil || len(r.High) != 1 || r.High[0].Dir != "node_modules/a" || r.High[0].Class != depreport.NewCode {
				t.Fatalf("%v: %s", err, out)
			}
		})
	}
}

// #964: with --history it writes the lists of the git dirs instead, by the same rules. The trees may be named from where it runs.
func TestDepcheckHistory(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)
	git := func(args ...string) string {
		t.Helper()
		// without maintenance: a commit leaves it running in the background, and it keeps objects/maintenance.lock for a moment
		c := exec.Command("git", append([]string{"-C", "snap", "-c", "user.name=T", "-c", "user.email=t@x", "-c", "maintenance.auto=false"}, args...)...)
		c.Env = append(os.Environ(), "GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_NOSYSTEM=1")
		out, err := c.CombinedOutput()
		if err != nil {
			t.Fatalf("git %q: %v\n%s", args, err, out)
		}
		return strings.TrimSpace(string(out))
	}
	if err := errors.Join(os.Mkdir("base", 0o755), os.Mkdir("snap", 0o755)); err != nil {
		t.Fatal(err)
	}
	git("init", "-q", "-b", "main")
	var ids []string
	for _, message := range []string{"one", "two", "three"} {
		git("commit", "-q", "--allow-empty", "-m", message)
		ids = append(ids, git("rev-parse", "HEAD"))
	}
	lo := net.Interface{Name: "lo", Flags: net.FlagUp | net.FlagLoopback}
	trees := []string{"--base", "base", "--snapshot", "snap"}
	for _, c := range []struct {
		name            string
		args            []string
		ifs             []net.Interface
		listed, covered int64
		err             string
	}{
		{"all of them", []string{"--history"}, nil, 3, 0, ""},
		{"with two that are cleared", []string{"--history", "--cleared", ids[0] + "," + ids[1]}, nil, 1, 2, ""},
		{"on the host", []string{"--history"}, []net.Interface{{Name: "eth0"}}, 0, 0, "it sees network interface eth0"},
		{"with Go modules", []string{"--history", "--cache", dir}, nil, 0, 0, "--cache is for the packages"},
		{"for the packages", []string{"--cleared", ids[0]}, nil, 0, 0, "--cleared for --history"},
		{"with no such tree", []string{"--history", "--snapshot", "none"}, nil, 0, 0, "no such file"},
	} {
		t.Run(c.name, func(t *testing.T) {
			defer func(f func() ([]net.Interface, error)) { netInterfaces = f }(netInterfaces)
			netInterfaces = func() ([]net.Interface, error) { return append(c.ifs, lo), nil }
			out, err := stdout(t, func() error { return run(slices.Concat([]string{"depcheck"}, trees, c.args)) })
			if c.err != "" {
				if err == nil || !strings.Contains(err.Error(), c.err) || len(out) > 0 {
					t.Fatalf("%v, want %q; stdout: %s", err, c.err, out)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			h, err := depreport.ParseHistory(out, []string{".git"})
			if err != nil {
				t.Fatalf("%v: %s", err, out)
			}
			if d := h.Dirs[0]; d.Alone.Commits != 0 || d.Other.Commits != c.listed || d.Covered != c.covered || !strings.Contains(d.Other.Text, "commit "+ids[2]+"\n") {
				t.Errorf("%s", out)
			}
		})
	}
}
