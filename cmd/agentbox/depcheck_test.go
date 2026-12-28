package main

import (
	"net"
	"os"
	"path/filepath"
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
