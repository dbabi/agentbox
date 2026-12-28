package taskenv

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"

	"agentbox/internal/rootd/resolve"
)

func TestEnv(t *testing.T) {
	on := Env(true, "corp.example/*")
	for _, want := range []string{"GOPROXY=http://127.0.0.1:8083,https://proxy.golang.org,direct", "GOSUMDB=sum.golang.org",
		"GOTOOLCHAIN=local", "GOPRIVATE=corp.example/*", "HTTPS_PROXY=http://127.0.0.1:8080", "https_proxy=http://127.0.0.1:8080",
		"NO_PROXY=127.0.0.1,localhost,::1", "no_proxy=127.0.0.1,localhost,::1", "npm_config_audit=false",
		"npm_config_fund=false", "npm_config_update_notifier=false", "NO_UPDATE_NOTIFIER=1", "PIP_DISABLE_PIP_VERSION_CHECK=1"} {
		if !slices.Contains(on, want) {
			t.Errorf("with proxy.golang.org: no %s in %q", want, on)
		}
	}
	off := Env(false, "")
	for name, env := range map[string][]string{"a task": on, "an attach session": off} {
		if !slices.Contains(env, "PYTHONPYCACHEPREFIX=/tmp/pycache") {
			t.Errorf("Python writes its bytecode into the workspace in %s: %q", name, env)
		}
	}
	if s := strings.Join(off, " "); strings.Contains(s, ":8083") {
		t.Errorf("without proxy.golang.org, an env entry names the Go module filter: %s", s)
	}
	if !slices.Contains(off, "GOPROXY=off") || !slices.Contains(off, "GOTOOLCHAIN=local") {
		t.Errorf("without proxy.golang.org: %q", off)
	}
	for _, e := range append(on, off...) {
		k, _, _ := strings.Cut(e, "=")
		if slices.Contains(Unset, k) || (k == "GOSUMDB" && slices.Contains(off, e)) || (k == "GOPRIVATE" && slices.Contains(off, e)) {
			t.Errorf("sets %s", e)
		}
	}
	if a := PodmanArgs(false, ""); a[0] != "-e" || len(a) != 2*len(off) {
		t.Errorf("PodmanArgs: %q", a)
	}
}

// #445: the filter GOPROXY needs proxy.golang.org:443 alone, the cache both deputy hosts, each on the agent's own list:
// a fill reads sum.golang.org too.
func TestGoCache(t *testing.T) {
	dir := t.TempDir()
	for a, l := range map[string]string{"ga": "proxy.golang.org:443\nsum.golang.org:443\n", "gb": "proxy.golang.org:443\n",
		"gc": "sum.golang.org:443\n", "gd": "proxy.golang.org:443\nsum.golang.org:8443\n"} {
		os.WriteFile(filepath.Join(dir, a+".list"), []byte(l), 0o644)
	}
	l, err := resolve.LoadLists(dir)
	if err != nil {
		t.Fatal(err)
	}
	for a, want := range map[string][2]bool{"ga": {true, true}, "gb": {true, false}, "gc": {false, false}, "gd": {true, false}, "ge": {false, false}} {
		if got := [2]bool{l.Allowed("proxy", a, GoProxyEntry), GoCache(l, a)}; got != want {
			t.Errorf("%s: filter GOPROXY, cache %v, want %v", a, got, want)
		}
	}
}

// #282: go.private.set under rootd's umask 0077 leaves the egress dir 0755 and the file 0644, for the proxy to read.
func TestGoPrivateModeUnderRootdUmask(t *testing.T) {
	defer syscall.Umask(syscall.Umask(0o077))
	dir := filepath.Join(t.TempDir(), "egress")
	if _, err := WriteGoPrivate(dir, "ga", "corp.example/*"); err != nil {
		t.Fatal(err)
	}
	if fi, err := os.Stat(dir); err != nil || fi.Mode().Perm() != 0o755 {
		t.Fatalf("egress dir %v %v, want 0755", fi.Mode(), err)
	}
	if fi, err := os.Stat(filepath.Join(dir, "ga.goprivate")); err != nil || fi.Mode().Perm() != 0o644 {
		t.Fatalf("ga.goprivate %v %v, want 0644", fi.Mode(), err)
	}
}

func TestGoPrivate(t *testing.T) {
	for _, ok := range []string{"", "corp.example/*", "corp.example/*,git.corp.example/team/?x,[a-c].example"} {
		if err := ValidGoPrivate(ok); err != nil {
			t.Errorf("%q: %v", ok, err)
		}
	}
	for _, bad := range []string{",", "a,,b", "a b", "corp.example/[", "x\n", "x;rm", "é.example", strings.Repeat("a", MaxPrivate+1)} {
		if ValidGoPrivate(bad) == nil {
			t.Errorf("%q passes", bad)
		}
	}
	dir := t.TempDir()
	if c, err := WriteGoPrivate(dir, "ga", "corp.example/*"); !c || err != nil {
		t.Fatal(c, err)
	}
	if c, err := WriteGoPrivate(dir, "ga", "corp.example/*"); c || err != nil {
		t.Fatal("rewrite of the same patterns:", c, err)
	}
	if _, err := WriteGoPrivate(dir, "../x", "a"); err == nil {
		t.Fatal("bad agent name accepted")
	}
	os.WriteFile(filepath.Join(dir, "gb.list"), []byte("proxy.golang.org:443\n"), 0o644)
	a, err := ForAgent(dir, "ga")
	if err != nil || !slices.Contains(a, "GOPROXY=off") || !slices.Contains(a, "GOPRIVATE=corp.example/*") {
		t.Fatalf("ga: %q %v", a, err)
	}
	if a, _ := ForAgent(dir, "gb"); !slices.Contains(a, "GOSUMDB=sum.golang.org") || slices.ContainsFunc(a, func(s string) bool { return strings.HasPrefix(s, "GOPRIVATE=") }) {
		t.Fatalf("gb: %q", a)
	}
	os.WriteFile(filepath.Join(dir, "ga.goprivate"), []byte("a b\n"), 0o644) // hand-edited: never reaches the env
	if _, err := ForAgent(dir, "ga"); err == nil {
		t.Fatal("an invalid .goprivate file reached the env")
	}
	if c, err := WriteGoPrivate(dir, "ga", ""); !c || err != nil {
		t.Fatal("clear:", c, err)
	}
	if _, err := os.Stat(filepath.Join(dir, "ga.goprivate")); !os.IsNotExist(err) {
		t.Fatal("clear left the file")
	}
}

// The image's resolv.conf is the one this package names.
func TestImageResolvConf(t *testing.T) {
	b, err := os.ReadFile("../../image/task/resolv.conf")
	if err != nil || string(b) != ResolvConf {
		t.Fatalf("image/task/resolv.conf: %q %v", b, err)
	}
}
