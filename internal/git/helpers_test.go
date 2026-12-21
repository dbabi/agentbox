package git

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"io/fs"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

// TestMain doubles as the pre-receive hook: the test repos' hooks dir holds a script that runs this binary with
// AGENTBOX_TEST_HOOK=1, so a real git push runs Hook as git runs it on the box.
func TestMain(m *testing.M) {
	if os.Getenv("AGENTBOX_TEST_HOOK") == "1" {
		os.Exit(Hook(os.Stdin, os.Stdout, os.Stderr, os.Getenv, time.Now()))
	}
	os.Exit(m.Run())
}

// hooksDir writes a hooks dir whose pre-receive runs this test binary as the hook.
func hooksDir(t *testing.T) string {
	t.Helper()
	d := t.TempDir()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	script := "#!/bin/sh\nAGENTBOX_TEST_HOOK=1 exec '" + exe + "'\n"
	if err := os.WriteFile(filepath.Join(d, "pre-receive"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	return d
}

// shortDir is a temp dir with a short path: a Unix socket path must fit in 104 bytes on macOS.
func shortDir(t *testing.T) string {
	t.Helper()
	d, err := os.MkdirTemp("/tmp", "agb")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(d) })
	return d
}

// fake is a line server on a Unix socket that records each request and answers with reply. maxLine, if set, is
// rootd's line cap: a longer line closes the connection unanswered, as rootd's serve does.
type fake struct {
	mu      sync.Mutex
	reqs    []map[string]any
	reply   func(map[string]any) map[string]any
	path    string
	maxLine int
}

// set replaces reply and maxLine while the fake serves: under its lock, which its connections take to read them.
func (f *fake) set(reply func(map[string]any) map[string]any, maxLine int) {
	f.mu.Lock()
	f.reply, f.maxLine = reply, maxLine
	f.mu.Unlock()
}

func newFake(t *testing.T, name string, reply func(map[string]any) map[string]any) *fake {
	t.Helper()
	f := &fake{reply: reply, path: filepath.Join(shortDir(t), name)}
	l, err := net.Listen("unix", f.path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				br := bufio.NewReader(c)
				for {
					line, err := br.ReadBytes('\n')
					if err != nil {
						return
					}
					f.mu.Lock()
					reply, maxLine := f.reply, f.maxLine
					f.mu.Unlock()
					if maxLine > 0 && len(line) > maxLine {
						return
					}
					var m map[string]any
					json.Unmarshal(line, &m)
					f.mu.Lock()
					f.reqs = append(f.reqs, m)
					f.mu.Unlock()
					b, _ := json.Marshal(reply(m))
					c.Write(append(b, '\n'))
				}
			}()
		}
	}()
	return f
}

// seen is the recorded requests whose key k is v.
func (f *fake) seen(k, v string) []map[string]any {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []map[string]any
	for _, r := range f.reqs {
		if r[k] == v {
			out = append(out, r)
		}
	}
	return out
}

func ack(map[string]any) map[string]any { return map[string]any{"ok": true} }

// gitIn runs git in dir with a fixed identity and returns its combined output.
func gitIn(t *testing.T, dir string, args ...string) string {
	t.Helper()
	out, err := gitTry(dir, nil, args...)
	if err != nil {
		t.Fatalf("git %s: %v\n%s", strings.Join(args, " "), err, out)
	}
	return strings.TrimSpace(out)
}

func gitTry(dir string, env []string, args ...string) (string, error) {
	c := exec.Command("git", args...)
	c.Dir = dir
	c.Env = append(Env(append(Ident, "GIT_AUTHOR_DATE=1700000000 +0000", "GIT_COMMITTER_DATE=1700000000 +0000")...), env...)
	out, err := c.CombinedOutput()
	return string(out), err
}

// work is a fresh work tree with one commit of file name holding body.
func work(t *testing.T, name, body string) string {
	t.Helper()
	d := t.TempDir()
	gitIn(t, d, "init", "-q", "-b", "main")
	commit(t, d, name, body)
	return d
}

func commit(t *testing.T, d, name, body string) string {
	t.Helper()
	if err := os.WriteFile(filepath.Join(d, name), []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	gitIn(t, d, "add", name)
	gitIn(t, d, "commit", "-q", "-m", "add "+name)
	return gitIn(t, d, "rev-parse", "HEAD")
}

// waitMaintenance is a cleanup that waits, before t's temp dirs go, until git's automatic maintenance is done in every
// repo under dir (#801). After a push receive-pack runs `git maintenance run --auto --detach`, and since git 2.54 that
// repacks geometrically, so two pushes' small packs get merged: in the background, after the push returned. The
// maintenance holds objects/maintenance.lock from before it detaches until it is done, so a repo without the file has
// no writer left. A minute is far past any repack of a test's few packs; past it a lock nothing removes fails the test.
func waitMaintenance(t *testing.T, dir string) {
	t.Cleanup(func() {
		for end := time.Now().Add(time.Minute); ; time.Sleep(10 * time.Millisecond) {
			var held []string
			filepath.WalkDir(dir, func(p string, e fs.DirEntry, err error) error {
				if err == nil && e.Name() == "maintenance.lock" {
					held = append(held, p)
				}
				return nil
			})
			if len(held) == 0 {
				return
			}
			if time.Now().After(end) {
				t.Errorf("git maintenance still holds %q after a minute", held)
				return
			}
		}
	})
}

// emfile fails its first n accepts with EMFILE, as accept4 does when agentbox-git's descriptor table is full.
type emfile struct {
	net.Listener
	n int
}

func (f *emfile) Accept() (net.Conn, error) {
	if f.n > 0 {
		f.n--
		return nil, &net.OpError{Op: "accept", Net: "unix", Err: os.NewSyscallError("accept4", syscall.EMFILE)}
	}
	return f.Listener.Accept()
}

// #530: svc-git.sock's accept that fails for want of a descriptor backs off and retries (§2.1). ServeControl returned
// the error, and that ended agentbox-git.
func TestServeControlAcceptRetry(t *testing.T) {
	s := &Server{Root: t.TempDir(), Peer: func(net.Conn) (uint32, error) { return 0, nil }}
	if err := s.Open(); err != nil {
		t.Fatal(err)
	}
	defer s.store.Close()
	p := filepath.Join(shortDir(t), "svc.sock")
	l, err := net.Listen("unix", p)
	if err != nil {
		t.Fatal(err)
	}
	errc := make(chan error, 1)
	go func() { errc <- s.ServeControl(&emfile{l, 3}) }()
	c, err := net.Dial("unix", p)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.Write([]byte(`{"call":"list"}` + "\n"))
	c.SetReadDeadline(time.Now().Add(5 * time.Second))
	if line, err := bufio.NewReader(c).ReadBytes('\n'); err != nil || !bytes.Contains(line, []byte(`"ok":true`)) {
		t.Fatalf("svc-git.sock after EMFILE: %q %v", line, err)
	}
	l.Close()
	if err := <-errc; !errors.Is(err, net.ErrClosed) {
		t.Fatalf("ServeControl returned %v, want the listener closed", err)
	}
}
