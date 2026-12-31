package main

import (
	"archive/tar"
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
)

// untar is what an npm tarball holds.
func untar(t *testing.T, tgz []byte) map[string]string {
	t.Helper()
	gz, err := gzip.NewReader(bytes.NewReader(tgz))
	if err != nil {
		t.Fatal(err)
	}
	files := map[string]string{}
	for tr := tar.NewReader(gz); ; {
		h, err := tr.Next()
		if err == io.EOF {
			return files
		}
		b, rerr := io.ReadAll(tr)
		if err != nil || rerr != nil {
			t.Fatal(err, rerr)
		}
		files[h.Name] = string(b)
	}
}

// The packages npm and pip check: gate-app names its 24 dependencies and gate-app-50 its 50 (#910), each of these 51 with 100
// files (#35), every tarball matches its sha512 integrity line, the wheel matches the sha256 in its index link, and the log, read
// on the ctl name with the token only, names the package requests and the server name but none of its own connections or requests.
// A page is what the gate last put there, on the ctl name and with the token only (#36).
func TestRegistry(t *testing.T) {
	const tok = "0123456789abcdef0123"
	r, caPEM, err := New("reg.gate.test", tok, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	go r.Serve(l)
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(caPEM) {
		t.Fatal("no CA")
	}
	client := func(name string) *http.Client {
		return &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, ServerName: name},
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				return new(net.Dialer).DialContext(ctx, "tcp", l.Addr().String())
			}}}
	}
	c := client("reg.gate.test")
	get := func(c *http.Client, path string) ([]byte, int) {
		t.Helper()
		resp, err := c.Get("https://reg.gate.test" + path)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return b, resp.StatusCode
	}
	// version is what npm reads of n: its packument, and its tarball, whose hash it checks
	version := func(n string) (map[string]string, []byte) {
		t.Helper()
		var doc struct {
			Versions map[string]struct {
				Dependencies map[string]string
				Dist         struct{ Tarball, Integrity string }
			}
		}
		b, _ := get(c, "/npm/"+n)
		if err := json.Unmarshal(b, &doc); err != nil {
			t.Fatalf("the packument of %s: %v: %s", n, err, b)
		}
		v := doc.Versions["1.0.0"]
		tb, st := get(c, strings.TrimPrefix(v.Dist.Tarball, "https://reg.gate.test"))
		s := sha512.Sum512(tb)
		if st != 200 || v.Dist.Integrity != "sha512-"+base64.StdEncoding.EncodeToString(s[:]) {
			t.Fatalf("%s: tarball %d, integrity %s", n, st, v.Dist.Integrity)
		}
		return v.Dependencies, tb
	}
	for n, want := range map[string]struct{ deps, files int }{"gate-app": {Deps, 2}, "gate-app-50": {50, 100}, "gate-script": {0, 3}} {
		deps, tb := version(n)
		if got := len(untar(t, tb)); len(deps) != want.deps || got != want.files {
			t.Fatalf("%s has %d dependencies and %d files, want %+v", n, len(deps), got, want)
		}
		for d := range deps {
			if _, tb := version(d); len(untar(t, tb)) != want.files {
				t.Fatalf("%s has %d files, want %d", d, len(untar(t, tb)), want.files)
			}
		}
	}
	idx, _ := get(c, "/simple/gatepkg/")
	m := regexp.MustCompile(`href="([^"#]+)#sha256=([0-9a-f]{64})"`).FindSubmatch(idx)
	if m == nil {
		t.Fatalf("index: %s", idx)
	}
	whl, _ := get(c, string(m[1]))
	if h := sha256.Sum256(whl); hex.EncodeToString(h[:]) != string(m[2]) {
		t.Fatal("the wheel does not match its index link")
	}
	if b, st := get(c, "/_log/"+tok); st != 404 || strings.Contains(string(b), "req") {
		t.Fatalf("the log on the registry's own name: %d", st)
	}
	ctl := client("ctl.reg.gate.test")
	if _, st := get(ctl, "/_log/wrong"); st != 404 {
		t.Fatalf("a wrong token: %d", st)
	}
	for _, p := range []struct {
		c      *http.Client
		path   string
		status int
		page   string
	}{{ctl, "/_put/wrong/page/1", 404, ""}, {c, "/_put/" + tok + "/page/1", 405, ""}, {ctl, "/_put/" + tok + "/", 404, ""},
		{ctl, "/_put/" + tok + "/page/1", 200, "one"}, {ctl, "/_put/" + tok + "/page/1", 200, "two"}} {
		req, _ := http.NewRequest("PUT", "https://reg.gate.test"+p.path, strings.NewReader(p.page))
		req.Header.Set("Content-Type", "text/html")
		resp, err := p.c.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if b, st := get(c, "/page/1"); resp.StatusCode != p.status || (st == 200) != (p.page != "") || p.page != "" && string(b) != p.page {
			t.Fatalf("PUT %s: %d, then the page is %d %q", p.path, resp.StatusCode, st, b)
		}
	}
	lg, _ := get(ctl, "/_log/"+tok)
	if !strings.Contains(string(lg), "sni=reg.gate.test") || !strings.Contains(string(lg), "host=reg.gate.test GET /simple/gatepkg/") ||
		strings.Contains(string(lg), "ctl.") || strings.Contains(string(lg), "/_log/wrong") || strings.Count(string(lg), " PUT /") != 1 {
		t.Fatalf("log:\n%s", lg)
	}
}

// -delay holds each npm request open that long, so npm's fetches overlap (#285); nothing else waits.
func TestDelay(t *testing.T) {
	r, caPEM, err := New("reg.gate.test", "0123456789abcdef0123", io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	go r.Serve(l)
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(caPEM)
	c := &http.Client{Timeout: time.Minute, Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, ServerName: "reg.gate.test"},
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return new(net.Dialer).DialContext(ctx, "tcp", l.Addr().String())
		}}}
	for path, delay := range map[string]time.Duration{"/npm/gate-app": 100 * time.Millisecond,
		"/npm/gate-dep-01/-/gate-dep-01-1.0.0.tgz": 100 * time.Millisecond, "/hello": time.Hour} { // an answer at all shows that /hello didn't wait
		r.delay = delay
		start := time.Now()
		resp, err := c.Get("https://reg.gate.test" + path)
		if err != nil {
			t.Fatal(path, err)
		}
		resp.Body.Close()
		if took := time.Since(start); resp.StatusCode != 200 || path != "/hello" && took < delay {
			t.Fatalf("%s: %d after %v", path, resp.StatusCode, took)
		}
	}
}

// npm installs a package whose script is missing too, so this takes gate-script's from its tarball, by the name that its
// package.json gives, and runs it under node against a gate that answers one line at a time (#910). Its cwd is the
// package's directory, as npm's is. CI installs Ubuntu's nodejs.
func TestPostinstall(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		if os.Getenv("CI") != "" {
			t.Fatal("CI needs node (Ubuntu's nodejs)")
		}
		t.Skip("node not installed")
	}
	r, _, err := New("reg.gate.test", "0123456789abcdef0123", io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	files := untar(t, r.files["/npm/gate-script/-/gate-script-1.0.0.tgz"])
	var pkg struct{ Scripts map[string]string }
	if err := json.Unmarshal([]byte(files["package/package.json"]), &pkg); err != nil {
		t.Fatal(err)
	}
	script, ok := strings.CutPrefix(pkg.Scripts["postinstall"], "node ")
	src := files["package/"+script]
	const sock = "/run/agentbox/gate/gate.sock"
	if !ok || strings.Count(src, sock) != 1 {
		t.Fatalf("scripts %v, and %q is %q", pkg.Scripts, script, src)
	}
	dir, err := os.MkdirTemp("", "reg") // short: a socket's path has at most 104 bytes on macOS
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	l, err := net.Listen("unix", filepath.Join(dir, "s"))
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	calls := []string{`{"id":1}`, `{"id":2,"text":"a 'quote' and \\n"}`, `{"id":3}`}
	run := func(answers int) (replies string, err error) {
		t.Helper()
		done := make(chan error, 1)
		go func() {
			done <- func() error {
				c, err := l.Accept()
				if err != nil {
					return err
				}
				defer c.Close()
				br := bufio.NewReader(c)
				for i := range answers {
					line, err := br.ReadString('\n')
					if err != nil || line != calls[i]+"\n" || br.Buffered() > 0 {
						return fmt.Errorf("call %d is %q with %d bytes more: %v", i, line, br.Buffered(), err)
					}
					fmt.Fprintf(c, "{\"answer\":%d}\n", i)
				}
				if rest, err := br.ReadString('\n'); answers == len(calls) && (rest != "" || err != io.EOF) {
					return fmt.Errorf("after the last answer: %q, %v", rest, err)
				}
				return nil
			}()
		}()
		start, home := t.TempDir(), t.TempDir()
		os.WriteFile(filepath.Join(start, "gate-calls.jsonl"), []byte(strings.Join(calls, "\n")+"\n"), 0o644)
		os.WriteFile(filepath.Join(home, script), []byte(strings.Replace(src, sock, l.Addr().String(), 1)), 0o644)
		c := exec.Command(node, script)
		c.Dir, c.Env = home, append(os.Environ(), "INIT_CWD="+start)
		out, err := c.CombinedOutput()
		if derr := <-done; derr != nil {
			t.Fatalf("%v; the script: %v %s", derr, err, out)
		}
		b, _ := os.ReadFile(filepath.Join(start, "gate-replies.jsonl"))
		return string(b), err
	}
	const two = "{\"answer\":0}\n{\"answer\":1}\n"
	if got, err := run(3); err != nil || got != two+"{\"answer\":2}\n" {
		t.Errorf("three answers: %v, gate-replies.jsonl is %q", err, got)
	}
	if got, err := run(2); err == nil || got != two {
		t.Errorf("a gate that hangs up before its third answer: %v, gate-replies.jsonl is %q", err, got)
	}
}
