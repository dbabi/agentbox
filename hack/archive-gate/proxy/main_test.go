package main

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync/atomic"
	"testing"
)

// TestProxy: reads of the archive pass, until the first package breaks off half way. Then nothing answers, indexes
// included, until the file is there. Everything that is no read of the archive is refused and reaches no server.
func TestProxy(t *testing.T) {
	body := strings.Repeat("x", 1000)
	var asked atomic.Int32
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		asked.Add(1)
		if !archive.MatchString(r.Host) {
			t.Errorf("a request for %s reached the archive", r.Host)
		}
		w.Header().Set("Content-Length", "1000")
		io.WriteString(w, body)
	}))
	defer up.Close()
	rt := &http.Transport{DisableKeepAlives: true, DialContext: func(ctx context.Context, n, _ string) (net.Conn, error) {
		return new(net.Dialer).DialContext(ctx, n, up.Listener.Addr().String()) // every archive host is this server
	}}
	until := filepath.Join(t.TempDir(), "back")
	p := httptest.NewServer(handler(regexp.MustCompile(`/pool/.*\.deb$`), until, rt))
	defer p.Close()
	pu, err := url.Parse(p.URL)
	if err != nil {
		t.Fatal(err)
	}
	c := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(pu), DisableKeepAlives: true}}
	get := func(u string) (int, string, error) {
		r, err := c.Get(u)
		if err != nil {
			return 0, "", err
		}
		defer r.Body.Close()
		b, err := io.ReadAll(r.Body)
		return r.StatusCode, string(b), err
	}
	const index, deb = "http://ports.ubuntu.com/ubuntu-ports/dists/resolute/InRelease", "http://us.archive.ubuntu.com/ubuntu/pool/main/h/hello/hello_1_arm64.deb"
	whole := func(when, u string) {
		t.Helper()
		if n, b, err := get(u); n != 200 || b != body || err != nil {
			t.Errorf("%s, %s: status %d, %d bytes, %v", when, u, n, len(b), err)
		}
	}
	whole("before the cut", index)
	if r, err := c.Head(deb); err != nil || r.StatusCode != 200 {
		t.Errorf("a HEAD of a package: %v, %v", r, err) // it has no body to cut
	}
	if n, b, err := get(deb); n != 200 || b != body[:500] || err == nil {
		t.Errorf("the first package: status %d, %d bytes, %v; want half of it and a broken connection", n, len(b), err)
	}
	for _, u := range []string{deb, index} {
		if n, _, err := get(u); err == nil {
			t.Errorf("while the archive is gone, %s: status %d", u, n)
		}
	}
	before := asked.Load()
	for _, u := range []string{"http://example.com/pool/x.deb", "http://ports.ubuntu.com.example.com/x", "http://ports.ubuntu.com:8080/x", "http://127.0.0.1/x"} {
		if n, _, err := get(u); n != 403 || err != nil {
			t.Errorf("%s: status %d, %v; want 403", u, n, err)
		}
	}
	if r, err := c.Post(index, "text/plain", strings.NewReader("x")); err != nil || r.StatusCode != 403 {
		t.Errorf("a POST to the archive: %v, %v; want 403", r, err)
	}
	if _, _, err := get("https://ports.ubuntu.com/"); err == nil { // a CONNECT
		t.Error("the proxy opened a tunnel")
	}
	if n := asked.Load() - before; n != 0 {
		t.Errorf("%d refused requests reached the archive", n)
	}
	if err := os.WriteFile(until, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	whole("after the file is there", deb)
	whole("after the file is there", index)
}
