package fetch

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"agentbox/internal/llm"
)

var body = bytes.Repeat([]byte("weights "), 8192)

func sum(b []byte) string { h := sha256.Sum256(b); return hex.EncodeToString(h[:]) }

// host is a TLS test server on 127.0.0.1, which is a private address: a client may reach it only when it is the one
// address the client allows, as a test's own server.
func host(t *testing.T, h http.HandlerFunc) (*httptest.Server, *x509.CertPool) {
	t.Helper()
	srv := httptest.NewTLSServer(h)
	t.Cleanup(srv.Close)
	roots := x509.NewCertPool()
	roots.AddCert(srv.Certificate())
	return srv, roots
}

func addr(s *httptest.Server) string { return strings.TrimPrefix(s.URL, "https://") }

// The fetch (#287) streams the pinned bytes into the stage dir and leaves them there as llm.Staged, and only when their
// size and hash are the pin's; a staged file that already verifies is kept, and nothing is fetched again.
func TestFetch(t *testing.T) {
	var gets atomic.Int64
	srv, roots := host(t, func(w http.ResponseWriter, r *http.Request) {
		gets.Add(1)
		w.Header().Set("Content-Length", strconv.Itoa(len(body)))
		w.Write(body)
	})
	dir := t.TempDir()
	c := Client(roots, addr(srv))
	if err := fetch(context.Background(), c, srv.URL+"/m.gguf", dir, int64(len(body)), sum(body)); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(filepath.Join(dir, llm.Staged))
	if err != nil || !bytes.Equal(got, body) {
		t.Fatalf("staged: %v, same bytes %v", err, bytes.Equal(got, body))
	}
	if _, err := os.Stat(filepath.Join(dir, ".part")); !os.IsNotExist(err) {
		t.Errorf("part file left: %v", err)
	}
	if err := fetch(context.Background(), c, srv.URL+"/m.gguf", dir, int64(len(body)), sum(body)); err != nil || gets.Load() != 1 {
		t.Errorf("a verified staged file fetched again: %v, %d GETs", err, gets.Load())
	}
}

// Every connection's address is checked after resolution, a redirect's too (#287): the test's own server may be
// reached, but its redirect to another 127.0.0.1 port, to localhost (which resolves there) or to http:// is refused
// before any byte reaches that server, as an outside failure. So is the first address when nothing allows it.
func TestFetchRedirect(t *testing.T) {
	var hit atomic.Int64
	other, _ := host(t, func(w http.ResponseWriter, r *http.Request) { hit.Add(1); w.Write(body) })
	_, port, _ := strings.Cut(addr(other), ":")
	for _, target := range []string{other.URL + "/m.gguf", "https://localhost:" + port + "/m.gguf", "http://127.0.0.1:" + port + "/m.gguf"} {
		srv, roots := host(t, func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, target, http.StatusFound) })
		dir := t.TempDir()
		err := fetch(context.Background(), Client(roots, addr(srv)), srv.URL+"/m.gguf", dir, int64(len(body)), sum(body))
		var o *Outside
		if !errors.As(err, &o) || !strings.Contains(err.Error(), "private range") && !strings.Contains(err.Error(), "https only") {
			t.Errorf("redirect to %s: %v, want an outside refusal", target, err)
		}
		if _, err := os.Stat(filepath.Join(dir, llm.Staged)); !os.IsNotExist(err) {
			t.Errorf("redirect to %s: staged a file", target)
		}
	}
	if hit.Load() != 0 {
		t.Errorf("the redirect target got %d requests", hit.Load())
	}
	srv, roots := host(t, func(w http.ResponseWriter, r *http.Request) { w.Write(body) })
	err := fetch(context.Background(), Client(roots, ""), srv.URL+"/m.gguf", t.TempDir(), int64(len(body)), sum(body))
	if o := (*Outside)(nil); !errors.As(err, &o) || !strings.Contains(err.Error(), "private range") {
		t.Errorf("127.0.0.1 with nothing allowed: %v", err)
	}
}

// What the host sends that is not the pin is an outside failure and stages nothing (#287): another status, a length
// that is not the pin's, a body past the pinned size (cut one byte after it) or short of it, other bytes of the pinned
// size, and a body that stalls. An http:// URL is refused before any request.
func TestFetchRefusals(t *testing.T) {
	other := bytes.Clone(body)
	other[0] ^= 1
	for _, tc := range []struct {
		name string
		h    http.HandlerFunc
		want string
	}{
		{"404", func(w http.ResponseWriter, r *http.Request) { http.NotFound(w, r) }, "404"},
		{"a length that is not the pin's", func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Length", strconv.Itoa(len(body)+1))
			w.Write(append(bytes.Clone(body), 'x'))
		}, "sends"},
		{"more bytes, no length", func(w http.ResponseWriter, r *http.Request) {
			w.(http.Flusher).Flush() // chunked: no Content-Length
			w.Write(body)
			w.Write([]byte("more"))
		}, "more than"},
		{"short, no length", func(w http.ResponseWriter, r *http.Request) { w.(http.Flusher).Flush(); w.Write(body[1:]) }, "only"},
		{"other bytes", func(w http.ResponseWriter, r *http.Request) { w.Write(other) }, "SHA-256"},
		{"a stall", func(w http.ResponseWriter, r *http.Request) {
			w.(http.Flusher).Flush()
			w.Write(body[:100])
			w.(http.Flusher).Flush()
			<-r.Context().Done()
		}, "no byte in"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			stall = 300 * time.Millisecond
			defer func() { stall = 2 * time.Minute }()
			srv, roots := host(t, tc.h)
			dir := t.TempDir()
			err := fetch(context.Background(), Client(roots, addr(srv)), srv.URL+"/m.gguf", dir, int64(len(body)), sum(body))
			var o *Outside
			if !errors.As(err, &o) || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("%v, want an outside failure with %q", err, tc.want)
			}
			if left, _ := os.ReadDir(dir); len(left) != 0 {
				t.Errorf("left in the stage dir: %v", left)
			}
		})
	}
	if err := fetch(context.Background(), Client(nil, ""), "http://example.com/m.gguf", t.TempDir(), 1, sum(nil)); err == nil || !strings.Contains(err.Error(), "https only") {
		t.Errorf("http URL: %v", err)
	}
}

// A stage dir the fetch can't write is the box's own failure, not the host's: the unit fails, and that alerts.
func TestFetchStageError(t *testing.T) {
	srv, roots := host(t, func(w http.ResponseWriter, r *http.Request) { w.Write(body) })
	err := fetch(context.Background(), Client(roots, addr(srv)), srv.URL+"/m.gguf", filepath.Join(t.TempDir(), "gone"), int64(len(body)), sum(body))
	var o *Outside
	if err == nil || errors.As(err, &o) {
		t.Errorf("no stage dir: %v, want an inside error", err)
	}
}
