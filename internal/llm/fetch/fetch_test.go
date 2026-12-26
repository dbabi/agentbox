package fetch

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"io"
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

// fetch is File as Fetch calls it: into the stage dir, as llm.Staged.
func fetch(ctx context.Context, c *http.Client, src, dir string, size int64, sum string) error {
	return File(ctx, c, src, filepath.Join(dir, llm.Staged), size, sum)
}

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
			if tc.name == "a stall" { // short only here: a machine that stands still must not look like a host that stalls
				stall = 300 * time.Millisecond
				defer func() { stall = 2 * time.Minute }()
			}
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
	// The stall's cut can end the body with a clean EOF (#817). The stand-in body always does, once the cut fires: a
	// short body still fails as the stall, and a full one that is the pin's is still staged.
	t.Run("a stall that ends clean", func(t *testing.T) {
		stall = 10 * time.Millisecond
		defer func() { stall = 2 * time.Minute }()
		get := func(b []byte) error {
			c := &http.Client{Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
				return &http.Response{StatusCode: http.StatusOK, ContentLength: -1,
					Body: io.NopCloser(io.MultiReader(bytes.NewReader(b), cutEOF{r.Context()}))}, nil
			})}
			return fetch(context.Background(), c, "https://model.test/m.gguf", t.TempDir(), int64(len(body)), sum(body))
		}
		var o *Outside
		if err := get(body[:100]); !errors.As(err, &o) || !strings.Contains(err.Error(), "no byte in") {
			t.Errorf("100 bytes, then a clean EOF on the cut: %v, want an outside failure with %q", err, "no byte in")
		}
		if err := get(body); err != nil {
			t.Errorf("the pinned bytes, then a clean EOF on the cut: %v", err)
		}
	})
	if err := fetch(context.Background(), Client(nil, ""), "http://example.com/m.gguf", t.TempDir(), 1, sum(nil)); err == nil || !strings.Contains(err.Error(), "https only") {
		t.Errorf("http URL: %v", err)
	}
}

// roundTrip is a stand-in transport that dials nothing.
type roundTrip func(*http.Request) (*http.Response, error)

func (f roundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// cutEOF ends a body with a clean io.EOF once its request's context is done. Go's HTTP/1 transport can end a body the
// stall cut that way (#817): the cut closes the connection, but when the host's last chunk is read first, the body's
// end is a plain io.EOF, not the cut's cause.
type cutEOF struct{ ctx context.Context }

func (c cutEOF) Read([]byte) (int, error) { <-c.ctx.Done(); return 0, io.EOF }

// A pin with no size (#757) takes the bytes that hash to it, whatever length the host says, keeps a file that already
// verifies, and stops at maxUnsized: a stall, other bytes and a body the host says is past it are outside failures that
// leave nothing.
func TestFileUnsized(t *testing.T) {
	defer func() { stall = 2 * time.Minute }()
	get := func(dst string, h http.HandlerFunc) error {
		srv, roots := host(t, h)
		return File(context.Background(), Client(roots, addr(srv)), srv.URL+"/a.tgz", dst, -1, sum(body))
	}
	dst := filepath.Join(t.TempDir(), "a.tgz")
	if err := get(dst, func(w http.ResponseWriter, r *http.Request) { w.(http.Flusher).Flush(); w.Write(body) }); err != nil {
		t.Fatal(err)
	}
	if b, err := os.ReadFile(dst); err != nil || !bytes.Equal(b, body) {
		t.Fatalf("%v, same bytes %v", err, bytes.Equal(b, body))
	}
	if err := get(dst, func(w http.ResponseWriter, r *http.Request) { t.Error("fetched again"); http.NotFound(w, r) }); err != nil {
		t.Errorf("a file that verifies: %v", err)
	}
	// a dir in the way of the file or of its part file goes, or every later fetch would fail on it
	for _, n := range []string{dst, filepath.Join(filepath.Dir(dst), ".part")} {
		os.Remove(dst)
		if err := os.MkdirAll(filepath.Join(n, "x"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := get(dst, func(w http.ResponseWriter, r *http.Request) { w.Write(body) }); err != nil {
			t.Errorf("a dir at %s: %v", filepath.Base(n), err)
		}
	}
	for want, h := range map[string]http.HandlerFunc{
		"SHA-256": func(w http.ResponseWriter, r *http.Request) { w.Write(body[1:]) },
		"the pin takes": func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Length", strconv.Itoa(maxUnsized+1))
			w.WriteHeader(http.StatusOK)
		},
		"no byte in": func(w http.ResponseWriter, r *http.Request) { // not even a first one
			w.(http.Flusher).Flush()
			<-r.Context().Done()
		},
	} {
		if stall = 2 * time.Minute; want == "no byte in" {
			stall = 300 * time.Millisecond
		}
		dir := t.TempDir()
		err := get(filepath.Join(dir, "a.tgz"), h)
		if o := (*Outside)(nil); !errors.As(err, &o) || !strings.Contains(err.Error(), want) {
			t.Errorf("%v, want an outside failure with %q", err, want)
		}
		if left, _ := os.ReadDir(dir); len(left) != 0 {
			t.Errorf("%s: left %v", want, left)
		}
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
