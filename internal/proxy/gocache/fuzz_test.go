package gocache

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/mod/sumdb"

	"agentbox/internal/taskrun/gomodfilter"
)

// bare404 is the reply to every failed fill, byte for byte: a 404 with no denial header and no body, which go takes
// as "not found here" and falls back to the next GOPROXY entry on (A-G14: every failure a 404).
const bare404 = "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"

// fuzzFixture is newFixture for a fuzz target: the cache's log, which a failed fill writes to, goes nowhere.
func fuzzFixture(f *testing.F) *fixture {
	w := log.Writer()
	log.SetOutput(io.Discard)
	f.Cleanup(func() { log.SetOutput(w) })
	return newFixture(f)
}

// serve is the bytes Serve writes for one request line of task T1 of agent ga. The records, alerts and request log it
// leaves are dropped, so a long fuzz run holds none of them.
func (x *fixture) serve(t *testing.T, line string) string {
	t.Helper()
	req, err := http.ReadRequest(bufio.NewReader(strings.NewReader(line + " HTTP/1.1\r\nHost: proxy\r\n\r\n")))
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	x.c.Serve(&out, "T1", "ga", req)
	x.up.Log()
	x.mu.Lock()
	x.recs, x.alerts = nil, nil
	x.mu.Unlock()
	return out.String()
}

// served is a hit's reply for a stored file b: Serve's 200 with the bytes as they came.
func served(b []byte) string {
	return fmt.Sprintf("HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s", len(b), b)
}

// FuzzZip (A-G14): a hostile .zip never panics zip.CheckZip and HashZip, and only a zip that passes CheckZip gets an
// h1 the fill would compare. Through Serve, upstream answering the fuzzed zip: only a zip whose h1 is the signed one
// is stored and served as it came, and any other gets the bare 404.
func FuzzZip(f *testing.F) {
	x := fuzzFixture(f)
	z := x.up.Zip("example.com/a", "v1.0.0")
	f.Add(z)
	f.Add(z[:len(z)/2])
	f.Add(bytes.Replace(z, []byte("example.com/a@v1.0.0/"), []byte("example.com/a@v1.0.0/../"), 1))
	f.Add([]byte("PK\x05\x06" + strings.Repeat("\x00", 18)))
	dir := f.TempDir()
	file := gomodfilter.File{Path: "example.com/a", Version: "v1.0.0", Ext: "zip"}
	p := filepath.Join(dir, "z")
	if err := os.WriteFile(p, z, 0o600); err != nil {
		f.Fatal(err)
	}
	signed, err := hash(file, p)
	if err != nil {
		f.Fatal(err)
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		if err := os.WriteFile(p, b, 0o600); err != nil {
			t.Fatal(err)
		}
		h, err := hash(file, p)
		if err == nil && !strings.HasPrefix(h, "h1:") {
			t.Fatalf("hash %q", h)
		}
		x.up.Override(file.Escaped(), b)
		want := bare404
		if err == nil && h == signed {
			want = served(b)
		}
		if got := x.serve(t, zipA); got != want {
			t.Fatalf("upstream zip %q (h1 %q, %v): reply %q, want %q", b, h, err, got, want)
		}
		if want != bare404 { // the next input fills again
			if err := x.c.Purge("ga"); err != nil {
				t.Fatal(err)
			}
		}
	})
}

// fuzzOps is a checksum database that answers every lookup with one reply and every tile with another.
type fuzzOps struct {
	key           string
	lookup, tiles []byte
}

func (o *fuzzOps) ReadRemote(path string) ([]byte, error) {
	if strings.HasPrefix(path, "/lookup/") {
		return o.lookup, nil
	}
	if strings.HasPrefix(path, "/tile/") {
		return o.tiles, nil
	}
	return nil, errors.New("no such path")
}
func (o *fuzzOps) ReadConfig(file string) ([]byte, error) {
	if file == "key" {
		return []byte(o.key), nil
	}
	return nil, nil
}
func (o *fuzzOps) WriteConfig(string, []byte, []byte) error { return nil }
func (o *fuzzOps) ReadCache(string) ([]byte, error)         { return nil, errors.New("none") }
func (o *fuzzOps) WriteCache(string, []byte)                {}
func (o *fuzzOps) Log(string)                               {}
func (o *fuzzOps) SecurityError(string)                     {}

// FuzzSumdb (A-G14): hostile checksum database replies (lookup records with their signed tree notes, tiles) never
// panic the client the fill uses, and never yield a line for another module or version. Through Serve, upstream's
// checksum database answering the fuzzed replies: a fill of the go.mod is stored and served only when they give its
// signed h1, as the same client reading them straight does, and gets the bare 404 otherwise.
func FuzzSumdb(f *testing.F) {
	x := fuzzFixture(f)
	up := x.up
	vkey := up.VKey
	get := func(p string) []byte {
		w := httptest.NewRecorder()
		up.ServeHTTP(w, httptest.NewRequest("GET", "/sumdb/sum.golang.org"+p, nil))
		return w.Body.Bytes()
	}
	mod := gomodfilter.File{Path: "example.com/a", Version: "v1.0.0", Ext: "mod"}
	signed, err := hash(mod, writeTemp(f, up.Mod(mod.Path, mod.Version)))
	if err != nil {
		f.Fatal(err)
	}
	rec := get("/lookup/example.com/a@v1.0.0") // a real record and its signed tree, then that tree's tile
	f.Add(rec, get("/tile/8/0/000.p/1"))
	f.Add(rec, []byte{})
	f.Add([]byte("1\nexample.com/a v1.0.0 h1:x=\nexample.com/a v1.0.0/go.mod h1:y=\n\ngo.sum database tree\n1\nAAAA\n\n— sum.golang.org AAAA\n"), []byte{})
	f.Add([]byte("x"), bytes.Repeat([]byte{0}, 32))
	f.Add([]byte(""), []byte(""))
	f.Fuzz(func(t *testing.T, lookup, tiles []byte) {
		lines, err := sumdb.NewClient(&fuzzOps{key: vkey, lookup: lookup, tiles: tiles}).Lookup("example.com/a", "v1.0.0")
		for _, l := range lines {
			if err == nil && !strings.HasPrefix(l, "example.com/a v1.0.0 ") {
				t.Fatalf("line %q", l)
			}
		}
		// what the fill compares: the first h1 line for the go.mod, as Cache.lookup picks it, from replies it reads
		h1 := ""
		if ml, err := sumdb.NewClient(&fuzzOps{key: vkey, lookup: lookup, tiles: tiles}).Lookup(mod.Path, mod.Version+"/go.mod"); err == nil &&
			len(lookup) <= maxSumdb && len(tiles) <= maxSumdb {
			for _, l := range ml {
				if fs := strings.Fields(l); h1 == "" && len(fs) == 3 && fs[0] == mod.Path && fs[1] == mod.Version+"/go.mod" && strings.HasPrefix(fs[2], "h1:") {
					h1 = fs[2]
				}
			}
		}
		up.Override("/sumdb/sum.golang.org/lookup/", lookup)
		up.Override("/sumdb/sum.golang.org/tile/", tiles)
		want := bare404
		if h1 == signed {
			want = served(up.Mod(mod.Path, mod.Version))
		}
		if got := x.serve(t, modA); got != want {
			t.Fatalf("lookup %q, tiles %q: reply %q, want %q", lookup, tiles, got, want)
		}
		// a stored file, a tree or tile the cache verified and kept, or a sumdb_security stop would decide the next
		// input's fill: start it from an empty store
		st, _ := os.ReadDir(filepath.Join(x.root, "ga", sumdbDir))
		if _, err := os.Lstat(filepath.Join(x.root, "ga", stopFile)); want != bare404 || len(st) > 0 || err == nil {
			if err := x.c.Purge("ga"); err != nil {
				t.Fatal(err)
			}
		}
	})
}

// writeTemp writes b to a new file in tb's temp dir and returns its path.
func writeTemp(tb testing.TB, b []byte) string {
	p := filepath.Join(tb.TempDir(), "f")
	if err := os.WriteFile(p, b, 0o600); err != nil {
		tb.Fatal(err)
	}
	return p
}
