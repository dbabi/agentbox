// Package goproxytest is a fake proxy.golang.org and a fake sum.golang.org for the Go module cache's tests and the cache
// gate's upstreams: synthetic modules with their .info, .mod and .zip files, and a checksum database signed with a test
// key. As the real ones do, the fake proxy answers 404 under /sumdb/, and Sum serves the checksum database at its root
// (#445). It is never part of a release.
package goproxytest

import (
	"bytes"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"golang.org/x/mod/module"
	"golang.org/x/mod/semver"
	"golang.org/x/mod/sumdb"
	"golang.org/x/mod/sumdb/dirhash"
	"golang.org/x/mod/sumdb/note"
	modzip "golang.org/x/mod/zip"
)

// Module is one module version: its files (go.mod among them), keyed by path in the module.
type Module struct {
	Path, Version string
	Files         map[string]string
}

type built struct {
	mod, zip       []byte
	h1, modH1      string
	altMod, altZip []byte // AlterContent's files
}

// Server serves the modules (ServeHTTP) and their checksum database (Sum). Its knobs may change while it serves.
type Server struct {
	Name, VKey string // the checksum database's name and verifier key (sum.golang.org+<hash>+<key>)
	Time       string // every version's .info Time

	skey string
	mods map[string]*built // path@version
	vers map[string][]string

	mu      sync.Mutex
	sum     http.Handler
	alter   map[string]bool // path@version.ext: served with one byte changed
	content map[string]bool // path@version.ext: served well-formed with other content
	gone    map[string]bool // path@version: 410 for every file
	unlog   map[string]bool // path@version: served, but never in the checksum log
	delay   time.Duration   // before each module file reply
	slowed  chan struct{}   // closed by the next Slow, which ends the delay of the replies that wait
	rate    int64           // bytes per second of a module file reply; 0: no limit
	log     []string

	served map[string][]byte // Override's: a logged path's prefix and the bytes every GET under it gets
}

// New builds mods and signs their go.sum lines with a new test key named name.
func New(name string, mods []Module) (*Server, error) {
	skey, vkey, err := note.GenerateKey(rand.Reader, name)
	if err != nil {
		return nil, err
	}
	s := &Server{Name: name, VKey: vkey, Time: "2026-01-02T03:04:05Z", skey: skey, mods: map[string]*built{}, vers: map[string][]string{},
		alter: map[string]bool{}, content: map[string]bool{}, gone: map[string]bool{}, unlog: map[string]bool{},
		served: map[string][]byte{}}
	for _, m := range mods {
		b, err := build(m)
		if err != nil {
			return nil, err
		}
		s.mods[m.Path+"@"+m.Version] = b
		s.vers[m.Path] = append(s.vers[m.Path], m.Version)
	}
	for _, v := range s.vers {
		sort.Slice(v, func(i, j int) bool { return semver.Compare(v[i], v[j]) < 0 })
	}
	s.Fork()
	return s, nil
}

// Fork starts a new checksum database with the same key: a client that saw the old tree finds the new one
// inconsistent with it (a security error), and one that saw none takes it.
func (s *Server) Fork() {
	ts := sumdb.NewTestServer(s.skey, func(path, vers string) ([]byte, error) {
		s.mu.Lock()
		unlog := s.unlog[path+"@"+vers]
		s.mu.Unlock()
		b := s.mods[path+"@"+vers]
		if b == nil || unlog {
			return nil, fs.ErrNotExist
		}
		return []byte(fmt.Sprintf("%s %s %s\n%s %s/go.mod %s\n", path, vers, b.h1, path, vers, b.modH1)), nil
	})
	h := sumdb.NewServer(ts)
	s.mu.Lock()
	s.sum = h
	s.mu.Unlock()
}

type memFile struct {
	name string
	data []byte
}

func (f memFile) Path() string                 { return f.name }
func (f memFile) Lstat() (os.FileInfo, error)  { return memInfo(f), nil }
func (f memFile) Open() (io.ReadCloser, error) { return io.NopCloser(bytes.NewReader(f.data)), nil }

type memInfo memFile

func (i memInfo) Name() string       { return filepath.Base(i.name) }
func (i memInfo) Size() int64        { return int64(len(i.data)) }
func (i memInfo) Mode() fs.FileMode  { return 0o644 }
func (i memInfo) ModTime() time.Time { return time.Time{} }
func (i memInfo) IsDir() bool        { return false }
func (i memInfo) Sys() any           { return nil }

// zipOf is m's module zip with files in it, in name order, so every run serves the same bytes.
func zipOf(m Module, files map[string]string) ([]byte, error) {
	var zf []modzip.File
	for _, n := range slices.Sorted(maps.Keys(files)) {
		zf = append(zf, memFile{n, []byte(files[n])})
	}
	var z bytes.Buffer
	err := modzip.Create(&z, module.Version{Path: m.Path, Version: m.Version}, zf)
	return z.Bytes(), err
}

func build(m Module) (*built, error) {
	zip, err := zipOf(m, m.Files)
	if err != nil {
		return nil, err
	}
	b := &built{mod: []byte(m.Files["go.mod"]), zip: zip}
	if _, ok := m.Files["go.mod"]; !ok { // a +incompatible version: go synthesizes its go.mod, and so does the proxy
		b.mod = []byte("module " + m.Path + "\n")
	}
	alt := maps.Clone(m.Files) // AlterContent's: a line more in each .go file, a requirement more in go.mod
	for n := range alt {
		if strings.HasSuffix(n, ".go") {
			alt[n] += "\n// altered\n"
		}
	}
	if b.altZip, err = zipOf(m, alt); err != nil {
		return nil, err
	}
	b.altMod = append(slices.Clone(b.mod), "require evil.example/x v1.0.0\n"...)
	tmp, err := os.CreateTemp("", "goproxytest-*.zip")
	if err != nil {
		return nil, err
	}
	defer os.Remove(tmp.Name())
	tmp.Write(b.zip)
	tmp.Close()
	if b.h1, err = dirhash.HashZip(tmp.Name(), dirhash.Hash1); err != nil {
		return nil, err
	}
	b.modH1, err = dirhash.Hash1([]string{"go.mod"}, func(string) (io.ReadCloser, error) { return io.NopCloser(bytes.NewReader(b.mod)), nil })
	return b, err
}

// GoSum is the go.sum lines of every module, sorted, as go would write them.
func (s *Server) GoSum() string {
	var l []string
	for k, b := range s.mods {
		p, v, _ := strings.Cut(k, "@")
		l = append(l, fmt.Sprintf("%s %s %s", p, v, b.h1), fmt.Sprintf("%s %s/go.mod %s", p, v, b.modH1))
	}
	sort.Strings(l)
	return strings.Join(l, "\n") + "\n"
}

// Zip and Mod are a module version's files as served unaltered.
func (s *Server) Zip(path, version string) []byte { return s.mods[path+"@"+version].zip }
func (s *Server) Mod(path, version string) []byte { return s.mods[path+"@"+version].mod }

// Alter serves path@version.ext with its last byte changed (ext mod or zip), or as built again.
func (s *Server) Alter(path, version, ext string, on bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.alter[path+"@"+version+"."+ext] = on
}

// AlterContent serves path@version.ext well-formed with other content, or as built again: the zip with a line more in
// each .go file, the go.mod with a requirement more. Only a hash comparison tells them from the signed files.
func (s *Server) AlterContent(path, version, ext string, on bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.content[path+"@"+version+"."+ext] = on
}

// Override answers every GET whose path, as Log names it, starts with prefix, with 200 and b: a module file's path, or
// a checksum database path after the database's name ("sum.golang.org/lookup/"). A nil b ends it. A fuzz target puts
// its input on the wire this way.
func (s *Server) Override(prefix string, b []byte) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if b == nil {
		delete(s.served, prefix)
		return
	}
	s.served[prefix] = slices.Clone(b)
}

// Gone answers 410 for every file of path@version (a takedown), or serves it again.
func (s *Server) Gone(path, version string, on bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.gone[path+"@"+version] = on
}

// Unlogged keeps path@version out of the checksum log while the proxy still serves its files, as for a version the
// log never held, or lets the log take it again. Set it before the version's first lookup: the log is append-only, so
// it keeps a version it already holds.
func (s *Server) Unlogged(path, version string, on bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.unlog[path+"@"+version] = on
}

// Slow delays each module file reply by d and sends it at rate bytes per second (0: no limit). A reply that an earlier
// Slow delays goes on at once.
func (s *Server) Slow(d time.Duration, rate int64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.slowed != nil {
		close(s.slowed)
	}
	s.delay, s.rate, s.slowed = d, rate, make(chan struct{})
}

// Log returns every request served since the last Log, and clears it: "GET /example.com/a/@v/v1.0.0.zip" for the
// proxy, "GET sum.golang.org/lookup/example.com/a@v1.0.0" for the checksum database.
func (s *Server) Log() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	l := s.log
	s.log = nil
	return l
}

// logged records one request under its logged path p, and returns Override's bytes for it, nil for none.
func (s *Server) logged(r *http.Request, p string) []byte {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.log = append(s.log, r.Method+" "+p)
	var served []byte
	for pre, b := range s.served {
		if strings.HasPrefix(p, pre) {
			served = b
		}
	}
	return served
}

// canned answers a request that isn't a GET with 405, and one Override names with its bytes. It reports whether it
// answered.
func canned(w http.ResponseWriter, r *http.Request, served []byte) bool {
	switch {
	case r.Method != http.MethodGet:
		http.Error(w, "method", http.StatusMethodNotAllowed)
	case served != nil:
		w.Header().Set("Content-Length", fmt.Sprint(len(served)))
		w.Write(served)
	default:
		return false
	}
	return true
}

// Sum is the fake sum.golang.org: the checksum database at its root, /latest, /lookup/ and /tile/.
func (s *Server) Sum() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if canned(w, r, s.logged(r, s.Name+r.URL.EscapedPath())) {
			return
		}
		s.mu.Lock()
		sum := s.sum
		s.mu.Unlock()
		sum.ServeHTTP(w, r)
	})
}

// ServeHTTP is the fake proxy.golang.org.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	p := r.URL.EscapedPath()
	if canned(w, r, s.logged(r, p)) {
		return
	}
	s.mu.Lock()
	delay, rate, slowed := s.delay, s.rate, s.slowed
	s.mu.Unlock()
	if strings.HasPrefix(p, "/sumdb/") { // the live proxy.golang.org answers every path under it so (#445)
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	esc, rest, ok := strings.Cut(p[1:], "/@")
	mod, err := module.UnescapePath(esc)
	if !ok || err != nil || s.vers[mod] == nil {
		http.NotFound(w, r)
		return
	}
	if rest == "latest" {
		v := s.vers[mod][len(s.vers[mod])-1]
		s.writeInfo(w, mod, v)
		return
	}
	file, ok := strings.CutPrefix(rest, "v/")
	if !ok {
		http.NotFound(w, r)
		return
	}
	if file == "list" {
		io.WriteString(w, strings.Join(s.vers[mod], "\n")+"\n")
		return
	}
	i := strings.LastIndex(file, ".")
	if i < 0 {
		http.NotFound(w, r)
		return
	}
	v, err := module.UnescapeVersion(file[:i])
	ext := file[i+1:]
	b := s.mods[mod+"@"+v]
	s.mu.Lock()
	gone, alter, content := s.gone[mod+"@"+v], s.alter[mod+"@"+v+"."+ext], s.content[mod+"@"+v+"."+ext]
	s.mu.Unlock()
	switch {
	case err != nil || b == nil:
		http.NotFound(w, r)
	case gone:
		http.Error(w, "gone", http.StatusGone)
	case ext == "info":
		s.writeInfo(w, mod, v)
	case ext == "mod" || ext == "zip":
		data, alt := b.zip, b.altZip
		if ext == "mod" {
			data, alt = b.mod, b.altMod
		}
		if content {
			data = alt
		}
		if alter {
			data = slices.Clone(data)
			data[len(data)-1] ^= 1
		}
		select {
		case <-time.After(delay):
		case <-slowed:
		case <-r.Context().Done(): // the client hung up
			return
		}
		w.Header().Set("Content-Length", fmt.Sprint(len(data)))
		send(w, data, rate)
	default:
		http.NotFound(w, r)
	}
}

func (s *Server) writeInfo(w http.ResponseWriter, mod, v string) {
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]string{"Version": v, "Time": s.Time})
}

// send writes data at rate bytes per second, in 32 KiB pieces.
func send(w http.ResponseWriter, data []byte, rate int64) {
	if rate <= 0 {
		w.Write(data)
		return
	}
	f, _ := w.(http.Flusher)
	for len(data) > 0 {
		n := min(len(data), 32<<10)
		if _, err := w.Write(data[:n]); err != nil {
			return
		}
		if f != nil {
			f.Flush()
		}
		data = data[n:]
		time.Sleep(time.Duration(int64(n) * int64(time.Second) / rate))
	}
}
