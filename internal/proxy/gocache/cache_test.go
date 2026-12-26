package gocache

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"io"
	"math/big"
	mrand "math/rand/v2"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	"golang.org/x/sys/unix"

	"agentbox/internal/proxy/gocache/goproxytest"
	"agentbox/internal/taskrun/gomodfilter"
)

func testCert(t testing.TB) (tls.Certificate, *x509.CertPool) {
	t.Helper()
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: Upstream}, DNSNames: []string{Upstream, SumHost},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	c, _ := x509.ParseCertificate(der)
	pool := x509.NewCertPool()
	pool.AddCert(c)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: k}, pool
}

type fixture struct {
	c       *Cache
	up      *goproxytest.Server
	addr    map[string]string // the fake upstreams' listeners, by host: proxy.golang.org's and sum.golang.org's
	root    string
	mu      sync.Mutex
	recs    []map[string]any
	alerts  []string
	nack    map[string]bool // record types auditd refuses
	allowed map[string]bool
	live    map[string]bool
	lim     Limits // the tests change it between requests
}

// mods are two modules at two versions, each zip about 100 KiB of incompressible data, so blobs dwarf the index.
func mods() []goproxytest.Module {
	r := mrand.New(mrand.NewPCG(1, 2))
	var m []goproxytest.Module
	for _, p := range []string{"example.com/a", "example.com/b"} {
		for _, v := range []string{"v1.0.0", "v1.1.0"} {
			b := make([]byte, 100<<10)
			for i := range b {
				b[i] = byte(r.Uint32())
			}
			m = append(m, goproxytest.Module{Path: p, Version: v, Files: map[string]string{
				"go.mod": "module " + p + "\n\ngo 1.21\n", "a.go": "package a\n\n// " + v + "\nconst V = \"" + v + "\"\n",
				"data.bin": string(b)}})
		}
	}
	return m
}

func newFixture(t testing.TB) *fixture {
	t.Helper()
	up, err := goproxytest.New("sum.golang.org", mods())
	if err != nil {
		t.Fatal(err)
	}
	cert, pool := testCert(t)
	x := &fixture{up: up, addr: map[string]string{}, root: t.TempDir(), nack: map[string]bool{},
		allowed: map[string]bool{"ga": true, "gb": true}, live: map[string]bool{"T1": true, "T2": true, "T3": true}}
	for host, h := range map[string]http.Handler{Upstream: up, SumHost: up.Sum()} { // two servers, as the real hosts are
		srv := httptest.NewUnstartedServer(h)
		srv.EnableHTTP2 = true
		srv.TLS = &tls.Config{Certificates: []tls.Certificate{cert}}
		srv.StartTLS()
		t.Cleanup(srv.Close)
		x.addr[host] = srv.Listener.Addr().String()
	}
	for _, a := range []string{"ga", "gb", "gc"} {
		os.Mkdir(filepath.Join(x.root, a), 0o700)
	}
	x.lim = DefaultLimits()
	x.lim.SlotWait = time.Minute // short only where no slot comes: a machine that stands still must not look like that
	x.c = New(Config{Root: x.root, Key: up.VKey, Roots: pool, Limits: func() (Limits, error) { return x.lim, nil },
		Upstream: func(ctx context.Context, task, host string) (net.Conn, error) {
			if !x.isLive(task) {
				return nil, errors.New("no live task")
			}
			return (&net.Dialer{}).DialContext(ctx, "tcp", x.addr[host])
		},
		Audit: func(rec map[string]any) error {
			x.mu.Lock()
			defer x.mu.Unlock()
			if x.nack[rec["type"].(string)] {
				return errors.New("NACK UNAVAILABLE")
			}
			x.recs = append(x.recs, rec)
			return nil
		},
		Alert:   func(agent, reason string) { x.mu.Lock(); x.alerts = append(x.alerts, agent+" "+reason); x.mu.Unlock() },
		Allowed: func(agent string) bool { x.mu.Lock(); defer x.mu.Unlock(); return x.allowed[agent] },
		Private: func(agent string) string { return "corp.example/*" },
		Live:    x.isLive,
		Free:    func(string) (int64, error) { return 100 << 30, nil },
	})
	t.Cleanup(x.c.Close)
	return x
}

func (x *fixture) isLive(task string) bool { x.mu.Lock(); defer x.mu.Unlock(); return x.live[task] }

// do sends one request line as the proxy hands it over, for a task that a person started, and returns the status and body.
func (x *fixture) do(t *testing.T, task, agent, line string) (int, []byte) {
	t.Helper()
	return x.doChain(t, task, []string{agent}, line)
}

func (x *fixture) doChain(t *testing.T, task string, chain []string, line string) (int, []byte) {
	t.Helper()
	req, err := http.ReadRequest(bufio.NewReader(strings.NewReader(line + " HTTP/1.1\r\nHost: proxy\r\n\r\n")))
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	x.c.Serve(&out, task, chain, req)
	resp, err := http.ReadResponse(bufio.NewReader(&out), req)
	if err != nil {
		t.Fatalf("%s: reply %q: %v", line, out.String(), err)
	}
	if resp.Header.Get("Agentbox-Denial") != "" {
		t.Errorf("%s: a cache reply with a denial header", line)
	}
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, b
}

func (x *fixture) records(typ, event string) []map[string]any {
	x.mu.Lock()
	defer x.mu.Unlock()
	var r []map[string]any
	for _, rec := range x.recs {
		if rec["type"] == typ && (event == "" || rec["event"] == event) {
			r = append(r, rec)
		}
	}
	return r
}

// fills are the CACHE fill records with result result: stored, or failed.
func (x *fixture) fills(result string) []map[string]any {
	var r []map[string]any
	for _, rec := range x.records("CACHE", "fill") {
		if rec["result"] == result {
			r = append(r, rec)
		}
	}
	return r
}

// downloading starts a fill that would take a minute, and returns once upstream has its request. x.up.Slow(0, 0) lets it
// go on. st gets its status.
func (x *fixture) downloading(t *testing.T, task, agent, line string) (st chan int) {
	t.Helper()
	x.up.Log()
	x.up.Slow(time.Minute, 0)
	st = make(chan int, 1)
	go func() { s, _ := x.do(t, task, agent, line); st <- s }()
	for i := 0; x.moduleGets() == 0; i++ {
		if i == 2000 {
			t.Fatal("the fill sent upstream no request")
		}
		time.Sleep(5 * time.Millisecond)
	}
	return st
}

func (x *fixture) moduleGets() int {
	n := 0
	for _, l := range x.up.Log() {
		if strings.HasPrefix(l, "GET /example.com/") {
			n++
		}
	}
	return n
}

func (x *fixture) stats(t *testing.T, agent string) (int, int) {
	t.Helper()
	s, err := x.c.store(agent)
	if err != nil {
		t.Fatal(err)
	}
	var rows int
	s.db.QueryRow(`SELECT COUNT(*) FROM entries`).Scan(&rows)
	blobs, _ := os.ReadDir(filepath.Join(x.root, agent, blobsDir))
	return rows, len(blobs)
}

const (
	modA  = "GET /_cache/go/example.com/a/@v/v1.0.0.mod"
	zipA  = "GET /_cache/go/example.com/a/@v/v1.0.0.zip"
	zipA1 = "GET /_cache/go/example.com/a/@v/v1.1.0.zip"
)

// A miss fills from upstream after the task's taint record, checked against the signed checksum database, with one
// ACKed fill record per file; the next request is a hit that asks upstream nothing.
func TestFillAndHit(t *testing.T) {
	x := newFixture(t)
	if st, b := x.do(t, "T1", "ga", modA); st != 200 || !bytes.Equal(b, x.up.Mod("example.com/a", "v1.0.0")) {
		t.Fatalf("mod: %d %q", st, b)
	}
	if st, b := x.do(t, "T1", "ga", zipA); st != 200 || !bytes.Equal(b, x.up.Zip("example.com/a", "v1.0.0")) {
		t.Fatalf("zip: %d (%d bytes)", st, len(b))
	}
	if n := len(x.records("TAINT", "")); n != 1 {
		t.Fatalf("%d taint records, want 1", n)
	}
	if r := x.records("TAINT", ""); r[0]["subject"] != "task:T1" || r[0]["source"] != "cache:go" {
		t.Fatalf("taint record %v", r[0])
	}
	fills := x.fills("stored")
	if len(fills) != 2 || fills[0]["key"] != "go:example.com/a@v1.0.0.mod" || fills[1]["agent"] != "ga" || fills[1]["task"] != "T1" {
		t.Fatalf("fill records %v", fills)
	}
	// the checksums come from sum.golang.org itself: proxy.golang.org answers 404 under /sumdb/ (#445)
	if l := strings.Join(x.up.Log(), "\n"); !strings.Contains(l, "GET sum.golang.org/lookup/example.com/a@v1.0.0") ||
		strings.Contains(l, "/sumdb/") {
		t.Errorf("upstream requests:\n%s", l)
	}
	for range 3 {
		if st, _ := x.do(t, "T2", "ga", zipA); st != 200 {
			t.Fatalf("hit: %d", st)
		}
	}
	if n := x.moduleGets(); n != 0 {
		t.Errorf("a hit asked upstream %d times", n)
	}
	if rows, blobs := x.stats(t, "ga"); rows != 2 || blobs != 2 {
		t.Errorf("%d rows, %d blobs", rows, blobs)
	}
	if fi, err := os.Stat(filepath.Join(x.root, "ga", blobsDir, fills[1]["sha256"].(string))); err != nil || fi.Mode().Perm() != 0o444 {
		t.Errorf("blob: %v %v", fi, err)
	}
}

// The task's upstream client dials only proxy.golang.org:443 and sum.golang.org:443, each through the pinned dial for
// its own host (#445).
func TestUpstreamHosts(t *testing.T) {
	x := newFixture(t)
	dial := x.c.cfg.Upstream
	var hosts []string
	x.c.cfg.Upstream = func(ctx context.Context, task, host string) (net.Conn, error) {
		x.mu.Lock()
		hosts = append(hosts, host)
		x.mu.Unlock()
		return dial(ctx, task, host)
	}
	if st, _ := x.do(t, "T1", "ga", modA); st != 200 {
		t.Fatalf("a fill: %d", st)
	}
	client := x.c.client(x.c.task("T1", "ga"), "T1")
	for _, u := range []string{"https://example.com/", "https://proxy.golang.org:8443/", "https://sum.golang.org:80/latest"} {
		if resp, err := client.Get(u); err == nil {
			resp.Body.Close()
			t.Errorf("%s: %s", u, resp.Status)
		}
	}
	x.mu.Lock()
	defer x.mu.Unlock()
	if len(hosts) != 2 || hosts[0] != Upstream || hosts[1] != SumHost {
		t.Errorf("pinned dials for %q, want the file's then the checksum database's", hosts)
	}
}

// agentbox-proxy.service's UMask=0117 (for its 0660 task sockets) leaves the store's dirs 0700, so a fill still stores
// its file. Under that umask a plain Mkdir 0700 made them 0600, and every fill failed on the box.
func TestServiceUmask(t *testing.T) {
	x := newFixture(t) // its own dirs first, under the test's umask
	defer syscall.Umask(syscall.Umask(0o117))
	if st, b := x.do(t, "T1", "ga", zipA); st != 200 || !bytes.Equal(b, x.up.Zip("example.com/a", "v1.0.0")) {
		t.Fatalf("a fill under the unit's umask: %d (%d bytes)", st, len(b))
	}
	for _, d := range []string{blobsDir, tmpDir, sumdbDir} {
		if fi, err := os.Stat(filepath.Join(x.root, "ga", d)); err != nil || fi.Mode().Perm() != 0o700 {
			t.Errorf("%s: %v %v", d, fi, err)
		}
	}
}

// A-G5's proxy half: everything but GET of an exact .mod or .zip gets 404, or 405 for another method, with no taint,
// no lookup and no upstream request; so does an agent without proxy.golang.org (A-G7).
func TestCacheGrammar(t *testing.T) {
	x := newFixture(t)
	for line, want := range map[string]int{
		"POST /_cache/go/example.com/a/@v/v1.0.0.mod":            405,
		"PUT /_cache/go/example.com/a/@v/v1.0.0.zip":             405,
		"GET /_cache/go/example.com/a/@v/v1.0.0.info":            404,
		"GET /_cache/go/example.com/a/@latest":                   404,
		"GET /_cache/go/example.com/a/@v/list":                   404,
		"GET /_cache/go/example.com/a/@v/v1.0.mod":               404,
		"GET /_cache/go/example.com/a/@v/v1.0.0.zip?x":           404,
		"GET /_cache/go/Example.com/a/@v/v1.0.0.zip":             404,
		"GET /_cache/go/example.com/../a/@v/v1.0.0.zip":          404,
		"GET /_cache/go/example.com/%2e%2e/@v/v1.0.0.zip":        404,
		"GET /_cache/go/corp.example/x/@v/v1.0.0.zip":            404,
		"GET /_cache/npm/left-pad":                               404,
		"GET http://proxy/_cache/go/example.com/a/@v/v1.0.0.zip": 404,
	} {
		if st, _ := x.do(t, "T1", "ga", line); st != want {
			t.Errorf("%s: %d, want %d", line, st, want)
		}
	}
	if st, _ := x.do(t, "T3", "gc", zipA); st != 404 { // gc has no proxy.golang.org
		t.Errorf("off the allowlist: %d", st)
	}
	if len(x.recs) != 0 || x.moduleGets() != 0 {
		t.Fatalf("refusals wrote %v or asked upstream", x.recs)
	}
}

// #953: a task gets a module only while each agent of its chain may reach both hosts. Under an agent that may not, a
// module that its own agent's cache holds is the usual 404, with no taint record, as one that is not there, and once that
// agent may, the same request is a hit in its own agent's cache.
func TestCacheChain(t *testing.T) {
	x := newFixture(t)
	x.allowed = map[string]bool{"gb": true}
	if st, _ := x.do(t, "T1", "gb", modA); st != 200 {
		t.Fatalf("gb's own task: %d", st)
	}
	recs := len(x.recs)
	x.moduleGets() // which counts from here
	for _, chain := range [][]string{{"ga", "gb"}, {"gb", "ga", "gb"}, {"gb", "ga"}, {}, nil} {
		for _, line := range []string{modA, zipA} {
			if st, b := x.doChain(t, "T2", chain, line); st != 404 || len(b) != 0 {
				t.Errorf("%q, %s: %d, %d bytes", chain, line, st, len(b))
			}
		}
	}
	if n := x.moduleGets(); n != 0 || len(x.recs) != recs {
		t.Errorf("the 404s asked upstream %d times and wrote %v", n, x.recs[recs:])
	}
	x.allowed["ga"] = true
	st, b := x.doChain(t, "T2", []string{"ga", "gb"}, modA)
	if n := x.moduleGets(); st != 200 || !bytes.Equal(b, x.up.Mod("example.com/a", "v1.0.0")) || n != 0 {
		t.Errorf("both agents may: %d, %d bytes, %d requests to upstream", st, len(b), n)
	}
	if rows, _ := x.stats(t, "ga"); rows != 0 {
		t.Errorf("ga's cache has %d files of its child's", rows)
	}
}

// A-G6: the taint record comes first and is ACKed before any lookup; while auditd refuses it every request gets a
// bare 503; concurrent first requests share one record.
func TestTaintFirst(t *testing.T) {
	x := newFixture(t)
	x.nack["TAINT"] = true
	for range 2 {
		if st, b := x.do(t, "T1", "ga", zipA); st != 503 || len(b) != 0 {
			t.Fatalf("auditd down: %d %q", st, b)
		}
	}
	if x.moduleGets() != 0 {
		t.Fatal("a lookup before the taint record")
	}
	x.nack["TAINT"] = false
	var wg sync.WaitGroup
	for i := range 20 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			line := zipA
			if i%2 == 1 {
				line = modA
			}
			if st, _ := x.do(t, "T1", "ga", line); st != 200 {
				t.Errorf("parallel: %d", st)
			}
		}()
	}
	wg.Wait()
	if n := len(x.records("TAINT", "")); n != 1 {
		t.Errorf("%d taint records for 20 parallel first requests, want 1", n)
	}
	if n := len(x.fills("stored")); n != 2 {
		t.Errorf("%d fills for 2 keys asked 10 times each, want 2", n)
	}
}

// TestLateMissFillsOnce: a request can miss just before another one's fill of the same file ends, and reach fill just
// after. The file is stored then, so nothing is downloaded, recorded or counted again.
func TestLateMissFillsOnce(t *testing.T) {
	x := newFixture(t)
	if st, _ := x.do(t, "T1", "ga", zipA); st != 200 {
		t.Fatalf("fill: %d", st)
	}
	s, _ := x.c.store("ga")
	day := s.dayBytes(time.Now())
	if err := x.c.fill(x.c.task("T2", "ga"), "T2", s, gomodfilter.File{Path: "example.com/a", Version: "v1.0.0", Ext: "zip"}); err != nil {
		t.Errorf("a late miss: %v", err)
	}
	if n, d := len(x.fills("stored")), s.dayBytes(time.Now()); n != 1 || d != day {
		t.Errorf("a late miss filled again: %d fills, %d bytes today, want 1 and %d", n, d, day)
	}
}

// firstWrite records "write" in ev at its first write, after whatever the audit hook recorded.
type firstWrite struct {
	bytes.Buffer
	ev *[]string
}

func (w *firstWrite) Write(b []byte) (int, error) {
	if w.Len() == 0 {
		*w.ev = append(*w.ev, "write")
	}
	return w.Buffer.Write(b)
}

// A-G6 for a hit (#317): a file another task stored is served only after this task's taint record. While auditd
// refuses it, the hit gets a bare 503 with no body and its row is not touched; once ACKed, the record comes before
// the reply's first byte.
func TestTaintFirstOnHit(t *testing.T) {
	x := newFixture(t)
	if st, _ := x.do(t, "T1", "ga", zipA); st != 200 {
		t.Fatalf("fill: %d", st)
	}
	s, _ := x.c.store("ga")
	r0, _ := s.row("go:example.com/a@v1.0.0.zip")
	later := time.Now().Add(2 * time.Hour) // past touch's hour, so a hit would move used_at
	x.c.cfg.Now = func() time.Time { return later }
	x.nack["TAINT"] = true
	if st, b := x.do(t, "T2", "ga", zipA); st != 503 || len(b) != 0 {
		t.Fatalf("a hit while auditd refuses the record: %d, %d body bytes", st, len(b))
	}
	if r, _ := s.row(r0.key); r.usedAt != r0.usedAt {
		t.Errorf("the refused hit touched its row: used_at %d -> %d", r0.usedAt, r.usedAt)
	}
	x.nack["TAINT"] = false
	var ev []string
	audit := x.c.cfg.Audit
	x.c.cfg.Audit = func(rec map[string]any) error {
		if rec["type"] == "TAINT" {
			ev = append(ev, "taint "+rec["subject"].(string))
		}
		return audit(rec)
	}
	req, _ := http.ReadRequest(bufio.NewReader(strings.NewReader(zipA + " HTTP/1.1\r\nHost: proxy\r\n\r\n")))
	w := &firstWrite{ev: &ev}
	x.c.Serve(w, "T2", []string{"ga"}, req)
	if strings.Join(ev, ",") != "taint task:T2,write" || !strings.HasPrefix(w.String(), "HTTP/1.1 200 ") {
		t.Errorf("events %q, reply %.40q", ev, w.String())
	}
	if r, _ := s.row(r0.key); r.usedAt != later.UnixMilli() {
		t.Errorf("the hit did not touch its row: %d", r.usedAt)
	}
}

// A-G10's other preconditions (#317): past the task's byte cap a new miss gets 404 while a hit still works; with every
// fill slot held, a fill that gets none within SlotWait gets 404, and the next one fills.
func TestByteCapAndSlotWait(t *testing.T) {
	x := newFixture(t)
	x.lim.TaskFillMaxBytes = int64(len(x.up.Mod("example.com/a", "v1.0.0")))
	if st, _ := x.do(t, "T1", "ga", modA); st != 200 {
		t.Fatalf("the first fill: %d", st)
	}
	if st, _ := x.do(t, "T1", "ga", zipA); st != 404 {
		t.Errorf("past the task's byte cap: %d", st)
	}
	if st, _ := x.do(t, "T1", "ga", modA); st != 200 {
		t.Errorf("a hit past the byte cap: %d", st)
	}
	if st, _ := x.do(t, "T2", "ga", zipA); st != 200 {
		t.Errorf("another task's fill: %d", st)
	}

	y := newFixture(t)
	y.lim.Slots = 1                       // the store takes its slots when it opens
	synctest.Test(t, func(t *testing.T) { // the clock goes on only while the fill waits for its slot
		s, err := y.c.store("ga")
		if err != nil {
			t.Fatal(err)
		}
		s.slots <- struct{}{}
		t0 := time.Now()
		if st, _ := y.do(t, "T3", "ga", modA); st != 404 || time.Since(t0) != y.lim.SlotWait {
			t.Errorf("a fill with no slot within the wait: %d after %v", st, time.Since(t0))
		}
		<-s.slots
		y.c.Close() // this store's channels are the bubble's, and T3's: nothing outside may use them
	})
	slow := y.downloading(t, "T1", "ga", zipA)
	y.lim.SlotWait = 100 * time.Millisecond
	if st, _ := y.do(t, "T1", "ga", modA); st != 404 {
		t.Errorf("a fill with its slot held: %d", st)
	}
	y.up.Slow(0, 0) // the slow fill goes on
	if st := <-slow; st != 200 {
		t.Errorf("the slow fill: %d", st)
	}
	y.lim.SlotWait = time.Minute
	if st, _ := y.do(t, "T1", "ga", modA); st != 200 {
		t.Errorf("once the slot is free: %d", st)
	}
}

// A-G8 (a): upstream bytes that differ from the signed record are refused: sum_mismatch, an alert, no row, no blob.
// So is a zip that is no zip any more, and a well-formed zip and go.mod with other content, which only the h1
// comparison catches. (c) a blob changed on disk is deleted and filled again.
func TestMismatchAndCorrupt(t *testing.T) {
	x := newFixture(t)
	x.up.Alter("example.com/a", "v1.0.0", "zip", true)
	x.up.AlterContent("example.com/a", "v1.1.0", "zip", true)
	x.up.AlterContent("example.com/a", "v1.0.0", "mod", true)
	h := func(f gomodfilter.File, b []byte) string { // the go command's checks and hash of a file
		t.Helper()
		p := filepath.Join(t.TempDir(), "f")
		os.WriteFile(p, b, 0o600)
		got, err := hash(f, p)
		if err != nil {
			t.Fatalf("%s: %v", f.Key(), err)
		}
		return got
	}
	// the other content is well-formed: it passes those checks with another h1
	for _, f := range []gomodfilter.File{{Path: "example.com/a", Version: "v1.1.0", Ext: "zip"}, {Path: "example.com/a", Version: "v1.0.0", Ext: "mod"}} {
		signed := x.up.Zip(f.Path, f.Version)
		if f.Ext == "mod" {
			signed = x.up.Mod(f.Path, f.Version)
		}
		w := httptest.NewRecorder()
		x.up.ServeHTTP(w, httptest.NewRequest(http.MethodGet, f.Escaped(), nil))
		if h(f, w.Body.Bytes()) == h(f, signed) {
			t.Fatalf("%s: the upstream serves the signed file", f.Key())
		}
	}
	for _, l := range []string{zipA, zipA1, modA} {
		if st, _ := x.do(t, "T1", "ga", l); st != 404 {
			t.Fatalf("%s altered: %d", l, st)
		}
	}
	if len(x.records("CACHE", "sum_mismatch")) != 3 || len(x.fills("stored")) != 0 {
		t.Fatalf("records %v", x.recs)
	}
	if rows, blobs := x.stats(t, "ga"); rows != 0 || blobs != 0 {
		t.Fatalf("%d rows, %d blobs after a mismatch", rows, blobs)
	}
	if tmp, _ := os.ReadDir(filepath.Join(x.root, "ga", tmpDir)); len(tmp) != 0 {
		t.Fatalf("temp files left: %v", tmp)
	}
	x.up.Alter("example.com/a", "v1.0.0", "zip", false)
	if st, _ := x.do(t, "T1", "ga", zipA); st != 200 {
		t.Fatal(st)
	}
	d := x.fills("stored")[0]["sha256"].(string)
	p := filepath.Join(x.root, "ga", blobsDir, d)
	b, _ := os.ReadFile(p)
	b[10] ^= 1
	os.Chmod(p, 0o644)
	os.WriteFile(p, b, 0o444)
	if st, got := x.do(t, "T2", "ga", zipA); st != 200 || !bytes.Equal(got, x.up.Zip("example.com/a", "v1.0.0")) {
		t.Fatalf("after a flipped byte: %d", st)
	}
	if len(x.records("CACHE", "blob_corrupt")) != 1 || len(x.fills("stored")) != 2 {
		t.Fatalf("records %v", x.recs)
	}
	alerts := func() []string { x.mu.Lock(); defer x.mu.Unlock(); return slices.Sorted(slices.Values(x.alerts)) }
	want := []string{"ga blob_corrupt", "ga sum_mismatch", "ga sum_mismatch", "ga sum_mismatch"}
	for end := time.Now().Add(time.Minute); len(alerts()) < len(want) && time.Now().Before(end); { // each goes out on its own goroutine
		time.Sleep(time.Millisecond)
	}
	time.Sleep(10 * time.Millisecond) // for one too many
	if got := alerts(); !slices.Equal(got, want) {
		t.Errorf("alerts %q", got)
	}
}

// A version the checksum database doesn't hold, though upstream serves its file, is a plain 404, not an alert: one
// failed fill record, reason lookup, and no stop (#467). An inconsistent log is sumdb_security: the agent's fills stop
// until cache.purge, with no upstream request, and another agent's don't.
func TestChecksumDatabase(t *testing.T) {
	x := newFixture(t)
	x.up.Unlogged("example.com/b", "v1.1.0", true)
	x.up.Log()
	if st, _ := x.do(t, "T1", "ga", "GET /_cache/go/example.com/b/@v/v1.1.0.zip"); st != 404 || len(x.alerts) != 0 {
		t.Fatalf("a version the log doesn't hold: %d, alerts %v", st, x.alerts)
	}
	l := strings.Join(x.up.Log(), "\n") // the file came, and the checksum database said no
	if f := x.fills("failed"); len(f) != 1 || f[0]["reason"] != "lookup" || f[0]["key"] != "go:example.com/b@v1.1.0.zip" ||
		len(x.records("CACHE", "sumdb_security")) != 0 || !strings.Contains(l, "GET /example.com/b/@v/v1.1.0.zip") ||
		!strings.Contains(l, "GET sum.golang.org/lookup/example.com/b@v1.1.0") {
		t.Fatalf("a version the log doesn't hold: failed fills %v, upstream requests:\n%s", f, l)
	}
	if rows, blobs := x.stats(t, "ga"); rows != 0 || blobs != 0 {
		t.Fatalf("a version the log doesn't hold left %d rows, %d blobs", rows, blobs)
	}
	if st, _ := x.do(t, "T1", "ga", zipA); st != 200 {
		t.Fatal(st)
	}
	x.up.Fork()
	if st, _ := x.do(t, "T1", "ga", zipA1); st != 404 || len(x.records("CACHE", "sumdb_security")) != 1 {
		t.Fatalf("a forked log: %d, records %v", st, x.recs)
	}
	x.up.Log()
	if st, _ := x.do(t, "T1", "ga", "GET /_cache/go/example.com/b/@v/v1.0.0.mod"); st != 404 {
		t.Fatalf("fills after sumdb_security: %d", st)
	}
	if l := x.up.Log(); len(l) != 0 { // the stop refused it, not the forked log once more
		t.Fatalf("a fill after sumdb_security asked upstream %v", l)
	}
	if st, _ := x.do(t, "T2", "gb", zipA1); st != 200 { // gb's own tree state never saw the old log
		t.Fatalf("another agent: %d", st)
	}
	if err := x.c.Purge("ga"); err != nil {
		t.Fatal(err)
	}
	if st, _ := x.do(t, "T1", "ga", zipA1); st != 200 {
		t.Fatalf("after cache.purge: %d", st)
	}
}

// A fill follows no redirect and keeps no cookie (the task's upstream client): a redirect to a file upstream holds
// is a failed fill that never asks for that file, and a cookie upstream sets never comes back on the task's next fill.
func TestFillNoRedirectNoCookie(t *testing.T) {
	x := newFixture(t)
	cert, pool := testCert(t)
	var mu sync.Mutex
	var cookies []string
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		cookies = append(cookies, r.Header.Values("Cookie")...)
		mu.Unlock()
		http.SetCookie(w, &http.Cookie{Name: "upstream", Value: "1", Path: "/"})
		switch {
		case r.Host == SumHost: // both hosts' cookies: the client is one for both
			x.up.Sum().ServeHTTP(w, r)
		case r.URL.Path == "/example.com/a/@v/v1.1.0.zip":
			http.Redirect(w, r, "/example.com/a/@v/v1.0.0.zip", http.StatusFound)
		default:
			x.up.ServeHTTP(w, r)
		}
	}))
	srv.EnableHTTP2 = true
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{cert}}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	x.c.cfg.Roots = pool
	x.c.cfg.Upstream = func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "tcp", srv.Listener.Addr().String())
	}
	if st, _ := x.do(t, "T1", "ga", zipA1); st != 404 {
		t.Errorf("a fill upstream redirects: %d", st)
	}
	if l := x.up.Log(); len(l) != 0 {
		t.Errorf("the fill followed the redirect: %v", l)
	}
	if st, _ := x.do(t, "T1", "ga", zipA); st != 200 {
		t.Fatalf("the task's next fill: %d", st)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(cookies) != 0 {
		t.Errorf("upstream got its cookie back: %q", cookies)
	}
}

// A-G10: past a task's file cap, or the agent's day cap, or below the disk reserve, a miss gets 404; hits still work
// (the byte cap and the slot wait: TestByteCapAndSlotWait). Eviction keeps the store under its limit and the newest
// entries.
func TestCapsAndEviction(t *testing.T) {
	x := newFixture(t)
	x.lim.TaskFillMaxFiles = 1
	x.do(t, "T1", "ga", modA)
	if st, _ := x.do(t, "T1", "ga", zipA); st != 404 {
		t.Errorf("past the task's file cap: %d", st)
	}
	if st, _ := x.do(t, "T1", "ga", modA); st != 200 {
		t.Errorf("a hit past the cap: %d", st)
	}
	x.lim.TaskFillMaxFiles = 100
	x.lim.AgentFillDayBytes = 1
	if st, _ := x.do(t, "T2", "ga", zipA); st != 404 {
		t.Errorf("past the day cap: %d", st)
	}
	x.lim.AgentFillDayBytes = 1 << 30
	x.c.cfg.Free = func(string) (int64, error) { return x.lim.ReserveBytes, nil }
	if st, _ := x.do(t, "T2", "ga", zipA); st != 404 {
		t.Errorf("at the reserve: %d", st)
	}
	x.c.cfg.Free = nil // statfs
	x.lim.ReserveBytes = 0
	z := int64(len(x.up.Zip("example.com/a", "v1.0.0")))
	s0, _ := x.c.store("ga")
	x.lim.AgentMaxBytes = 3*z + s0.overhead() + z/2 // three zips and the index pass 90%
	for _, l := range []string{zipA, zipA1, "GET /_cache/go/example.com/b/@v/v1.0.0.zip", "GET /_cache/go/example.com/b/@v/v1.1.0.zip"} {
		if st, _ := x.do(t, "T2", "ga", l); st != 200 {
			t.Fatalf("%s: %d", l, st)
		}
		time.Sleep(2 * time.Millisecond) // filled_at orders them
	}
	s, _ := x.c.store("ga")
	if u, _ := s.usage(); u+s.overhead() > x.lim.AgentMaxBytes {
		t.Errorf("usage %d and overhead %d over the limit %d", u, s.overhead(), x.lim.AgentMaxBytes)
	}
	if _, ok := s.row("go:example.com/b@v1.1.0.zip"); !ok {
		t.Error("eviction dropped the newest entry")
	}
	if _, ok := s.row("go:example.com/a@v1.0.0.zip"); ok {
		t.Error("eviction kept the oldest entry")
	}
}

// A-G9, A-G12: cache.purge empties one agent's store (rows, blobs, checksum state) while another keeps its hits; a
// revoked task's fill in flight inserts no row; the start sweep removes temp files, orphan blobs and rows without blobs.
func TestPurgeRevokeSweep(t *testing.T) {
	x := newFixture(t)
	x.do(t, "T1", "ga", zipA)
	x.do(t, "T2", "gb", zipA)
	if err := x.c.Purge("ga"); err != nil {
		t.Fatal(err)
	}
	if rows, blobs := x.stats(t, "ga"); rows != 0 || blobs != 0 {
		t.Fatalf("after purge: %d rows, %d blobs", rows, blobs)
	}
	if ents, _ := os.ReadDir(filepath.Join(x.root, "ga", sumdbDir)); len(ents) != 0 {
		t.Fatalf("checksum state after purge: %v", ents)
	}
	x.up.Log()
	if st, _ := x.do(t, "T2", "gb", zipA); st != 200 || x.moduleGets() != 0 {
		t.Fatal("gb lost its hit")
	}
	if len(x.records("CACHE", "purge")) != 1 {
		t.Fatal("no purge record")
	}
	// a slow upstream: the task is revoked mid-download
	done := x.downloading(t, "T1", "ga", zipA1)
	x.mu.Lock()
	x.live["T1"] = false
	x.mu.Unlock()
	x.c.Revoke("T1")
	if st := <-done; st != 404 {
		t.Fatalf("a revoked fill: %d", st)
	}
	if rows, _ := x.stats(t, "ga"); rows != 0 {
		t.Fatal("a revoked task's fill inserted a row")
	}
	x.up.Slow(0, 0)
	// a crash's leftovers
	x.do(t, "T2", "ga", zipA)
	s, _ := x.c.store("ga")
	os.WriteFile(filepath.Join(x.root, "ga", tmpDir, "left"), []byte("x"), 0o600)
	os.WriteFile(filepath.Join(x.root, "ga", blobsDir, strings.Repeat("0", 64)), []byte("orphan"), 0o444)
	s.db.Exec(`INSERT INTO entries VALUES('go:example.com/z@v1.0.0.zip', ?, 1, 'h1:x', 'proxy.golang.org', 'T9', 0, 0)`, strings.Repeat("1", 64))
	x.c.Close()
	if err := x.c.Open("ga", "gb", "gz"); err != nil { // the proxy's start; gz has no store
		t.Fatal(err)
	}
	if rows, blobs := x.stats(t, "ga"); rows != 1 || blobs != 1 {
		t.Errorf("after the start sweep: %d rows, %d blobs, want the one good entry", rows, blobs)
	}
	if tmp, _ := os.ReadDir(filepath.Join(x.root, "ga", tmpDir)); len(tmp) != 0 {
		t.Errorf("temp files after the start sweep: %v", tmp)
	}
}

// A fill's blob is safe from the rename to its row: another fill that fails, and the nightly eviction, delete only the
// blobs no row names and no fill holds.
func TestFillsKeepEachOthersBlobs(t *testing.T) {
	x := newFixture(t)
	held, hold := make(chan struct{}), make(chan struct{})
	audit := x.c.cfg.Audit
	x.c.cfg.Audit = func(rec map[string]any) error {
		if rec["type"] == "CACHE" && rec["event"] == "fill" {
			switch rec["key"] {
			case "go:example.com/a@v1.0.0.zip":
				close(held)
				<-hold // the blob is in blobs/, its row not yet
			case "go:example.com/a@v1.1.0.zip":
				return errors.New("NACK UNAVAILABLE")
			}
		}
		return audit(rec)
	}
	done := make(chan int)
	go func() { st, _ := x.do(t, "T1", "ga", zipA); done <- st }()
	<-held
	if st, _ := x.do(t, "T1", "ga", zipA1); st != 404 {
		t.Errorf("a fill whose record was refused: %d", st)
	}
	if err := x.c.Nightly("ga"); err != nil {
		t.Fatal(err)
	}
	close(hold)
	if st := <-done; st != 200 {
		t.Fatalf("the held fill: %d", st)
	}
	if rows, blobs := x.stats(t, "ga"); rows != 1 || blobs != 1 {
		t.Fatalf("%d rows, %d blobs, want the held fill's one", rows, blobs)
	}
	x.up.Log()
	if st, b := x.do(t, "T2", "ga", zipA); st != 200 || !bytes.Equal(b, x.up.Zip("example.com/a", "v1.0.0")) || x.moduleGets() != 0 {
		t.Fatalf("the held fill's hit: %d", st)
	}
}

// A store rootd deleted and made again (agent.remove, a purge with the proxy stopped) is opened afresh: the cache never
// serves or writes the old one.
func TestStoreRemade(t *testing.T) {
	x := newFixture(t)
	x.do(t, "T1", "ga", zipA)
	os.RemoveAll(filepath.Join(x.root, "ga"))
	if st, _ := x.do(t, "T1", "ga", zipA); st != 404 {
		t.Fatalf("a deleted store: %d", st)
	}
	os.Mkdir(filepath.Join(x.root, "ga"), 0o700)
	x.up.Log()
	if st, _ := x.do(t, "T1", "ga", zipA); st != 200 || x.moduleGets() != 1 {
		t.Fatalf("a new store: %d, it must miss", st)
	}
}

// The nightly eviction drops rows idle past MaxIdleDays, with no network.
func TestNightly(t *testing.T) {
	x := newFixture(t)
	x.do(t, "T1", "ga", zipA)
	now := time.Now().Add(31 * 24 * time.Hour)
	x.c.cfg.Now = func() time.Time { return now }
	x.up.Log()
	if err := x.c.Nightly("ga"); err != nil {
		t.Fatal(err)
	}
	if rows, blobs := x.stats(t, "ga"); rows != 0 || blobs != 0 || len(x.up.Log()) != 0 {
		t.Fatalf("after 31 idle days: %d rows, %d blobs", rows, blobs)
	}
}

// §6.2 Fill's caps count the fills in flight: concurrent misses from one task can't pass its file or byte cap, nor two
// tasks the agent's day cap, and the fills a cap refused give back what they held, so one more file fits a cap raised
// by one file, and no more.
func TestConcurrentMissesShareTheCaps(t *testing.T) {
	lines := []string{zipA, zipA1, "GET /_cache/go/example.com/b/@v/v1.0.0.zip", "GET /_cache/go/example.com/b/@v/v1.1.0.zip"}
	for _, tc := range []struct {
		name  string
		room  func(l *Limits, files int, bytes int64) // the cap that lets files files in, the last after bytes stored
		tasks []string
	}{
		{"task files", func(l *Limits, files int, _ int64) { l.TaskFillMaxFiles = files }, []string{"T1"}},
		{"task bytes", func(l *Limits, _ int, bytes int64) { l.TaskFillMaxBytes = bytes + 1 }, []string{"T1"}},
		{"agent day bytes", func(l *Limits, _ int, bytes int64) { l.AgentFillDayBytes = bytes + 1 }, []string{"T1", "T2"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			x := newFixture(t)
			tc.room(&x.lim, 1, 0)
			x.up.Slow(300*time.Millisecond, 0) // every miss is in flight before the first one stores its file
			var wg sync.WaitGroup
			for i, l := range lines {
				wg.Add(1)
				go func() { defer wg.Done(); x.do(t, tc.tasks[i%len(tc.tasks)], "ga", l) }()
			}
			wg.Wait()
			fills := x.fills("stored")
			if len(fills) != 1 {
				t.Fatalf("%d concurrent misses stored %d files past a cap of one, want 1", len(lines), len(fills))
			}
			x.up.Slow(0, 0)
			tc.room(&x.lim, 2, fills[0]["bytes"].(int64))
			var rest []string // the misses a cap refused
			for _, l := range lines {
				if m, v, _ := strings.Cut(strings.TrimPrefix(l, "GET /_cache/go/"), "/@v/"); "go:"+m+"@"+v != fills[0]["key"] {
					rest = append(rest, l)
				}
			}
			if st, _ := x.do(t, tc.tasks[0], "ga", rest[0]); st != 200 {
				t.Errorf("one more file under a cap raised by one: %d", st)
			}
			if st, _ := x.do(t, tc.tasks[len(tc.tasks)-1], "ga", rest[1]); st != 404 {
				t.Errorf("a second file under a cap raised by one: %d", st)
			}
		})
	}
}

// A fill that waited for its slot checks the caps again before it asks upstream: the cap that the fill ahead of it
// reached stops it with no request.
func TestCapsAgainAfterTheSlot(t *testing.T) {
	x := newFixture(t)
	x.lim.Slots, x.lim.TaskFillMaxBytes = 1, 1 // the store takes its slots when it opens
	s, _ := x.c.store("ga")
	x.up.Slow(time.Hour, 0)
	first := make(chan int)
	go func() { st, _ := x.do(t, "T1", "ga", zipA); first <- st }()
	for i := 0; len(s.slots) == 0; i++ {
		if i == 200 {
			t.Fatal("the first fill never took the slot")
		}
		time.Sleep(5 * time.Millisecond)
	}
	go func() { time.Sleep(200 * time.Millisecond); x.up.Slow(0, 0) }() // the first goes on once the next one waits
	if st, _ := x.do(t, "T1", "ga", zipA1); st != 404 {
		t.Errorf("a fill past the cap the fill ahead of it reached: %d", st)
	}
	if st := <-first; st != 200 {
		t.Fatalf("the first fill: %d", st)
	}
	for _, l := range x.up.Log() {
		if strings.Contains(l, "v1.1.0") {
			t.Errorf("a fill past the cap asked upstream: %s", l)
		}
	}
}

// A fill makes room before its first byte, from the reply's Content-Length: after budget.set lowers
// cache.agent_max_bytes below what the store holds, eviction, not the kernel limit on the store, which counts every
// byte, must be what lets the next fill in.
func TestRoomBeforeTheFirstByte(t *testing.T) {
	x := newFixture(t)
	for _, l := range []string{zipA, zipA1, "GET /_cache/go/example.com/b/@v/v1.0.0.zip"} {
		if st, _ := x.do(t, "T1", "ga", l); st != 200 {
			t.Fatalf("%s: %d", l, st)
		}
		time.Sleep(2 * time.Millisecond) // filled_at orders them
	}
	s, _ := x.c.store("ga")
	z := int64(len(x.up.Zip("example.com/a", "v1.0.0")))
	x.lim.AgentMaxBytes = 2*z + s.overhead() // below the three zips the store holds
	x.up.Slow(0, 64<<10)                     // the body takes over a second
	done := make(chan int)
	go func() { st, _ := x.do(t, "T1", "ga", "GET /_cache/go/example.com/b/@v/v1.1.0.zip"); done <- st }()
	for i := 0; ; i++ {
		if ents, _ := os.ReadDir(filepath.Join(x.root, "ga", tmpDir)); len(ents) > 0 {
			break
		}
		if i == 400 {
			t.Fatal("the fill made no temp file")
		}
		time.Sleep(5 * time.Millisecond)
	}
	if u, _ := s.usage(); u+z > x.lim.AgentMaxBytes {
		t.Errorf("the fill's temp file exists while the blobs hold %d bytes: no room for its %d under the limit %d", u, z, x.lim.AgentMaxBytes)
	}
	if st := <-done; st != 200 {
		t.Errorf("the fill after the lower limit: %d", st)
	}
}

// Eviction counts a fill's file once, though it sits in tmp/ when the fill checks the store again for its real size:
// a fill that fits under 90% with the store's other entry evicts nothing.
func TestEvictionCountsTheFillOnce(t *testing.T) {
	x := newFixture(t)
	if st, _ := x.do(t, "T1", "ga", zipA); st != 200 {
		t.Fatal(st)
	}
	s, _ := x.c.store("ga")
	z := int64(len(x.up.Zip("example.com/a", "v1.0.0")))
	x.lim.AgentMaxBytes = (2*z + s.overhead() + z/2) * 10 / 9 // two zips stay under 90% with z/2 to spare; three don't
	if st, _ := x.do(t, "T1", "ga", zipA1); st != 200 {
		t.Fatal(st)
	}
	if _, ok := s.row("go:example.com/a@v1.0.0.zip"); !ok {
		t.Error("a fill that fits evicted the store's other entry")
	}
}

// A store whose start sweep fails is closed again: each request for its agent opens it anew, and nothing leaks.
func TestStoreSweepFailureCloses(t *testing.T) {
	x := newFixture(t)
	if err := os.MkdirAll(filepath.Join(x.root, "ga", blobsDir, "not-a-blob", "x"), 0o700); err != nil { // the sweep can't delete it
		t.Fatal(err)
	}
	fds := func() (n int) {
		for fd := range 4096 {
			if _, err := unix.FcntlInt(uintptr(fd), unix.F_GETFD, 0); err == nil {
				n++
			}
		}
		return n
	}
	n0 := fds()
	for range 20 {
		if _, err := x.c.store("ga"); err == nil {
			t.Fatal("a store whose sweep failed opened")
		}
	}
	if n := fds(); n > n0+2 {
		t.Errorf("%d descriptors open after 20 failed opens, %d before", n, n0)
	}
}

// The sumdb_security stop is on disk: a proxy restart (a new Cache over the same stores) keeps the agent's fills
// stopped, with no upstream request, until cache.purge, and a purge that fails keeps it too; hits still work.
func TestChecksumStopSurvivesRestart(t *testing.T) {
	x := newFixture(t)
	restart := func() {
		cfg := x.c.cfg
		x.c.Close()
		x.c = New(cfg)
		t.Cleanup(x.c.Close)
	}
	if st, _ := x.do(t, "T1", "ga", zipA); st != 200 {
		t.Fatal(st)
	}
	x.up.Fork()
	if st, _ := x.do(t, "T1", "ga", zipA1); st != 404 || len(x.records("CACHE", "sumdb_security")) != 1 {
		t.Fatalf("a forked log: %d, records %v", st, x.recs)
	}
	restart()
	x.up.Log()
	if st, _ := x.do(t, "T1", "ga", "GET /_cache/go/example.com/b/@v/v1.0.0.mod"); st != 404 {
		t.Errorf("a fill after the stop and a restart: %d", st)
	}
	if l := x.up.Log(); len(l) != 0 {
		t.Errorf("a fill after the stop and a restart asked upstream %v", l)
	}
	if st, _ := x.do(t, "T1", "ga", zipA); st != 200 {
		t.Errorf("a hit after the stop and a restart: %d", st)
	}
	if os.Geteuid() != 0 { // root unlinks beneath a 0500 dir
		locked := filepath.Join(x.root, "ga", blobsDir, "locked")
		os.MkdirAll(filepath.Join(locked, "x"), 0o700)
		os.Chmod(locked, 0o500)
		if err := x.c.Purge("ga"); err == nil {
			t.Error("a purge that can't empty blobs/ succeeded")
		}
		os.Chmod(locked, 0o700)
		if st, _ := x.do(t, "T1", "ga", zipA1); st != 404 || len(x.up.Log()) != 0 {
			t.Errorf("a fill after a failed purge: %d, or it asked upstream", st)
		}
	}
	if err := x.c.Purge("ga"); err != nil {
		t.Fatal(err)
	}
	restart()
	if st, _ := x.do(t, "T1", "ga", zipA1); st != 200 {
		t.Errorf("after cache.purge and a restart: %d", st)
	}
}

// Large cache.max_idle_days and cache.agent_max_bytes values don't wrap the eviction math: a day count past a
// time.Duration keeps a row used just now, and a limit past max*9 evicts nothing.
func TestEvictionLimitsDontWrap(t *testing.T) {
	x := newFixture(t)
	x.lim.AgentMaxBytes = 2e18
	for _, l := range []string{zipA, zipA1} {
		if st, _ := x.do(t, "T1", "ga", l); st != 200 {
			t.Fatalf("%s: %d", l, st)
		}
	}
	if rows, _ := x.stats(t, "ga"); rows != 2 {
		t.Errorf("cache.agent_max_bytes = 2e18: %d rows left of 2", rows)
	}
	x.lim.MaxIdleDays = 1000000
	if err := x.c.Nightly("ga"); err != nil {
		t.Fatal(err)
	}
	if rows, blobs := x.stats(t, "ga"); rows != 2 || blobs != 2 {
		t.Errorf("cache.max_idle_days = 1000000: %d rows and %d blobs left of 2", rows, blobs)
	}
}

// §6.2 Fill and Audit: a fill that fails sends one best-effort CACHE fill record, result failed, with its task, its
// key and why, and the task gets the bare 404 also when auditd refuses that record. A hit, and a miss that waited on
// another miss's fill of its key, send none. A task can fail fills as fast as it asks, so past 500 its failures only
// count, and its revoke sends one fill_flood record with the count; a fill still running then sends its own record.
func TestFailedFillsAudited(t *testing.T) {
	x := newFixture(t)
	n := 0
	want := func(task, key, reason string) {
		t.Helper()
		f := x.fills("failed")
		if len(f) != n+1 {
			t.Fatalf("%s: %d failed fill records, want %d: %v", reason, len(f), n+1, f)
		}
		n++
		w := map[string]any{"type": "CACHE", "event": "fill", "agent": "ga", "task": task, "key": "go:" + key,
			"result": "failed", "reason": reason}
		if !reflect.DeepEqual(f[n-1], w) {
			t.Errorf("the failed fill record %v, want %v", f[n-1], w)
		}
	}
	miss := func(task, line string) {
		t.Helper()
		if st, _ := x.do(t, task, "ga", line); st != 404 {
			t.Fatalf("%s: %d, want 404", line, st)
		}
	}
	if st, _ := x.do(t, "T1", "ga", modA); st != 200 {
		t.Fatal(st)
	}
	if st, _ := x.do(t, "T1", "ga", modA); st != 200 || len(x.fills("failed")) != 0 {
		t.Fatalf("a fill and a hit: %d, records %v", st, x.recs)
	}
	miss("T1", "GET /_cache/go/example.com/a/@v/v1.9.0.zip") // upstream has no such version
	want("T1", "example.com/a@v1.9.0.zip", "download")
	x.up.Alter("example.com/a", "v1.0.0", "zip", true)
	miss("T1", zipA)
	want("T1", "example.com/a@v1.0.0.zip", "sum_mismatch")
	x.up.Alter("example.com/a", "v1.0.0", "zip", false)
	x.lim.TaskFillMaxFiles = 1
	miss("T1", zipA)
	want("T1", "example.com/a@v1.0.0.zip", "cap")
	x.lim.TaskFillMaxFiles = 100
	x.c.cfg.Free = func(string) (int64, error) { return 0, nil }
	miss("T1", zipA)
	want("T1", "example.com/a@v1.0.0.zip", "reserve")
	x.c.cfg.Free = func(string) (int64, error) { return 100 << 30, nil }
	limits := x.c.cfg.Limits
	x.c.cfg.Limits = func() (Limits, error) { return Limits{}, errors.New("budgets.toml: line 3: bad value") }
	miss("T1", zipA)
	want("T1", "example.com/a@v1.0.0.zip", "internal")
	x.c.cfg.Limits = limits

	// two misses of one key at once: one fill and one record; a record auditd refuses still leaves a bare 404
	x.up.Alter("example.com/a", "v1.1.0", "zip", true)
	x.up.Slow(300*time.Millisecond, 0)
	for i := 0; ; i++ {
		x.up.Log()
		var wg sync.WaitGroup
		for range 2 {
			wg.Go(func() { miss("T1", zipA1) })
		}
		wg.Wait()
		if x.moduleGets() == 1 {
			break
		}
		if i == 20 {
			t.Fatal("two misses at once never shared a fill")
		}
		n += 2 // the machine stood still, so the first fill had ended when the other miss came: two fills, two records
	}
	want("T1", "example.com/a@v1.1.0.zip", "sum_mismatch")
	x.up.Slow(0, 0)
	x.nack["CACHE"] = true
	miss("T1", zipA1)
	x.nack["CACHE"] = false
	x.up.Alter("example.com/a", "v1.1.0", "zip", false)

	// the task's revoke during the download
	done := x.downloading(t, "T2", "ga", zipA)
	x.mu.Lock()
	x.live["T2"] = false
	x.mu.Unlock()
	x.c.Revoke("T2")
	if st := <-done; st != 404 {
		t.Fatalf("a revoked fill: %d", st)
	}
	want("T2", "example.com/a@v1.0.0.zip", "gone")
	x.up.Slow(0, 0)

	// an inconsistent checksum log stops the agent's fills: the one that found it, and the next one before any request
	x.up.Fork()
	miss("T1", "GET /_cache/go/example.com/b/@v/v1.0.0.mod")
	want("T1", "example.com/b@v1.0.0.mod", "stopped")
	miss("T1", "GET /_cache/go/example.com/b/@v/v1.1.0.mod")
	want("T1", "example.com/b@v1.1.0.mod", "stopped")

	// past 500 a task's failures only count; its revoke sends the count
	for range 503 {
		miss("T3", zipA)
	}
	if got := len(x.fills("failed")) - n; got != 500 {
		t.Errorf("503 failures of one task sent %d records, want 500", got)
	}
	x.c.Revoke("T3")
	w := map[string]any{"type": "CACHE", "event": "fill_flood", "agent": "ga", "task": "T3", "count": 3}
	for i := 0; len(x.records("CACHE", "fill_flood")) == 0 && i < 200; i++ {
		time.Sleep(5 * time.Millisecond)
	}
	if f := x.records("CACHE", "fill_flood"); len(f) != 1 || !reflect.DeepEqual(f[0], w) {
		t.Errorf("fill_flood records %v, want one %v", f, w)
	}

	// no fill slot within the wait
	y := newFixture(t)
	y.lim.Slots = 1 // the store takes its slots when it opens
	slow := y.downloading(t, "T1", "ga", zipA)
	y.lim.SlotWait = 100 * time.Millisecond
	if st, _ := y.do(t, "T1", "ga", modA); st != 404 {
		t.Errorf("a fill with no slot within the wait: %d", st)
	}
	y.up.Slow(0, 0) // the slow fill goes on
	if st := <-slow; st != 200 {
		t.Errorf("the slow fill: %d", st)
	}
	y.lim.SlotWait = time.Minute
	w = map[string]any{"type": "CACHE", "event": "fill", "agent": "ga", "task": "T1", "key": "go:example.com/a@v1.0.0.mod",
		"result": "failed", "reason": "busy"}
	if f := y.fills("failed"); len(f) != 1 || !reflect.DeepEqual(f[0], w) {
		t.Errorf("failed fill records %v, want one %v", f, w)
	}

	// a checksum database lookup that fails (its notes don't verify with this key), in a store with no tree state yet
	y.c.cfg.Key = SumKey
	if st, _ := y.do(t, "T2", "gb", zipA1); st != 404 {
		t.Errorf("a failed lookup: %d", st)
	}
	w = map[string]any{"type": "CACHE", "event": "fill", "agent": "gb", "task": "T2", "key": "go:example.com/a@v1.1.0.zip",
		"result": "failed", "reason": "lookup"}
	if f := y.fills("failed"); len(f) != 2 || !reflect.DeepEqual(f[1], w) {
		t.Errorf("failed fill records %v, want %v last", f, w)
	}

	// a fill still running at the revoke of a task past 500 failures sends its record: the revoke already sent the count.
	// The revoke's cancel returns only once the fill has answered, so the fill fails before the rest of the revoke (#485)
	y.c.cfg.Free = func(string) (int64, error) { return 0, nil }
	for range 500 {
		if st, _ := y.do(t, "T3", "ga", zipA1); st != 404 {
			t.Fatalf("below the reserve: %d", st)
		}
	}
	y.c.cfg.Free = func(string) (int64, error) { return 100 << 30, nil }
	slow = y.downloading(t, "T3", "ga", zipA1)
	y.mu.Lock()
	y.live["T3"] = false
	y.mu.Unlock()
	y.c.mu.Lock()
	ts := y.c.tasks["T3"]
	y.c.mu.Unlock()
	cancel, st := ts.cancel, 0
	ts.cancel = func() {
		cancel()
		select {
		case st = <-slow:
		case <-time.After(10 * time.Second):
		}
	}
	y.c.Revoke("T3")
	if st != 404 {
		t.Errorf("a fill revoked past 500 failures: %d", st)
	}
	var t3 []map[string]any
	for _, r := range y.fills("failed") {
		if r["task"] == "T3" {
			t3 = append(t3, r)
		}
	}
	if len(t3) != 501 || t3[500]["reason"] != "gone" {
		t.Errorf("%d failed fill records of T3, want 501, the last the revoked fill's with reason gone", len(t3))
	}
	if f := y.records("CACHE", "fill_flood"); len(f) != 0 {
		t.Errorf("fill_flood records %v for a task with no record skipped", f)
	}
}
