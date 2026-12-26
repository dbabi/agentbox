//go:build livegoproxy

package gocache

// The live tests are issue #309's checks against the real proxy.golang.org, outside the box: go test -tags
// livegoproxy, which .github/workflows/gofacts.yml runs on a GitHub-hosted runner (the VM gates use a fake
// proxy.golang.org and a fake sum.golang.org). Requests take a Go task's path: the in-task filter, the proxy's CONNECT
// and /_cache/ handling, and the cache, with the pinned sum.golang.org key. Only rootd's pinned dial (the system
// resolver's answer here), auditd and the filter's taint through the gate are stand-ins.

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"agentbox/internal/ops"
	"agentbox/internal/proxy"
	"agentbox/internal/rootd/resolve"
	"agentbox/internal/taskrun/gomodfilter"
)

const (
	// the module the fill fetches, and sum.golang.org's lines for it, as a go.sum holds them
	liveMod, liveVer = "golang.org/x/text", "v0.3.0"
	liveZipH1        = "h1:g61tztE5qeGQ89tm6NTjjM9VPIm088od1l6aSorWRWg="
	liveModH1        = "h1:NqM8EUOU14njkJ3fqMW+pc6Ldnwhi/IjpwHt7yyuwOQ="
	// a version the Go team took down from proxy.golang.org: a backdoored typosquat of github.com/boltdb/bolt
	// (GO-2025-3451). TestLiveFacts checks that sum.golang.org's log holds it, so the proxy once served it.
	goneMod, goneVer = "github.com/boltdb-go/bolt", "v1.3.1"
)

// live is the box's path to the cache in one process: the proxy and the cache, with one agent, go1, whose own list
// holds proxy.golang.org:443 and sum.golang.org:443 (deputy hosts: never in common.list).
type live struct {
	srv *proxy.Server
	c   *Cache

	mu      sync.Mutex
	recs    []map[string]any
	alerts  []string
	tunnels map[string]int // per task: the proxy's CONNECT dials
	dials   map[string]int // per task and host: the cache's own upstream dials
}

func newLive(t *testing.T) *live {
	t.Helper()
	egress, root := t.TempDir(), t.TempDir()
	if err := os.WriteFile(filepath.Join(egress, "go1.list"), []byte(Upstream+":443\n"+SumHost+":443\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(root, "go1"), 0o700); err != nil {
		t.Fatal(err)
	}
	x := &live{tunnels: map[string]int{}, dials: map[string]int{}}
	x.c = New(Config{Root: root, Key: SumKey, Limits: func() (Limits, error) { return DefaultLimits(), nil },
		Upstream: func(ctx context.Context, task, host string) (net.Conn, error) {
			x.count(x.dials, task+" "+host)
			return (&net.Dialer{}).DialContext(ctx, "tcp", host+":443")
		},
		Audit:   x.audit,
		Alert:   func(agent, reason string) { x.mu.Lock(); x.alerts = append(x.alerts, agent+" "+reason); x.mu.Unlock() },
		Allowed: func(agent string) bool { return agent == "go1" },
		Private: func(string) string { return "" },
		Live:    func(string) bool { return true },
	})
	t.Cleanup(x.c.Close)
	x.srv = &proxy.Server{Egress: egress, Dial: x, Record: x.audit, Cache: x.c,
		Deny: func(d ops.DenyRecord) string { t.Errorf("the proxy refused: %+v", d); return d.ID }}
	return x
}

func (x *live) audit(rec map[string]any) error {
	x.mu.Lock()
	defer x.mu.Unlock()
	x.recs = append(x.recs, rec)
	return nil
}

func (x *live) count(m map[string]int, task string) { x.mu.Lock(); m[task]++; x.mu.Unlock() }

// counts are task's tunnels, and its cache's dials to proxy.golang.org and to sum.golang.org.
func (x *live) counts(task string) (tunnels, dials, sums int) {
	x.mu.Lock()
	defer x.mu.Unlock()
	return x.tunnels[task], x.dials[task+" "+Upstream], x.dials[task+" "+SumHost]
}

// Dial is rootd's pinned dial for the proxy's CONNECT (proxy.Dialer).
func (x *live) Dial(ctx context.Context, h proxy.Holder, e resolve.Entry) (net.Conn, error) {
	x.count(x.tunnels, h.Task)
	return (&net.Dialer{}).DialContext(ctx, "tcp", e.String())
}

// sock is a new connection to task's proxy socket.
func (x *live) sock(task string) net.Conn {
	c, s := net.Pipe()
	go x.srv.Serve(task, "go1", []string{"agent:go1"}, s)
	return c
}

// tunnel is the filter's live-check connection: CONNECT proxy.golang.org:443 on task's proxy socket, then TLS offering
// h2 and http/1.1.
func (x *live) tunnel(ctx context.Context, task string) (*tls.Conn, error) {
	c := x.sock(task)
	io.WriteString(c, "CONNECT "+Upstream+":443 HTTP/1.1\r\nHost: "+Upstream+":443\r\n\r\n")
	resp, err := http.ReadResponse(bufio.NewReader(c), &http.Request{Method: http.MethodConnect})
	if err == nil && resp.StatusCode != http.StatusOK {
		err = fmt.Errorf("CONNECT: %s", resp.Status)
	}
	if err != nil {
		c.Close()
		return nil, err
	}
	tc := tls.Client(c, &tls.Config{ServerName: Upstream, NextProtos: []string{"h2", "http/1.1"}, MinVersion: tls.VersionTLS12})
	if err := tc.HandshakeContext(ctx); err != nil {
		c.Close()
		return nil, err
	}
	return tc, nil
}

// TestLiveFacts is A-G3's three facts about the live proxy.golang.org (#309 Gate item 1), through the proxy's CONNECT
// tunnel, as the filter's live check makes it: a .zip answers 200, not a redirect; HTTP/2 works through the tunnel;
// a version the Go team took down never answers 200 on .info, the one answer that passes the live check (ARCHITECTURE.md
// §6.2). It answers 403 for a module the proxy holds to be malicious; 404 or 410 would refuse it too. If the .zip or the
// takedown fact fails, rootd must stop setting the filter GOPROXY.
func TestLiveFacts(t *testing.T) {
	x := newLive(t)
	var alpn []string
	tr := &http.Transport{ForceAttemptHTTP2: true, MaxConnsPerHost: 1,
		DialTLSContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			tc, err := x.tunnel(ctx, "T0")
			if err == nil {
				x.mu.Lock()
				alpn = append(alpn, tc.ConnectionState().NegotiatedProtocol)
				x.mu.Unlock()
			}
			return tc, err
		}}
	defer tr.CloseIdleConnections()
	noRedirect := func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	client := &http.Client{Transport: tr, CheckRedirect: noRedirect}
	get := func(c *http.Client, url string) (*http.Response, []byte) {
		t.Helper()
		ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
		defer cancel()
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
		if err != nil {
			t.Fatal(err)
		}
		resp, err := c.Do(req)
		if err != nil {
			t.Fatalf("GET %s: %v", url, err)
		}
		defer resp.Body.Close()
		b, err := io.ReadAll(resp.Body)
		if err != nil {
			t.Fatalf("GET %s: %v", url, err)
		}
		return resp, b
	}

	zip := gomodfilter.File{Path: liveMod, Version: liveVer, Ext: "zip"}
	resp, b := get(client, "https://"+Upstream+zip.Escaped())
	t.Logf("gofacts: %s: %s over %s, %d bytes, Location %q", zip.Key(), resp.Status, resp.Proto, len(b), resp.Header.Get("Location"))
	if resp.StatusCode != http.StatusOK || resp.Header.Get("Location") != "" {
		t.Errorf("a .zip answers %s with Location %q, want 200 and no redirect", resp.Status, resp.Header.Get("Location"))
	}
	x.mu.Lock()
	protos := slices.Clone(alpn)
	x.mu.Unlock()
	t.Logf("gofacts: ALPN through the proxy's tunnel: %q", protos)
	if resp.ProtoMajor != 2 || len(protos) == 0 || slices.ContainsFunc(protos, func(p string) bool { return p != "h2" }) {
		t.Errorf("HTTP/2 through the tunnel: %s, ALPN %q", resp.Proto, protos)
	}

	gone := gomodfilter.File{Path: goneMod, Version: goneVer, Ext: "info"}
	resp, b = get(client, "https://"+Upstream+gone.Escaped())
	t.Logf("gofacts: %s, taken down: %s %.200q", gone.Key(), resp.Status, bytes.TrimSpace(b))
	if !slices.Contains([]int{http.StatusForbidden, http.StatusNotFound, http.StatusGone}, resp.StatusCode) {
		t.Errorf("a version the Go team took down answers %s on .info, want 403, 404 or 410", resp.Status)
	}
	// sum.golang.org's log holds the version, so the proxy once served it: it was taken down, not never published.
	// Asked directly: proxy.golang.org doesn't serve the checksum database (#445).
	lookup := "https://sum.golang.org/lookup/" + goneMod + "@" + goneVer
	resp, b = get(&http.Client{CheckRedirect: noRedirect}, lookup)
	t.Logf("gofacts: %s: %s %.200q", lookup, resp.Status, b)
	if resp.StatusCode != http.StatusOK || !bytes.Contains(b, []byte("\n"+goneMod+" "+goneVer+" h1:")) {
		t.Errorf("sum.golang.org's log does not hold %s@%s, so it proves no takedown", goneMod, goneVer)
	}
	if tunnels, dials, sums := x.counts("T0"); tunnels == 0 || dials+sums != 0 {
		t.Errorf("%d tunnels and %d cache dials, want the tunnel only", tunnels, dials+sums)
	}
}

// TestLiveFill is #309 Gate item 2 outside the box: a Go task's first requests fill the agent's cache from the live
// proxy.golang.org, checked against sum.golang.org's log with the pinned key, and the next task gets the same bytes
// from the store with no upstream request: its one tunnel is the filter's live check. The cache reads sum.golang.org
// itself: proxy.golang.org answers 404 under /sumdb/ (#445).
func TestLiveFill(t *testing.T) {
	x := newLive(t)
	var first map[string][]byte
	for _, task := range []string{"T1", "T2"} {
		var taints atomic.Int32
		f := &gomodfilter.Filter{Taint: func() error { taints.Add(1); return nil },
			Dial: func(context.Context) (net.Conn, error) { return x.sock(task), nil }}
		got := map[string][]byte{}
		for _, ext := range []string{"info", "mod", "zip"} {
			file := gomodfilter.File{Path: liveMod, Version: liveVer, Ext: ext}
			w := httptest.NewRecorder()
			f.ServeHTTP(w, httptest.NewRequest(http.MethodGet, file.Escaped(), nil))
			if w.Code != http.StatusOK {
				t.Fatalf("%s: %s: %d, want 200", task, file.Escaped(), w.Code)
			}
			got[ext] = w.Body.Bytes()
			if ext == "info" {
				if !gomodfilter.InfoOK(got[ext], liveVer) {
					t.Errorf("%s: .info %q", task, got[ext])
				}
				continue
			}
			p := filepath.Join(t.TempDir(), "f."+ext)
			if err := os.WriteFile(p, got[ext], 0o600); err != nil {
				t.Fatal(err)
			}
			want := map[string]string{"mod": liveModH1, "zip": liveZipH1}[ext]
			if h1, err := hash(file, p); err != nil || h1 != want {
				t.Errorf("%s: the %s served hashes to %s (%v), want sum.golang.org's %s", task, file.Key(), h1, err, want)
			}
		}
		x.c.Revoke(task)

		fills, wantFills := 0, map[string]string{}
		if first == nil {
			first = got
			wantFills = map[string]string{"go:" + liveMod + "@" + liveVer + ".mod": liveModH1, "go:" + liveMod + "@" + liveVer + ".zip": liveZipH1}
		}
		for ext, b := range first {
			if !bytes.Equal(got[ext], b) {
				t.Errorf("%s: the .%s differs from the first task's", task, ext)
			}
		}
		taint := map[string]int{}
		x.mu.Lock()
		for _, r := range x.recs {
			switch {
			case r["type"] == "TAINT" && r["subject"] == "task:"+task:
				taint[fmt.Sprint(r["source"])]++
			case r["type"] == "CACHE" && r["event"] == "fill" && r["task"] == task:
				fills++
				if k := fmt.Sprint(r["key"]); r["h1"] != wantFills[k] || r["result"] != "stored" {
					t.Errorf("%s: fill record %v", task, r)
				}
			}
		}
		x.mu.Unlock()
		tunnels, dials, sums := x.counts(task)
		t.Logf("gofacts: %s: .info .mod .zip 200, zip %d bytes; %d fill records, %d cache dials to %s and %d to %s, %d tunnels",
			task, len(got["zip"]), fills, dials, Upstream, sums, SumHost, tunnels)
		if fills != len(wantFills) {
			t.Errorf("%s: %d fill records, want %d", task, fills, len(wantFills))
		}
		if task == "T1" && (dials == 0 || sums == 0) || task == "T2" && dials+sums != 0 {
			t.Errorf("%s: the cache dialed %s %d times and %s %d times", task, Upstream, dials, SumHost, sums)
		}
		if tunnels != 1 {
			t.Errorf("%s: %d tunnels, want the live check's one", task, tunnels)
		}
		if taints.Load() != 1 || taint[TaintSource] != 1 || taint["proxy:"+Upstream+":443"] != 1 || len(taint) != 2 {
			t.Errorf("%s: %d filter taints, taint records %v: want one each from the filter, the cache and the tunnel", task,
				taints.Load(), taint)
		}
	}
	x.mu.Lock()
	defer x.mu.Unlock()
	if len(x.alerts) != 0 {
		t.Errorf("alerts: %q", x.alerts)
	}
}
