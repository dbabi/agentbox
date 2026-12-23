package main

import (
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
)

// #354: the front routes as Tailscale serve does: the longest mount of <box>:443 that holds the path, a mount's own
// path or anything under it, with the mount stripped before the proxy; another address or no handler is 404. PLAN-G14's
// hostile app lives at /x, so a front that served /x/ from / would pass it with no hostile page at all.
func TestRoute(t *testing.T) {
	var seen []string
	page := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { seen = append(seen, "page "+r.URL.Path) }))
	defer page.Close()
	hostile := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { seen = append(seen, "hostile "+r.URL.Path) }))
	defer hostile.Close()
	serve := filepath.Join(t.TempDir(), "serve.json")
	write := func(s string) {
		if err := os.WriteFile(serve, []byte(s), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	app := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { seen = append(seen, "app "+r.Host+r.URL.Path) }))
	defer app.Close()
	write(`{"Web": {"box.t.ts.net:443": {"Handlers": {"/": {"Proxy": "` + page.URL + `"}, "/x": {"Proxy": "` + hostile.URL + `"}}},
		"box.t.ts.net:10001": {"Handlers": {"/": {"Proxy": "` + app.URL + `"}}}},
		"Services": {"svc:claude-web": {"Web": {"claude-web.t.ts.net:443": {"Handlers": {"/": {"Proxy": "` + app.URL + `"}}}}}}}`)
	f := front{serve}
	for _, c := range []struct{ host, path, want string }{
		{"box.t.ts.net", "/", "page /"},
		{"box.t.ts.net", "/api/get", "page /api/get"},
		{"box.t.ts.net", "/xy", "page /xy"},
		{"box.t.ts.net", "/x", "hostile /"},
		{"box.t.ts.net", "/x/", "hostile /"},
		{"box.t.ts.net", "/x/sw.js", "hostile /sw.js"},
		{"box.t.ts.net:443", "/x/a/b", "hostile /a/b"},
		{"other.t.ts.net", "/", ""},
		// an app's own port and a Service's own name (#749): each address has its own handlers alone
		{"box.t.ts.net:10001", "/x/a", "app box.t.ts.net:10001/x/a"},
		{"claude-web.t.ts.net", "/", "app claude-web.t.ts.net/"},
		{"box.t.ts.net:10002", "/", ""},
		{"claude-web.t.ts.net:10001", "/", ""},
	} {
		seen = nil
		r := httptest.NewRequest(http.MethodGet, c.path, nil)
		r.Host = c.host
		w := httptest.NewRecorder()
		f.ServeHTTP(w, r)
		if got := ""; len(seen) == 1 {
			got = seen[0]
			if got != c.want {
				t.Errorf("%s%s went to %q, want %q", c.host, c.path, got, c.want)
			}
		} else if c.want != "" || w.Code != http.StatusNotFound {
			t.Errorf("%s%s: %d, %q; want %q", c.host, c.path, w.Code, seen, c.want)
		}
	}
	// read at each request: with /x gone, /x/ is the page's
	write(`{"Web": {"box.t.ts.net:443": {"Handlers": {"/": {"Proxy": "` + page.URL + `"}}}}}`)
	seen = nil
	r := httptest.NewRequest(http.MethodGet, "/x/sw.js", nil)
	r.Host = "box.t.ts.net"
	f.ServeHTTP(httptest.NewRecorder(), r)
	if len(seen) != 1 || seen[0] != "page /x/sw.js" {
		t.Errorf("with /x gone: %q", seen)
	}
	write(`{}`)
	w := httptest.NewRecorder()
	f.ServeHTTP(w, r)
	if b, _ := io.ReadAll(w.Result().Body); w.Code != http.StatusNotFound {
		t.Errorf("no handler: %d %s", w.Code, b)
	}
}
