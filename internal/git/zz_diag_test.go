package git

// diag only, never merged (#696): TestServe404Floor as on main, beside the new one, with one log line added

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestDiagOld404Floor(t *testing.T) {
	b := newHTTPBox(t)
	took := make(chan time.Duration, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sw, t0 := &stamped{ResponseWriter: w}, time.Now()
		b.s.handler(b.t).ServeHTTP(sw, r)
		took <- sw.at.Sub(t0)
	}))
	t.Cleanup(srv.Close)
	var bodies []string
	fastest := map[string]time.Duration{}
	paths := []string{"/nosuch/info/refs?service=git-upload-pack", "/secret/info/refs?service=git-upload-pack", "/app/HEAD",
		"/app/objects/info/packs", "/app/info/refs", "/../other/secret.git/info/refs?service=git-upload-pack"}
	const floor = 200 * time.Millisecond // §5.6 leak rule 3, not notFoundDelay: a lower floor fails here
	for _, p := range paths {
		for range 3 {
			resp, err := httpGet(srv.URL + p)
			if err != nil {
				t.Fatal(err)
			}
			d := <-took
			if resp.status != 404 || resp.ctype != "text/plain; charset=utf-8" || d < floor {
				t.Fatalf("%s: %d %q after %v", p, resp.status, resp.ctype, d)
			}
			if f, ok := fastest[p]; !ok || d < f {
				fastest[p] = d
			}
			bodies = append(bodies, reID.ReplaceAllString(resp.body, "dn_X"))
		}
		if fastest[p] > floor+5*time.Millisecond {
			t.Errorf("%s: sent %v after receipt at the fastest, over the 205 ms ceiling", p, fastest[p])
		}
	}
	t.Logf("old fastest: %v %v", fastest[paths[0]], fastest[paths[1]])
	if d := fastest[paths[0]] - fastest[paths[1]]; d < -2*time.Millisecond || d > 2*time.Millisecond {
		t.Errorf("a missing repo's 404 came %v after receipt, another agent's %v", fastest[paths[0]], fastest[paths[1]])
	}
	for _, x := range bodies[1:] {
		if x != bodies[0] {
			t.Fatalf("404 bodies differ:\n%s\n%s", bodies[0], x)
		}
	}
	if !strings.HasPrefix(bodies[0], "agentbox NOT_FOUND_OR_NOT_OWNED: ") || !strings.Contains(bodies[0], "\nagentbox-denial/v1 {") {
		t.Fatalf("body %q", bodies[0])
	}
}
