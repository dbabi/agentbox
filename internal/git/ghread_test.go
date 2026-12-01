package git

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"agentbox/internal/dial"
)

// #288: a read asks only the repo, the issue or pull request and its three lists, never the timeline or events
// (their cross-reference events carry other repos' issue text); it returns the fixed projection, cut to its caps.
func TestGhRead(t *testing.T) {
	const tok = "ghs_gatefaketoken0123456789abcdefABCDEF"
	const oid = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	var mu sync.Mutex
	var paths []string
	left := "4000"
	// list serves page p of n items from GitHub's oldest-first list, with GitHub's Link header
	list := func(w http.ResponseWriter, r *http.Request, n int, mk func(i int) map[string]any) {
		page, _ := strconv.Atoi(r.URL.Query().Get("page"))
		per, _ := strconv.Atoi(r.URL.Query().Get("per_page"))
		last := (n + per - 1) / per
		if page < last {
			w.Header().Set("Link", fmt.Sprintf(`<https://api.github.com/repositories/1%s?per_page=%d&page=%d>; rel="next", <https://api.github.com/repositories/1%s?per_page=%d&page=%d>; rel="last"`,
				r.URL.Path, per, page+1, r.URL.Path, per, last))
		}
		l := []map[string]any{}
		for i := (page - 1) * per; i < min(page*per, n); i++ {
			l = append(l, mk(i))
		}
		json.NewEncoder(w).Encode(l)
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		paths = append(paths, r.URL.Path+"?"+r.URL.RawQuery)
		w.Header().Set("X-RateLimit-Remaining", left)
		mu.Unlock()
		w.Header().Set("X-RateLimit-Reset", strconv.FormatInt(time.Now().Add(time.Hour).Unix(), 10))
		comment := func(i int) map[string]any {
			return map[string]any{"id": i, "user": map[string]any{"login": "c"}, "created_at": "2026-11-29T00:00:00Z", "body": "hi " + strconv.Itoa(i)}
		}
		switch r.URL.Path {
		case "/repos/acme/app":
			fmt.Fprint(w, `{"node_id":"R_1","visibility":"private"}`)
		case "/repos/acme/moved":
			w.Header().Set("Location", "/repositories/9")
			w.WriteHeader(http.StatusMovedPermanently)
		case "/repos/acme/app/issues/7":
			fmt.Fprint(w, `{"number":7,"title":"t","state":"open","body":"b `+tok+` b","user":{"login":"u"},"labels":[{"name":"bug"}],"repository":{"full_name":"x/y"}}`)
		case "/repos/acme/app/pulls/8":
			fmt.Fprint(w, `{"number":8,"title":"p","state":"open","body":"`+strings.Repeat("x", 70<<10)+`","user":{"login":"u"},"draft":true,"head":{"ref":"agent/claude/x","sha":"`+oid+`","repo":{"full_name":"fork/app","private":true}},"base":{"ref":"main"}}`)
		case "/repos/acme/app/issues/7/comments": // 450 comments: 5 pages, the newest 250 on the last 3
			list(w, r, 450, comment)
		case "/repos/acme/app/issues/8/comments": // a 9 MiB page reads, an item at a time (F2.31)
			list(w, r, 100, func(i int) map[string]any { c := comment(i); c["body"] = strings.Repeat("y", 90<<10); return c })
		case "/repos/acme/app/pulls/8/reviews":
			fmt.Fprint(w, `[{"id":1,"user":{"login":"r"},"state":"CHANGES_REQUESTED","submitted_at":"2026-11-29T00:00:00Z","body":"fix"}]`)
		case "/repos/acme/app/pulls/8/comments":
			fmt.Fprint(w, `[{"id":2,"user":{"login":"r"},"created_at":"2026-11-29T00:00:00Z","path":"a.go","line":3,"in_reply_to_id":1,"body":"here"}]`)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()
	hc := srv.Client()
	hc.CheckRedirect = func(*http.Request, []*http.Request) error { return dial.ErrRedirect } // as dial.Client
	g := &GitHub{API: srv.URL, HTTP: hc, Token: func() (string, error) { return tok, nil }}
	ctx := context.Background()

	it, err := g.Read(ctx, "acme", "app", "R_1", 7, false)
	if err != nil || it.Title != "t" || it.Body != "b [redacted] b" || it.Labels[0] != "bug" || it.PullRequest || !it.Truncated {
		t.Fatalf("issue: %v %+v", err, it)
	}
	if len(it.Comments) != 250 || it.Comments[0].ID != 200 || it.Comments[249].ID != 449 {
		t.Fatalf("not the newest 3 pages: %d comments, %d to %d", len(it.Comments), it.Comments[0].ID, it.Comments[len(it.Comments)-1].ID)
	}
	want := []string{"/repos/acme/app?", "/repos/acme/app/issues/7?", "/repos/acme/app/issues/7/comments?page=1&per_page=100",
		"/repos/acme/app/issues/7/comments?page=5&per_page=100", "/repos/acme/app/issues/7/comments?page=4&per_page=100",
		"/repos/acme/app/issues/7/comments?page=3&per_page=100"}
	if !slices.Equal(paths, want) {
		t.Fatalf("asked %q\nwant %q", paths, want)
	}
	if b, _ := json.Marshal(it); strings.Contains(string(b), "x/y") || strings.Contains(string(b), tok) {
		t.Fatal("the projection kept a field outside it, or the token")
	}
	pr, err := g.Read(ctx, "acme", "app", "R_1", 8, true)
	if err != nil || !pr.PullRequest || !pr.Draft || pr.HeadSHA != oid || pr.BaseRef != "main" || len(pr.Body) != readTextMax || !pr.Truncated ||
		pr.Reviews[0].State != "CHANGES_REQUESTED" || pr.ReviewComments[0].Path != "a.go" || pr.ReviewComments[0].InReplyTo != 1 {
		t.Fatalf("pr: %v %+v %+v", err, pr.Reviews, pr.ReviewComments)
	}
	if n := len(pr.Comments); n == 0 || n == 100 || pr.Comments[n-1].ID != 99 || enc(pr.Comments) > readListBytes {
		t.Fatalf("a list over its cap keeps its newest items within it: %d, %d bytes", n, enc(pr.Comments))
	}
	if b, _ := json.Marshal(pr); strings.Contains(string(b), "fork/app") {
		t.Fatal("the projection kept the head repo")
	}
	if _, err := g.Read(ctx, "acme", "app", "R_OTHER", 7, false); !errors.Is(err, errRemoteChanged) {
		t.Fatalf("a changed node id: %v", err)
	}
	var ae *APIError
	if _, err := g.Read(ctx, "acme", "moved", "R_1", 7, false); !errors.As(err, &ae) || ae.What != "not_found" || ae.Unknown {
		t.Fatalf("a redirect: %v", err)
	}
	if _, err := g.Read(ctx, "acme", "app", "R_1", 9, false); !errors.As(err, &ae) || ae.What != "not_found" {
		t.Fatalf("a missing issue: %v", err)
	}
	for _, p := range paths {
		if strings.Contains(p, "timeline") || strings.Contains(p, "events") {
			t.Fatalf("read %s", p)
		}
	}
	// reads leave the hour's last requests to writes and reconcile: GitHub's limit is the token user's
	mu.Lock()
	left, paths = "499", nil
	mu.Unlock()
	if _, err := g.Read(ctx, "acme", "app", "R_1", 7, false); !errors.As(err, &ae) || ae.What != "rate_limited" || len(paths) != 1 {
		t.Fatalf("a read with 499 requests left: %v after %q", err, paths)
	}
	mu.Lock()
	left = "4000"
	mu.Unlock()
	g.rate.Store(&rateLeft{left: 0, reset: time.Now().Add(-time.Second).Unix()})
	if _, err := g.Read(ctx, "acme", "app", "R_1", 9, false); !errors.As(err, &ae) || ae.What != "not_found" {
		t.Fatalf("a low count whose hour has reset: %v", err)
	}
}

func enc(v any) int { return len(replyLine(v)) - 1 }

// fit cuts a string to the bytes the control reply writes for it, as encoding/json with no HTML escaping counts them.
func TestFit(t *testing.T) {
	var s strings.Builder
	for r := rune(0); r < 0x80; r++ {
		s.WriteRune(r)
	}
	s.WriteString("é漢😀\u2028\u2029<>&\"\\")
	in := s.String()
	for max := 0; max <= enc(in); max++ {
		out, cut := fit(in, max)
		if n := enc(out) - 2; n > max || cut != (out != in) || !strings.HasPrefix(in, out) {
			t.Fatalf("fit to %d: %d bytes, cut %v", max, n, cut)
		}
		if rest := in[len(out):]; rest != "" {
			if r := []rune(rest)[0]; enc(out+string(r))-2 <= max {
				t.Fatalf("fit to %d cut %q, which fits", max, r)
			}
		}
	}
}
