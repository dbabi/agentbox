package main

import (
	"bytes"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"go/parser"
	"go/token"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

var update = flag.Bool("update", false, "rewrite testdata/*.golden with the issues the dry run opens now")

// tracker stands in for Ubuntu's CVE tracker. It serves testdata/pages/<source>-<offset>.json, or the page a test put
// in pages, and an empty page for a source with none. fail, when set, picks a status to answer a request with
// instead: -1 drops the connection.
type tracker struct {
	t     *testing.T
	mu    sync.Mutex
	pages map[string][]byte
	hits  map[string]int
	fail  func(key string, n int) int
}

func newTracker(t *testing.T) *tracker {
	tr := &tracker{t: t, pages: map[string][]byte{}, hits: map[string]int{}}
	fs, _ := filepath.Glob("testdata/pages/*.json")
	if len(fs) < 7 {
		t.Fatalf("testdata/pages holds %d pages", len(fs))
	}
	for _, f := range fs {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		tr.pages[strings.TrimSuffix(filepath.Base(f), ".json")] = b
	}
	return tr
}

func (tr *tracker) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Header.Get("Authorization") != "" {
		tr.t.Errorf("the tracker got an Authorization header: %s", r.URL)
	}
	q := r.URL.Query()
	off, err := strconv.Atoi(q.Get("offset"))
	if r.URL.Path != "/cves.json" || q.Get("limit") != "20" || err != nil || len(q) != 3 {
		http.Error(w, "unexpected request "+r.URL.String(), http.StatusUnprocessableEntity)
		return
	}
	key := fmt.Sprintf("%s-%03d", q.Get("package"), off)
	tr.mu.Lock()
	tr.hits[key]++
	n, b := tr.hits[key], tr.pages[key]
	tr.mu.Unlock()
	if tr.fail != nil {
		switch s := tr.fail(key, n); {
		case s < 0:
			c, _, _ := w.(http.Hijacker).Hijack()
			c.Close()
			return
		case s > 0:
			w.WriteHeader(s)
			return
		}
	}
	if b == nil {
		b = fmt.Appendf(nil, `{"cves":[],"offset":%d,"limit":20,"total_results":0}`, off)
	}
	w.Write(b)
}

// hub stands in for the GitHub API: it lists and opens issues of o/r. Only the token t may open one, as the workflow's
// user.
type hub struct {
	t      *testing.T
	mu     sync.Mutex
	issues []ghIssue // oldest first
	posts  int
	list   func() []byte // a list reply to send instead
	// dropLabels opens issues without the labels asked for, as GitHub does for a token that may not set them
	dropLabels bool
	postStatus int // a status to answer each POST with instead
}

type ghIssue struct {
	Number      int
	Title, Body string
	Login       string
	Labels      []string
	PR          bool
}

func (h *hub) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	h.mu.Lock()
	defer h.mu.Unlock()
	switch {
	case r.Method == http.MethodGet && r.URL.Path == "/repos/o/r/issues":
		if q := r.URL.Query(); q.Get("state") != "all" || q.Get("labels") != label || q.Get("sort") != "created" ||
			q.Get("direction") != "desc" || q.Get("per_page") != "100" {
			h.t.Errorf("unexpected list query %s", r.URL.RawQuery)
		}
		if h.list != nil {
			w.Write(h.list())
			return
		}
		var out []map[string]any
		for _, is := range slices.Backward(h.issues) {
			if !slices.Contains(is.Labels, label) {
				continue
			}
			m := map[string]any{"number": is.Number, "title": is.Title, "body": is.Body,
				"user": map[string]any{"login": is.Login}, "labels": []map[string]string{}}
			for _, l := range is.Labels {
				m["labels"] = append(m["labels"].([]map[string]string), map[string]string{"name": l})
			}
			if is.PR {
				m["pull_request"] = map[string]string{"url": "x"}
			}
			out = append(out, m)
		}
		json.NewEncoder(w).Encode(out[:min(len(out), 100)])
	case r.Method == http.MethodPost && r.URL.Path == "/repos/o/r/issues":
		h.posts++
		if r.Header.Get("Authorization") != "Bearer t" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		if h.postStatus != 0 {
			w.WriteHeader(h.postStatus)
			return
		}
		var in struct {
			Title, Body string
			Labels      []string
		}
		if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
			h.t.Error(err)
		}
		n := len(h.issues) + 1
		if h.dropLabels {
			in.Labels = nil
		}
		h.issues = append(h.issues, ghIssue{n, in.Title, in.Body, bot, in.Labels, false})
		w.WriteHeader(http.StatusCreated)
		out := map[string]any{"number": n, "labels": []map[string]string{}}
		for _, l := range in.Labels {
			out["labels"] = append(out["labels"].([]map[string]string), map[string]string{"name": l})
		}
		json.NewEncoder(w).Encode(out)
	default:
		h.t.Errorf("unexpected GitHub request %s %s", r.Method, r.URL)
		w.WriteHeader(http.StatusNotFound)
	}
}

// watch runs the tool once against tr and h, with testdata/triage.txt. It returns what it printed and the waits it
// slept.
func watch(t *testing.T, tr, h http.Handler, open bool) (string, []time.Duration, error) {
	t.Helper()
	ts, hs := httptest.NewServer(tr), httptest.NewServer(h)
	defer ts.Close()
	defer hs.Close()
	var slept []time.Duration
	hc := newHTTP()
	// no keep-alive: net/http sends a GET again by itself when a reused connection drops, which would hide a try
	hc.Transport = &http.Transport{DisableKeepAlives: true}
	c := &client{
		http: hc, cves: ts.URL + "/cves.json", api: hs.URL, token: "t", log: io.Discard,
		sleep: func(d time.Duration) { slept = append(slept, d) },
	}
	var out bytes.Buffer
	err := run(context.Background(), c, "o/r", "testdata/triage.txt", open, &out)
	return out.String(), slept, err
}

// edit applies f to every CVE of a saved page.
func edit(t *testing.T, p []byte, f func(c map[string]any)) []byte {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal(p, &m); err != nil {
		t.Fatal(err)
	}
	for _, c := range m["cves"].([]any) {
		f(c.(map[string]any))
	}
	b, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// setRow sets the resolute row of src in CVE id to st, in pocket.
func setRow(t *testing.T, p []byte, id, src, st, pocket string) []byte {
	t.Helper()
	n := 0
	b := edit(t, p, func(c map[string]any) {
		if c["id"] != id {
			return
		}
		for _, pk := range c["packages"].([]any) {
			if pk := pk.(map[string]any); pk["name"] == src {
				for _, s := range pk["statuses"].([]any) {
					if s := s.(map[string]any); s["release_codename"] == release {
						s["status"], s["pocket"] = st, pocket
						n++
					}
				}
			}
		}
	})
	if n != 1 {
		t.Fatalf("%s %s has %d resolute rows in the page", id, src, n)
	}
	return b
}

func golden(t *testing.T, name, got string) {
	t.Helper()
	f := filepath.Join("testdata", name+".golden")
	if *update {
		if err := os.WriteFile(f, []byte(got), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(f)
	if err != nil {
		t.Fatal(err)
	}
	if got != string(want) {
		t.Errorf("the issue body is not %s (go test -update rewrites it):\n%s", f, got)
	}
}

// TestDryRun is #110's dry run: against the saved pages and a stand-in GitHub API, the first run opens one issue
// whose body is the golden, and a second run opens nothing. Once a pair moves, the next run opens an issue that names
// it, and the run after that opens nothing again. A labeled issue that a person opened, and a labeled pull request,
// are not the watch's.
func TestDryRun(t *testing.T) {
	tr, h := newTracker(t), &hub{t: t}
	out, _, err := watch(t, tr, h, true)
	if err != nil || len(h.issues) != 1 {
		t.Fatalf("the first run: %v, %d issues:\n%s", err, len(h.issues), out)
	}
	first := h.issues[0]
	if first.Title != "CVE watch: 73 pairs opened, changed or closed; 73 open" || !slices.Equal(first.Labels, []string{label}) ||
		out != "cvewatch: opened #1: "+first.Title+"\n" {
		t.Errorf("the first issue is %q with labels %q, and the run printed %q", first.Title, first.Labels, out)
	}
	golden(t, "first", first.Body)

	for _, open := range []bool{true, false} {
		out, _, err = watch(t, tr, h, open)
		if err != nil || h.posts != 1 || !strings.HasPrefix(out, "cvewatch: no pair opened, changed or closed since #1: no issue\n") {
			t.Fatalf("a run with nothing new (-open %v): %v, %d posts:\n%s", open, err, h.posts, out)
		}
		if list := first.Body[strings.Index(first.Body, marker):]; !open && !strings.HasSuffix(out, list) {
			t.Errorf("the run without -open does not print the open list:\n%s", out)
		}
	}

	h.issues = append(h.issues, ghIssue{2, "CVE watch", "no list", "someone", []string{label}, false},
		ghIssue{3, "CVE watch", "no list", bot, []string{label}, true})
	tr.pages["crun-000"] = setRow(t, tr.pages["crun-000"], "CVE-2026-115521", "crun", "released", "security")
	tr.pages["podman-000"] = setRow(t, tr.pages["podman-000"], "CVE-2026-121885", "podman", "needed", "security")
	tr.pages["gpgme1.0-000"] = setRow(t, tr.pages["gpgme1.0-000"], "CVE-2026-129975", "gpgme1.0", "needed", "security")
	tr.pages["llama.cpp-040"] = setRow(t, tr.pages["llama.cpp-040"], "CVE-2025-49847", "llama.cpp", "released", "esm-apps")
	out, _, err = watch(t, tr, h, false)
	if err != nil || h.posts != 1 || !strings.HasPrefix(out, `cvewatch: would open "CVE watch: 4 pairs opened, changed or closed; 73 open":`) {
		t.Fatalf("the run without -open after the move: %v, %d posts:\n%s", err, h.posts, out)
	}
	out, _, err = watch(t, tr, h, true)
	if err != nil || len(h.issues) != 4 || out != "cvewatch: opened #4: CVE watch: 4 pairs opened, changed or closed; 73 open\n" {
		t.Fatalf("the run after the move: %v, %d issues:\n%s", err, len(h.issues), out)
	}
	golden(t, "moved", h.issues[3].Body)
	if out, _, err = watch(t, tr, h, true); err != nil || h.posts != 2 || !strings.Contains(out, "since #4: no issue") {
		t.Fatalf("the run after that: %v, %d posts:\n%s", err, h.posts, out)
	}
}

// TestRetries: a reply of 429 or 5xx, or a dropped connection, is tried again after 5 s, 20 s and 60 s. Once the 4th
// try fails, or a reply is another 4xx, the run fails and opens nothing.
func TestRetries(t *testing.T) {
	for _, c := range []struct {
		name  string
		fail  []int
		ok    bool
		slept []time.Duration
	}{
		{"two 503s, then the page", []int{503, 503}, true, []time.Duration{5 * time.Second, 20 * time.Second}},
		{"a 429, then the page", []int{429}, true, []time.Duration{5 * time.Second}},
		{"a dropped connection, then the page", []int{-1}, true, []time.Duration{5 * time.Second}},
		{"four 502s", []int{502, 502, 502, 502}, false, delays},
		{"three dropped connections and a 500", []int{-1, -1, -1, 500}, false, delays},
		{"a 404", []int{404}, false, nil},
		{"a 422", []int{422}, false, nil},
	} {
		t.Run(c.name, func(t *testing.T) {
			tr, h := newTracker(t), &hub{t: t}
			tr.fail = func(key string, n int) int {
				if key == "llama.cpp-020" && n <= len(c.fail) {
					return c.fail[n-1]
				}
				return 0
			}
			out, slept, err := watch(t, tr, h, true)
			if (err == nil) != c.ok || !slices.Equal(slept, c.slept) || h.posts != map[bool]int{true: 1}[c.ok] {
				t.Errorf("the run: %v, slept %v, %d posts:\n%s", err, slept, h.posts, out)
			}
			if want := min(len(c.fail)+1, 4); c.ok && tr.hits["llama.cpp-020"] != want ||
				!c.ok && tr.hits["llama.cpp-020"] != min(len(c.fail), 4) {
				t.Errorf("the page was asked for %d times", tr.hits["llama.cpp-020"])
			}
		})
	}
}

// TestShortPages: a page with fewer or more CVEs than its offset and the total call for, a total that moves between
// pages, a page for another offset, a CVE on two pages and a total past the bound each fail the run, which opens
// nothing.
func TestShortPages(t *testing.T) {
	saved := newTracker(t).pages
	drop := func(p []byte, n int) []byte {
		var m map[string]any
		json.Unmarshal(p, &m)
		m["cves"] = m["cves"].([]any)[:len(m["cves"].([]any))-n]
		b, _ := json.Marshal(m)
		return b
	}
	set := func(p []byte, k string, v any) []byte {
		var m map[string]any
		json.Unmarshal(p, &m)
		m[k] = v
		b, _ := json.Marshal(m)
		return b
	}
	first := mustCVEs(t, saved["llama.cpp-000"])
	for _, c := range []struct {
		name, key string
		page      []byte
		want      string
	}{
		{"a short page", "llama.cpp-020", drop(saved["llama.cpp-020"], 1), "llama.cpp: a page of 19 CVEs at offset 20 of 58, want 20"},
		{"a short last page", "llama.cpp-040", drop(saved["llama.cpp-040"], 1), "a page of 17 CVEs at offset 40 of 58, want 18"},
		{"a long page", "crun-000", set(saved["crun-000"], "total_results", 10), "crun: a page of 11 CVEs at offset 0 of 10, want 10"},
		{"a moved total", "llama.cpp-020", set(saved["llama.cpp-020"], "total_results", 59), "llama.cpp: the total moved from 58 to 59 between pages"},
		{"another offset", "llama.cpp-020", set(saved["llama.cpp-020"], "offset", 0), "came back as offset 0, limit 20"},
		{"another limit", "crun-000", set(saved["crun-000"], "limit", 10), "came back as offset 0, limit 10"},
		{"a CVE on two pages", "llama.cpp-020", set(saved["llama.cpp-020"], "cves", append(first[:1:1],
			mustCVEs(t, saved["llama.cpp-020"])[1:]...)), "CVE-2026-131837 llama.cpp: listed more than once"},
		{"a total past the bound", "crun-000", set(saved["crun-000"], "total_results", maxCVEs+1), "crun: a total of 2001 CVEs, outside 0 to 2000"},
		{"a page that is no JSON", "crun-000", []byte("<html>"), "invalid character"},
	} {
		t.Run(c.name, func(t *testing.T) {
			tr, h := newTracker(t), &hub{t: t}
			tr.pages[c.key] = c.page
			out, _, err := watch(t, tr, h, true)
			if err == nil || !strings.Contains(err.Error(), c.want) || h.posts != 0 {
				t.Errorf("the run: %v (want %q), %d posts:\n%s", err, c.want, h.posts, out)
			}
		})
	}
}

func mustCVEs(t *testing.T, p []byte) []any {
	var m struct{ CVEs []any }
	if err := json.Unmarshal(p, &m); err != nil {
		t.Fatal(err)
	}
	return m.CVEs
}

// TestOversized: a tracker page or a GitHub reply over 4 MiB fails the run at once, with no second try, and so does
// an issue body over GitHub's 65536 characters. None opens an issue.
func TestOversized(t *testing.T) {
	t.Run("a tracker page", func(t *testing.T) {
		tr, h := newTracker(t), &hub{t: t}
		tr.pages["crun-000"] = append(bytes.Repeat([]byte(" "), maxReply), tr.pages["crun-000"]...)
		_, slept, err := watch(t, tr, h, true)
		if err == nil || !strings.Contains(err.Error(), "a reply over 4194304 bytes") || slept != nil || h.posts != 0 ||
			tr.hits["crun-000"] != 1 {
			t.Errorf("the run: %v, slept %v, %d posts, %d tries", err, slept, h.posts, tr.hits["crun-000"])
		}
	})
	t.Run("a GitHub reply", func(t *testing.T) {
		tr, h := newTracker(t), &hub{t: t}
		h.list = func() []byte {
			return fmt.Appendf(nil, `[{"number":1,"body":"%s","user":{"login":%q},"labels":[{"name":%q}]}]`,
				strings.Repeat("x", maxReply), bot, label)
		}
		_, _, err := watch(t, tr, h, true)
		if err == nil || !strings.Contains(err.Error(), "a reply over 4194304 bytes") || h.posts != 0 {
			t.Errorf("the run: %v, %d posts", err, h.posts)
		}
	})
	t.Run("the issue body", func(t *testing.T) {
		tr, h := newTracker(t), &hub{t: t}
		const n = 600 // open pairs: about 110 bytes each, in the change list and the open list
		for off := 0; off < n; off += pageSize {
			var cs []string
			for i := off; i < off+pageSize; i++ {
				cs = append(cs, fmt.Sprintf(`{"id":"CVE-2026-%d","priority":"medium","packages":[{"name":"ggml",`+
					`"statuses":[{"release_codename":"resolute","status":"needs-triage","pocket":"security"}]}]}`, 900000+i))
			}
			tr.pages[fmt.Sprintf("ggml-%03d", off)] = fmt.Appendf(nil, `{"cves":[%s],"offset":%d,"limit":20,"total_results":%d}`,
				strings.Join(cs, ","), off, n)
		}
		_, _, err := watch(t, tr, h, true)
		if err == nil || !strings.Contains(err.Error(), "over GitHub's 65536") || h.posts != 0 {
			t.Errorf("the run: %v, %d posts", err, h.posts)
		}
	})
}

// TestPairs: the close rule and the checked fields. A pair is closed when the tracker marks it not-affected or DNE,
// or released in the security or updates pocket; any other word keeps it open. Free text never reaches the issue,
// and a status, pocket, priority or id that is not a plain word fails the run.
func TestPairs(t *testing.T) {
	row := func(id, pkg, rel, st, pocket, prio string) cve {
		var c cve
		json.Unmarshal(fmt.Appendf(nil, `{"id":%q,"priority":%q,"description":"@someone [x](https://example.com/evil)",
			"notes":[{"note":"<b>x</b>"}],"packages":[{"name":%q,"statuses":[{"release_codename":"noble","status":"needed",
			"pocket":"security"},{"release_codename":%q,"status":%q,"pocket":%q,"description":"<script>"}]}]}`,
			id, prio, pkg, rel, st, pocket), &c)
		return c
	}
	for _, c := range []struct {
		name string
		cve  cve
		want string // the pair's word and whether it is closed, "" for no pair, or the error
	}{
		{"not-affected", row("CVE-2026-1001", "crun", release, "not-affected", "security", "low"), "not-affected low closed"},
		{"DNE", row("CVE-2026-1001", "crun", release, "DNE", "security", "low"), "DNE low closed"},
		{"released in security", row("CVE-2026-1001", "crun", release, "released", "security", "high"), "released/security high closed"},
		{"released in updates", row("CVE-2026-1001", "crun", release, "released", "updates", "high"), "released/updates high closed"},
		{"released in esm-apps", row("CVE-2026-1001", "crun", release, "released", "esm-apps", "high"), "released/esm-apps high open"},
		{"needed", row("CVE-2026-1001", "crun", release, "needed", "security", "critical"), "needed critical open"},
		{"needs-triage", row("CVE-2026-1001", "crun", release, "needs-triage", "security", "medium"), "needs-triage medium open"},
		{"deferred", row("CVE-2026-1001", "crun", release, "deferred", "security", "low"), "deferred low open"},
		{"ignored", row("CVE-2026-1001", "crun", release, "ignored", "security", "low"), "ignored low open"},
		{"a word the tracker adds later", row("CVE-2026-1001", "crun", release, "needs-review", "security", "low"), "needs-review low open"},
		{"no priority", row("CVE-2026-1001", "crun", release, "needed", "security", ""), "needed - open"},
		{"no row for the release", row("CVE-2026-1001", "crun", "questing", "needed", "security", "low"), ""},
		{"another source's CVE", row("CVE-2026-1001", "crun-vm", release, "needed", "security", "low"), ""},
		{"a status that is no word", row("CVE-2026-1001", "crun", release, "needed<b>", "security", "low"), `a status "needed<b>"`},
		{"a pocket that is no word", row("CVE-2026-1001", "crun", release, "released", "security`", "low"), "a pocket \"security`\""},
		{"a priority that is no word", row("CVE-2026-1001", "crun", release, "needed", "security", "high](x)"), `a priority "high](x)"`},
		{"an id that is no CVE id", row("CVE-2026-1001 @x", "crun", release, "needed", "security", "low"), `a CVE id "CVE-2026-1001 @x"`},
	} {
		t.Run(c.name, func(t *testing.T) {
			m, err := pairs("crun", []cve{c.cve})
			got := ""
			if err != nil {
				got = err.Error()
			} else if w, ok := m[pair{c.cve.ID, "crun"}]; ok {
				got = w.status + " " + w.priority + map[bool]string{true: " closed", false: " open"}[w.closed()]
			}
			if c.want == "" && got != "" || !strings.Contains(got, c.want) {
				t.Errorf("got %q, want %q", got, c.want)
			}
		})
	}
	m, err := pairs("crun", []cve{row("CVE-2026-1001", "crun", release, "needed", "security", "low")})
	if err != nil {
		t.Fatal(err)
	}
	if _, body := render(m, diff(nil, m), nil, 0); strings.Contains(body, "someone") || strings.Contains(body, "example.com/evil") ||
		strings.Contains(body, "<b>") || strings.Contains(body, "<script>") {
		t.Errorf("free text reached the issue:\n%s", body)
	}
}

// TestDiff: a pair the tracker drops while it is open is closed, as untracked.
func TestDiff(t *testing.T) {
	was := map[pair]word{{"CVE-2026-1001", "crun"}: {"needed", "low"}, {"CVE-2026-1002", "crun"}: {"needed", "low"}}
	now := map[pair]word{{"CVE-2026-1002", "crun"}: {"needed", "low"}, {"CVE-2026-1003", "crun"}: {"DNE", "low"}}
	cs := diff(was, now)
	if len(cs) != 1 || cs[0].pair != (pair{"CVE-2026-1001", "crun"}) || cs[0].now.status != "untracked" {
		t.Fatalf("diff: %+v", cs)
	}
	if _, body := render(now, cs, nil, 7); !strings.Contains(body, "CVE-2026-1001  crun  untracked  -  closed, was needed low\n") {
		t.Errorf("the issue does not show the dropped pair as closed:\n%s", body)
	}
}

// TestState: the newest issue with the label that the workflow opened holds the state. Its open list must parse,
// also after GitHub's editor saved it with CRLF line ends. None of the 100 newest labeled issues by the workflow
// fails the run.
func TestState(t *testing.T) {
	tr, h := newTracker(t), &hub{t: t}
	if _, _, err := watch(t, tr, h, true); err != nil || len(h.issues) != 1 {
		t.Fatalf("the first run: %v", err)
	}
	body := h.issues[0].Body
	list := strings.Index(body, marker)
	for _, c := range []struct{ name, body, want string }{
		{"CRLF line ends", strings.ReplaceAll(body, "\n", "\r\n"), ""},
		{"no open list", strings.Replace(body, marker, "", 1), "watch issue #1: no list of open pairs"},
		{"an open list that does not end", body[:list+len(marker)+20], "the list of open pairs does not end"},
		{"a line short of a priority", strings.Replace(body, "  medium  untriaged\n", "\n", 1), "an open pair line"},
		{"a line with a link", strings.Replace(body, "  medium  untriaged\n", "  [x](y)\n", 1), "an open pair line"},
		{"a pair listed twice", body[:list] + strings.Replace(body[list:], "untriaged\n", "untriaged\n"+
			strings.SplitAfter(body[list+len(marker)+9:], "\n")[0], 1), "listed twice"},
	} {
		t.Run(c.name, func(t *testing.T) {
			h.issues[0].Body = c.body
			out, _, err := watch(t, tr, h, true)
			if c.want == "" && (err != nil || h.posts != 1) || c.want != "" && (err == nil || !strings.Contains(err.Error(), c.want)) {
				t.Errorf("the run: %v (want %q), %d posts:\n%s", err, c.want, h.posts, out)
			}
		})
	}
	h.issues[0].Body = body
	for i := range 100 {
		h.issues = append(h.issues, ghIssue{i + 2, "CVE watch", "no list", "someone", []string{label}, false})
	}
	if _, _, err := watch(t, tr, h, true); err == nil || !strings.Contains(err.Error(), "the workflow opened none of the 100 newest") {
		t.Errorf("the run past 100 labeled issues by others: %v", err)
	}
}

// TestRequests: the token goes to the GitHub API only, and a redirect fails the run and is not followed. The POST that
// opens the issue is sent once: a 502 to it fails the run, since GitHub may have opened the issue. An issue that GitHub
// opened without the label fails the run, since the next run would not find it. -open needs a token and owner/name.
func TestRequests(t *testing.T) {
	var stolen []string
	hs := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		stolen = append(stolen, r.URL.Path+" "+r.Header.Get("Authorization"))
	}))
	defer hs.Close()
	h := &hub{t: t}
	redirect := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, hs.URL+"/x", http.StatusFound) })
	if _, _, err := watch(t, redirect, h, true); err == nil || !strings.Contains(err.Error(), "302 Found") || stolen != nil {
		t.Errorf("a redirect: %v, the other host saw %q", err, stolen)
	}
	h = &hub{t: t, postStatus: http.StatusBadGateway}
	if _, slept, err := watch(t, newTracker(t), h, true); err == nil || !strings.Contains(err.Error(), "502 Bad Gateway") ||
		h.posts != 1 || slept != nil {
		t.Errorf("a 502 to the issue's POST: %v, %d posts, slept %v", err, h.posts, slept)
	}
	h = &hub{t: t, dropLabels: true}
	if _, _, err := watch(t, newTracker(t), h, true); err == nil || err.Error() != "issue #1 has no cve-watch label, so the next run won't read it" {
		t.Errorf("an issue opened without its label: %v", err)
	}
	c := &client{log: io.Discard}
	if err := run(context.Background(), c, "o/r", "testdata/triage.txt", true, io.Discard); err == nil ||
		err.Error() != "-open needs GH_TOKEN" {
		t.Errorf("-open with no token: %v", err)
	}
	if err := run(context.Background(), c, "o", "testdata/triage.txt", false, io.Discard); err == nil ||
		!strings.Contains(err.Error(), "is not owner/name") {
		t.Errorf("-repo o: %v", err)
	}
}

// TestTriage: each line of a triage file is a CVE, a watched source and a verdict: gate with its check, n/a with its
// reason, or open. A bad line fails the run.
func TestTriage(t *testing.T) {
	m, err := readTriage([]byte("# c\n\nCVE-2026-1001 crun gate hack/x.sh   one\nCVE-2026-1002 ntfy n/a why\nCVE-2026-1003 podman open\n"))
	if err != nil || len(m) != 3 || m[pair{"CVE-2026-1001", "crun"}] != "gate hack/x.sh one" || m[pair{"CVE-2026-1003", "podman"}] != "open" {
		t.Fatalf("readTriage: %v, %q", err, m)
	}
	for _, c := range []struct{ line, want string }{
		{"CVE-2026-1001 crun gate", "gate needs its check"},
		{"CVE-2026-1001 crun n/a", "n/a needs its reason"},
		{"CVE-2026-1001 crun fixed", "the verdict is gate, n/a or open, not fixed"},
		{"CVE-2026-1001 runc open", "a watched source"},
		{"CVE-1 crun open", "a watched source"},
		{"CVE-2026-1001 crun", "a watched source"},
		{"CVE-2026-1001 crun n/a see `x`", "no backquote"},
		{"CVE-2026-1001 crun n/a café", "only printable ASCII"},
		{"CVE-2026-1001 crun n/a a\tb", "only printable ASCII"},
		{"CVE-2026-1001 crun n/a " + strings.Repeat("x", 161), "over 160 characters"},
		{"CVE-2026-1001 crun open\nCVE-2026-1001 crun n/a x", "2: CVE-2026-1001 crun has a line already"},
	} {
		if _, err := readTriage([]byte(c.line)); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%q: %v, want %q", c.line, err, c.want)
		}
	}
}

// TestTriageFile: triage.txt parses, and each gate line names its check by a file in the repo, and a name that file
// holds when the line gives one (path:name).
func TestTriageFile(t *testing.T) {
	b, err := os.ReadFile("triage.txt")
	if err != nil {
		t.Fatal(err)
	}
	m, err := readTriage(b)
	if err != nil {
		t.Fatalf("triage.txt:%v", err)
	}
	for k, v := range m {
		check, ok := strings.CutPrefix(v, "gate ")
		if !ok {
			continue
		}
		f, name, _ := strings.Cut(strings.Fields(check)[0], ":")
		src, err := os.ReadFile(filepath.Join("..", "..", f))
		if err != nil || !bytes.Contains(src, []byte(name)) {
			t.Errorf("%s %s: the gate line names %s, which is no file in the repo that holds %q", k.cve, k.source, f, name)
		}
	}
}

// TestStdlibOnly: the watch imports the standard library only, so the job that holds the issue token runs no code from
// outside Go and this file.
func TestStdlibOnly(t *testing.T) {
	fs, _ := filepath.Glob("*.go")
	for _, f := range fs {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		p, err := parser.ParseFile(token.NewFileSet(), f, nil, parser.ImportsOnly)
		if err != nil {
			t.Fatal(err)
		}
		for _, im := range p.Imports {
			if path, _ := strconv.Unquote(im.Path.Value); strings.Contains(strings.Split(path, "/")[0], ".") || strings.HasPrefix(path, "agentbox") {
				t.Errorf("%s imports %s", f, path)
			}
		}
	}
}
