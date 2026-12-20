// Command cvewatch is the weekly CVE watch (#110). Canonical's standard security support covers main, and the box
// depends on podman, crun, llama.cpp, ntfy and minisign from universe (ARCHITECTURE.md §10), so someone must see each
// new advisory for them and decide whether it applies. Each run reads Ubuntu's CVE tracker for every watched source and
// 26.04 (resolute). When a pair of a CVE and a source opened, changed or closed since the newest watch issue, it opens
// one issue that lists every open pair with its line in triage.txt. That list is the state the next run reads.
//
//	go run ./hack/cvewatch [-open] [-repo owner/name] [-triage file]
//
// GH_TOKEN authenticates to GitHub and goes nowhere else. Without -open the run opens nothing: it prints the issue it
// would open, as the pull request check job does.
package main

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"
)

// sources are the watched sources, under the names Ubuntu's tracker files them, in the order the issue lists them.
// Its package= query also matches longer names, so each must be the source's own: containers-common is
// golang-github-containers-common, and gpgme is gpgme1.0, which podman links. The other golang-github-containers
// sources are the libraries podman's build compiles in (its Build-Depends): buildah's for podman build, image,
// storage, ocicrypt and psgo, all but gvisor-tap-vsocks, which only podman machine runs. The libraries podman links
// from main (glibc, libseccomp, sqlite3, shadow's libsubid) stay out: Canonical's support covers them.
var sources = []string{
	"podman", "crun", "conmon", "catatonit", "golang-github-containers-common", "gpgme1.0",
	"golang-github-containers-buildah", "golang-github-containers-image", "golang-github-containers-storage",
	"golang-github-containers-ocicrypt", "golang-github-containers-psgo",
	"llama.cpp", "ggml", "rust-coreutils", "ntfy", "minisign",
}

const (
	release  = "resolute" // 26.04, the box's base
	label    = "cve-watch"
	bot      = "github-actions[bot]" // the workflow token's user: only its issues hold state
	pageSize = 20                    // the most the tracker answers with at once
	maxCVEs  = 2000                  // per source: glibc, at 194, has the most of any source this watch looked at
	maxReply = 4 << 20               // bytes in a tracker page or a GitHub reply; the largest page seen is 124 KiB
	maxBody  = 65536                 // GitHub refuses a longer issue body
	marker   = "<!-- cvewatch: the open pairs below are the state the next run reads -->"
)

// The checked fields: only values that match these reach the issue. The tracker's free text never does.
var (
	idRE       = regexp.MustCompile(`^CVE-[0-9]{4}-[0-9]{4,19}$`)
	sourceRE   = regexp.MustCompile(`^[a-z0-9][a-z0-9.+-]{1,99}$`)
	wordRE     = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9-]{0,31}$`) // a status, pocket or priority
	statusRE   = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9-]{0,31}(/[A-Za-z][A-Za-z0-9-]{0,31})?$`)
	priorityRE = regexp.MustCompile(`^(-|[A-Za-z][A-Za-z0-9-]{0,31})$`)
	repoRE     = regexp.MustCompile(`^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$`)
)

func main() {
	open := flag.Bool("open", false, "open the issue; without it, print the issue the run would open")
	repo := flag.String("repo", os.Getenv("GITHUB_REPOSITORY"), "the repository, as owner/name")
	triage := flag.String("triage", "hack/cvewatch/triage.txt", "the triage file")
	flag.Parse()
	if flag.NArg() > 0 {
		flag.Usage()
		os.Exit(2)
	}
	c := &client{
		http: newHTTP(),
		cves: "https://ubuntu.com/security/cves.json", api: "https://api.github.com",
		token: os.Getenv("GH_TOKEN"), sleep: time.Sleep, log: os.Stderr,
	}
	if err := run(context.Background(), c, *repo, *triage, *open, os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, "cvewatch:", err)
		os.Exit(1)
	}
}

func run(ctx context.Context, c *client, repo, triage string, open bool, out io.Writer) error {
	if !repoRE.MatchString(repo) {
		return fmt.Errorf("-repo %q is not owner/name", repo)
	}
	if open && c.token == "" {
		return errors.New("-open needs GH_TOKEN")
	}
	b, err := os.ReadFile(triage)
	if err != nil {
		return err
	}
	tri, err := readTriage(b)
	if err != nil {
		return fmt.Errorf("%s:%w", triage, err)
	}
	now := map[pair]word{}
	for _, s := range sources {
		cves, err := c.read(ctx, s)
		if err != nil {
			return err
		}
		m, err := pairs(s, cves)
		if err != nil {
			return err
		}
		maps.Copy(now, m)
		fmt.Fprintf(c.log, "cvewatch: %s: %d CVEs, %d with a %s row, %d open\n", s, len(cves), len(m), release, len(openOf(m)))
	}
	last, err := c.newest(ctx, repo)
	if err != nil {
		return err
	}
	var was map[pair]word
	since := 0
	if last != nil {
		since = last.Number
		if was, err = opened(last.Body); err != nil {
			return fmt.Errorf("watch issue #%d: %w", since, err)
		}
	}
	cs := diff(was, now)
	title, body := render(now, cs, tri, since)
	if len(body) > maxBody {
		return fmt.Errorf("the issue body is %d bytes, over GitHub's %d", len(body), maxBody)
	}
	switch {
	case len(cs) == 0 && since == 0:
		fmt.Fprintln(out, "cvewatch: no open pair, and no watch issue yet: no issue")
	case len(cs) == 0:
		fmt.Fprintf(out, "cvewatch: no pair opened, changed or closed since #%d: no issue\n", since)
		if !open {
			fmt.Fprintf(out, "\n%s", body)
		}
	case !open:
		fmt.Fprintf(out, "cvewatch: would open %q:\n\n%s", title, body)
	default:
		n, err := c.create(ctx, repo, title, body)
		if err != nil {
			return err
		}
		fmt.Fprintf(out, "cvewatch: opened #%d: %s\n", n, title)
	}
	return nil
}

// page is the part of a tracker reply the watch reads.
type page struct {
	CVEs   []cve `json:"cves"`
	Offset int   `json:"offset"`
	Limit  int   `json:"limit"`
	Total  int   `json:"total_results"`
}

type cve struct {
	ID       string `json:"id"`
	Priority string `json:"priority"`
	Packages []struct {
		Name     string   `json:"name"`
		Statuses []status `json:"statuses"`
	} `json:"packages"`
}

type status struct {
	Release string `json:"release_codename"`
	Status  string `json:"status"`
	Pocket  string `json:"pocket"`
}

type pair struct{ cve, source string }

// word is a pair's state: the tracker's status for the release, with its pocket when it is released
// ("released/esm-apps"), and the CVE's priority. The tracker puts a pocket on every row, so only a release's counts.
type word struct{ status, priority string }

// closed is the watch's one rule: not-affected, DNE, or released in the security or updates pocket. Any other word
// keeps the pair open, one the tracker adds later too, so a human sees it.
func (w word) closed() bool {
	switch w.status {
	case "not-affected", "DNE", "released/security", "released/updates":
		return true
	}
	return false
}

// pairs returns src's pairs that have a row for the release, with their words. A CVE whose packages don't name src
// is another source's, which the query matched as a substring. A CVE with no row for the release is no pair: the
// tracker stopped tracking it before 26.04 opened, as it does once every release it tracks has the fix.
func pairs(src string, cves []cve) (map[pair]word, error) {
	m := map[pair]word{}
	for _, c := range cves {
		if !idRE.MatchString(c.ID) {
			return nil, fmt.Errorf("%s: a CVE id %q", src, c.ID)
		}
		var rows []status
		for _, p := range c.Packages {
			if p.Name == src {
				for _, s := range p.Statuses {
					if s.Release == release {
						rows = append(rows, s)
					}
				}
			}
		}
		if len(rows) == 0 {
			continue
		}
		k := pair{c.ID, src}
		if _, dup := m[k]; dup || len(rows) > 1 {
			return nil, fmt.Errorf("%s %s: listed more than once for %s", c.ID, src, release)
		}
		w, err := wordOf(rows[0], c.Priority)
		if err != nil {
			return nil, fmt.Errorf("%s %s: %w", c.ID, src, err)
		}
		m[k] = w
	}
	return m, nil
}

func wordOf(s status, priority string) (word, error) {
	if !wordRE.MatchString(s.Status) {
		return word{}, fmt.Errorf("a status %q", s.Status)
	}
	w := word{s.Status, "-"}
	if s.Status == "released" {
		if !wordRE.MatchString(s.Pocket) {
			return word{}, fmt.Errorf("a pocket %q", s.Pocket)
		}
		w.status += "/" + s.Pocket
	}
	if priority != "" {
		if !wordRE.MatchString(priority) {
			return word{}, fmt.Errorf("a priority %q", priority)
		}
		w.priority = priority
	}
	return w, nil
}

func openOf(m map[pair]word) []pair {
	var ps []pair
	for k, w := range m {
		if !w.closed() {
			ps = append(ps, k)
		}
	}
	slices.SortFunc(ps, order)
	return ps
}

// order sorts pairs by source, in the order of sources, then by CVE number.
func order(a, b pair) int {
	at := func(s string) int {
		if i := slices.Index(sources, s); i >= 0 {
			return i
		}
		return len(sources)
	}
	num := func(id string) (int, int) {
		y, n, _ := strings.Cut(strings.TrimPrefix(id, "CVE-"), "-")
		yi, _ := strconv.Atoi(y)
		ni, _ := strconv.Atoi(n)
		return yi, ni
	}
	ay, an := num(a.cve)
	by, bn := num(b.cve)
	return cmp.Or(cmp.Compare(at(a.source), at(b.source)), strings.Compare(a.source, b.source),
		cmp.Compare(ay, by), cmp.Compare(an, bn), strings.Compare(a.cve, b.cve))
}

// change is a pair that is open and was not, or was with another word, or that was open and is closed or gone.
type change struct {
	pair
	now, was word // was is zero for a new pair; now is "untracked" for one the tracker dropped
}

func diff(was, now map[pair]word) []change {
	var cs []change
	for k, w := range now {
		if p, ok := was[k]; !w.closed() && p != w || w.closed() && ok {
			cs = append(cs, change{k, w, p})
		}
	}
	for k, p := range was {
		if _, ok := now[k]; !ok {
			cs = append(cs, change{k, word{"untracked", "-"}, p})
		}
	}
	slices.SortFunc(cs, func(a, b change) int { return order(a.pair, b.pair) })
	return cs
}

const intro = "`hack/cvewatch` read [Ubuntu's CVE tracker](https://ubuntu.com/security/cves) for each watched source " +
	"and 26.04 (`resolute`). A pair of a CVE and a source is closed when Ubuntu marks it `not-affected` or `DNE`, or " +
	"`released` in the security or updates pocket. Each open pair needs one line in `hack/cvewatch/triage.txt`: " +
	"`gate` and the check that covers it, `n/a` and why it does not apply, or `open`. The open list is the state the " +
	"next run reads, so change `triage.txt`, not this issue.\n\n"

// render writes the issue: the changes, then every open pair with its triage, then any triage line that names no
// open pair. Every value in it is a checked field or a triage line, inside a code block, so none of it links,
// mentions or formats.
func render(now map[pair]word, cs []change, tri map[pair]string, since int) (title, body string) {
	var b strings.Builder
	b.WriteString(intro)
	if since == 0 {
		b.WriteString("**First run:** every open pair counts as opened.\n\n")
	} else {
		fmt.Fprintf(&b, "**Pairs that opened, changed or closed since #%d:**\n\n", since)
	}
	var rows [][]string
	for _, c := range cs {
		note := "opened" // a new CVE, or a pair that was closed
		switch {
		case c.now.closed() || c.now.status == "untracked":
			note = "closed, was " + c.was.status + " " + c.was.priority
		case c.was != word{}:
			note = "was " + c.was.status + " " + c.was.priority
		}
		rows = append(rows, []string{c.cve, c.source, c.now.status, c.now.priority, note})
	}
	block(&b, rows)
	open := openOf(now)
	fmt.Fprintf(&b, "\n**Open pairs: %d**\n\n%s\n", len(open), marker)
	rows = nil
	for _, k := range open {
		t, ok := tri[k]
		if !ok {
			t = "untriaged"
		}
		rows = append(rows, []string{k.cve, k.source, now[k].status, now[k].priority, t})
	}
	block(&b, rows)
	var stale []pair
	for k := range tri {
		if w, ok := now[k]; !ok || w.closed() {
			stale = append(stale, k)
		}
	}
	if len(stale) > 0 {
		slices.SortFunc(stale, order)
		fmt.Fprintf(&b, "\n**Triage lines that name no open pair: %d**\n\n", len(stale))
		rows = nil
		for _, k := range stale {
			rows = append(rows, []string{k.cve, k.source, tri[k]})
		}
		block(&b, rows)
	}
	return fmt.Sprintf("CVE watch: %d pairs opened, changed or closed; %d open", len(cs), len(open)), b.String()
}

func block(b *strings.Builder, rows [][]string) {
	b.WriteString("```text\n")
	tw := tabwriter.NewWriter(b, 0, 0, 2, ' ', 0)
	for _, r := range rows {
		fmt.Fprintln(tw, strings.Join(r, "\t"))
	}
	tw.Flush()
	b.WriteString("```\n")
}

// opened reads the open pairs a watch issue lists after the marker: "<CVE> <source> <status> <priority>", then the
// pair's triage, which is not state.
func opened(body string) (map[pair]word, error) {
	body = strings.ReplaceAll(body, "\r\n", "\n") // GitHub's editor saves CRLF
	_, rest, ok := strings.Cut(body, "\n"+marker+"\n```text\n")
	if !ok {
		return nil, errors.New("no list of open pairs")
	}
	list, _, ok := strings.Cut(rest, "```\n")
	if !ok && !strings.HasSuffix(rest, "```") {
		return nil, errors.New("the list of open pairs does not end")
	}
	m := map[pair]word{}
	for l := range strings.Lines(strings.TrimSuffix(list, "```")) {
		f := strings.Fields(l)
		if len(f) < 4 || !idRE.MatchString(f[0]) || !sourceRE.MatchString(f[1]) || !statusRE.MatchString(f[2]) ||
			!priorityRE.MatchString(f[3]) {
			return nil, fmt.Errorf("an open pair line %q", strings.TrimSuffix(l, "\n"))
		}
		k := pair{f[0], f[1]}
		if _, dup := m[k]; dup {
			return nil, fmt.Errorf("%s %s listed twice", k.cve, k.source)
		}
		m[k] = word{f[2], f[3]}
	}
	return m, nil
}

// readTriage reads triage.txt: one line per open pair, "<CVE> <source> gate <the check>", "<CVE> <source> n/a <why
// it does not apply>" or "<CVE> <source> open [note]". # starts a comment line. A line goes into the issue's code
// block, so it holds printable ASCII only, and no backquote, which could end the block.
func readTriage(b []byte) (map[pair]string, error) {
	m := map[pair]string{}
	for i, l := range strings.Split(string(b), "\n") {
		if l = strings.TrimSpace(l); l == "" || l[0] == '#' {
			continue
		}
		f := strings.Fields(l)
		bad := func(why string) error { return fmt.Errorf("%d: %s", i+1, why) }
		if strings.IndexFunc(l, func(r rune) bool { return r < ' ' || r > '~' || r == '`' }) >= 0 {
			return nil, bad("only printable ASCII, and no backquote")
		}
		if len(f) < 3 || !idRE.MatchString(f[0]) || !slices.Contains(sources, f[1]) {
			return nil, bad("want <CVE> <a watched source> <gate|n/a|open> [text]")
		}
		t := strings.Join(f[3:], " ")
		switch {
		case f[2] != "gate" && f[2] != "n/a" && f[2] != "open":
			return nil, bad("the verdict is gate, n/a or open, not " + f[2])
		case f[2] != "open" && t == "":
			return nil, bad(f[2] + " needs its " + map[string]string{"gate": "check", "n/a": "reason"}[f[2]])
		case len(t) > 160:
			return nil, bad("over 160 characters of text")
		}
		k := pair{f[0], f[1]}
		if _, dup := m[k]; dup {
			return nil, bad(k.cve + " " + k.source + " has a line already")
		}
		m[k] = strings.TrimSpace(f[2] + " " + t)
	}
	return m, nil
}

type client struct {
	http      *http.Client
	cves, api string // the tracker's endpoint and the GitHub API's root
	token     string // sent to the GitHub API only
	sleep     func(time.Duration)
	log       io.Writer
}

// newHTTP is the client the run sends every request with, the tests' too.
func newHTTP() *http.Client {
	return &http.Client{Timeout: 2 * time.Minute, CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse // a redirect fails the run: no host but these two gets a request
	}}
}

// delays are the waits before each later try: a reply of 429 or 5xx, or none, is tried 4 times in all.
var delays = []time.Duration{5 * time.Second, 20 * time.Second, 60 * time.Second}

// read returns every CVE the tracker lists for src. Each page must hold exactly the CVEs its offset and the total
// call for, and the total must hold from page to page: a CVE missing from a short page would read as closed.
func (c *client) read(ctx context.Context, src string) ([]cve, error) {
	var all []cve
	for off, total := 0, -1; off < max(total, 1); off += pageSize {
		u := c.cves + "?" + url.Values{"package": {src}, "limit": {strconv.Itoa(pageSize)}, "offset": {strconv.Itoa(off)}}.Encode()
		var p page
		if err := c.get(ctx, u, false, &p); err != nil {
			return nil, err
		}
		if total < 0 {
			if p.Total < 0 || p.Total > maxCVEs {
				return nil, fmt.Errorf("%s: a total of %d CVEs, outside 0 to %d", src, p.Total, maxCVEs)
			}
			total = p.Total
		}
		switch want := min(pageSize, total-off); {
		case p.Total != total:
			return nil, fmt.Errorf("%s: the total moved from %d to %d between pages", src, total, p.Total)
		case p.Offset != off || p.Limit != pageSize:
			return nil, fmt.Errorf("%s: the page for offset %d, limit %d came back as offset %d, limit %d", src, off,
				pageSize, p.Offset, p.Limit)
		case len(p.CVEs) != want:
			return nil, fmt.Errorf("%s: a page of %d CVEs at offset %d of %d, want %d", src, len(p.CVEs), off, total, want)
		}
		all = append(all, p.CVEs...)
	}
	return all, nil
}

type issue struct {
	Number int                     `json:"number"`
	Body   string                  `json:"body"`
	User   struct{ Login string }  `json:"user"`
	Labels []struct{ Name string } `json:"labels"`
	PR     json.RawMessage         `json:"pull_request"`
}

// newest returns the newest watch issue: the newest issue with the label that the workflow's token opened. Anyone
// who may triage can label an issue, so the label alone proves nothing.
func (c *client) newest(ctx context.Context, repo string) (*issue, error) {
	q := url.Values{"state": {"all"}, "labels": {label}, "sort": {"created"}, "direction": {"desc"}, "per_page": {"100"}}
	var is []issue
	if err := c.get(ctx, c.api+"/repos/"+repo+"/issues?"+q.Encode(), true, &is); err != nil {
		return nil, err
	}
	for i := range is {
		pr := len(is[i].PR) > 0 && string(is[i].PR) != "null"
		if is[i].User.Login == bot && !pr && slices.ContainsFunc(is[i].Labels, func(l struct{ Name string }) bool {
			return l.Name == label
		}) {
			return &is[i], nil
		}
	}
	if len(is) == 100 {
		return nil, fmt.Errorf("the workflow opened none of the 100 newest issues labeled %s", label)
	}
	return nil, nil
}

// create opens the issue. A POST is never sent twice: one whose reply was lost may have opened it, and the next run
// reads that issue as the newest.
func (c *client) create(ctx context.Context, repo, title, body string) (int, error) {
	b, err := json.Marshal(map[string]any{"title": title, "body": body, "labels": []string{label}})
	if err != nil {
		return 0, err
	}
	var r struct {
		Number int
		Labels []struct{ Name string }
	}
	if _, err := c.try(ctx, http.MethodPost, c.api+"/repos/"+repo+"/issues", b, true, &r); err != nil {
		return 0, err
	}
	if r.Number <= 0 {
		return 0, errors.New("GitHub answered the new issue with no number")
	}
	// GitHub drops a label the token may not set: the next run would not find the issue, so this run fails instead
	if !slices.ContainsFunc(r.Labels, func(l struct{ Name string }) bool { return l.Name == label }) {
		return r.Number, fmt.Errorf("issue #%d has no %s label, so the next run won't read it", r.Number, label)
	}
	return r.Number, nil
}

func (c *client) get(ctx context.Context, u string, github bool, v any) error {
	for i := 0; ; i++ {
		again, err := c.try(ctx, http.MethodGet, u, nil, github, v)
		if err == nil || !again || i == len(delays) {
			return err
		}
		fmt.Fprintf(c.log, "cvewatch: %v; trying again in %v\n", err, delays[i])
		c.sleep(delays[i])
	}
}

// try sends one request and decodes its reply into v. It reports whether a failure may pass on a later try.
func (c *client) try(ctx context.Context, method, u string, body []byte, github bool, v any) (bool, error) {
	req, err := http.NewRequestWithContext(ctx, method, u, bytes.NewReader(body))
	if err != nil {
		return false, err
	}
	req.Header.Set("User-Agent", "agentbox-cvewatch")
	req.Header.Set("Accept", "application/json")
	if github {
		req.Header.Set("Accept", "application/vnd.github+json")
		req.Header.Set("X-GitHub-Api-Version", "2022-11-28")
		if body != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		if c.token != "" {
			req.Header.Set("Authorization", "Bearer "+c.token)
		}
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return true, err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, maxReply+1))
	switch {
	case err != nil:
		return true, fmt.Errorf("%s %s: %w", method, u, err)
	case len(b) > maxReply:
		return false, fmt.Errorf("%s %s: a reply over %d bytes", method, u, maxReply)
	case resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode >= 500:
		return true, fmt.Errorf("%s %s: %s", method, u, resp.Status)
	case resp.StatusCode/100 != 2:
		return false, fmt.Errorf("%s %s: %s", method, u, resp.Status)
	}
	if err := json.Unmarshal(b, v); err != nil {
		return false, fmt.Errorf("%s %s: %w", method, u, err)
	}
	return false, nil
}
