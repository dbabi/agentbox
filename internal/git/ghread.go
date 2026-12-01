package git

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

// gh.issue.read and gh.pr.read (§5.3, §6.3 Reads): one issue or pull request of a registered remote and its comments,
// read with the service's token and returned as a fixed projection. rootd sends the call only after auditd ACKed the
// INTENT that taints the caller. Only the endpoints below are read: never the timeline or events, whose
// cross-reference events carry the title and body of issues in other repos the token can see.

// The caps count bytes as replyLine writes them (JSON with no HTML escaping: a < is one byte, a control character
// six), so the reply stays within the 1 MiB that rootd reads of a line (#408).
const (
	readPer       = 100       // items per page
	readPages     = 3         // pages read of each list: the newest
	readTextMax   = 64 << 10  // bytes kept of each title or body
	readListBytes = 256 << 10 // bytes kept of each list
	readReplyMax  = 960 << 10 // bytes of the whole projection
	readLabels    = 100
	// ghReadTimeout is the whole read: under rootd's 50 s wait for it, itself under agentboxd's 60 s gate forward.
	ghReadTimeout = 45 * time.Second
	// readReserve is the requests of the token's hour that reads leave to writes and reconcile: GitHub's 5,000 an hour
	// are the token user's, shared by every agent and by whatever else the user runs.
	readReserve = 500
)

// errRemoteChanged is a remote whose GitHub node id is no longer the registered one (STALE{remote_changed}): a
// renamed repo whose name now holds another repo.
var errRemoteChanged = errors.New("remote_changed")

// ReadItem is one comment, review or review comment of a read's projection.
type ReadItem struct {
	ID        int64  `json:"id"`
	Author    string `json:"author"`
	At        string `json:"at"`
	Body      string `json:"body"`
	State     string `json:"state,omitempty"` // a review: APPROVED, CHANGES_REQUESTED, COMMENTED, DISMISSED
	Path      string `json:"path,omitempty"`  // a review comment
	Line      int64  `json:"line,omitempty"`
	InReplyTo int64  `json:"inReplyTo,omitempty"`
}

// Thread is a read's whole output: the issue or pull request, then its lists, oldest first. Truncated says a cap cut
// something.
type Thread struct {
	Number         int64      `json:"number"`
	Title          string     `json:"title"`
	State          string     `json:"state"`
	Author         string     `json:"author"`
	Body           string     `json:"body"`
	Labels         []string   `json:"labels"`
	PullRequest    bool       `json:"pullRequest"`
	Draft          bool       `json:"draft,omitempty"`
	Merged         bool       `json:"merged,omitempty"`
	HeadRef        string     `json:"headRef,omitempty"`
	HeadSHA        string     `json:"headSha,omitempty"`
	BaseRef        string     `json:"baseRef,omitempty"`
	Comments       []ReadItem `json:"comments"`
	Reviews        []ReadItem `json:"reviews,omitempty"`
	ReviewComments []ReadItem `json:"reviewComments,omitempty"`
	Truncated      bool       `json:"truncated"`
}

// ghItem is the part of GitHub's JSON a read keeps: of an issue, a pull request or a list item.
type ghItem struct {
	ID          int64  `json:"id"`
	Number      int64  `json:"number"`
	Title       string `json:"title"`
	State       string `json:"state"`
	Body        string `json:"body"`
	CreatedAt   string `json:"created_at"`
	SubmittedAt string `json:"submitted_at"`
	Path        string `json:"path"`
	Line        int64  `json:"line"`
	InReplyTo   int64  `json:"in_reply_to_id"`
	Draft       bool   `json:"draft"`
	Merged      bool   `json:"merged"`
	User        struct {
		Login string `json:"login"`
	} `json:"user"`
	Labels []struct {
		Name string `json:"name"`
	} `json:"labels"`
	PullRequest *struct{} `json:"pull_request"`
	Head        struct {
		Ref string `json:"ref"`
		SHA string `json:"sha"`
	} `json:"head"`
	Base struct {
		Ref string `json:"ref"`
	} `json:"base"`
}

// proj projects one read's strings: valid UTF-8, the service's token replaced, each cut to its cap. cut says a cap cut
// one.
type proj struct {
	tok string
	cut bool
}

func (p *proj) text(s string, max int) string {
	s = strings.ToValidUTF8(s, "\uFFFD")
	if p.tok != "" {
		s = strings.ReplaceAll(s, p.tok, "[redacted]")
	}
	s, cut := fit(s, max)
	p.cut = p.cut || cut
	return s
}

func (p *proj) item(it ghItem) ReadItem {
	at := it.CreatedAt
	if at == "" {
		at = it.SubmittedAt
	}
	ri := ReadItem{ID: it.ID, Author: p.text(it.User.Login, 256), At: p.text(at, 64), Body: p.text(it.Body, readTextMax),
		Path: p.text(it.Path, 1024), Line: it.Line, InReplyTo: it.InReplyTo}
	if it.SubmittedAt != "" { // a review
		ri.State = p.text(it.State, 64)
	}
	return ri
}

// fit cuts s, valid UTF-8, at a rune boundary to at most max bytes as replyLine writes it inside its quotes.
func fit(s string, max int) (string, bool) {
	n := 0
	for i, r := range s {
		switch {
		case r == '"' || r == '\\' || r == '\b' || r == '\f' || r == '\n' || r == '\r' || r == '\t':
			n += 2
		case r < 0x20 || r == '\u2028' || r == '\u2029':
			n += 6
		default:
			n += utf8.RuneLen(r)
		}
		if n > max {
			return s[:i], true
		}
	}
	return s, false
}

// readPage is one page of a read's list, decoded an item at a time as page is, so a page of any size reads, and each
// item projected as it comes. last is the Link header's rel="last" page, 0 with none.
type readPage struct {
	proj  func(ghItem) ReadItem
	items []ReadItem
	last  int
}

func (p *readPage) read(h http.Header, dec *json.Decoder) error {
	p.last = lastPage(h.Get("Link"))
	t, err := dec.Token()
	if err != nil {
		return err
	}
	if t != json.Delim('[') {
		return errors.New("not a list")
	}
	for dec.More() {
		var it ghItem
		if err := dec.Decode(&it); err != nil {
			return err
		}
		p.items = append(p.items, p.proj(it))
	}
	_, err = dec.Token()
	return err
}

// lastPage is the page number of a Link header's rel="last" URL, 0 with none. The read asks its own path for that
// page, never the URL.
func lastPage(link string) int {
	for _, l := range strings.Split(link, ",") {
		u, params, _ := strings.Cut(l, ";")
		if !strings.Contains(params, `rel="last"`) {
			continue
		}
		pu, err := url.Parse(strings.Trim(strings.TrimSpace(u), "<>"))
		if err != nil {
			return 0
		}
		n, _ := strconv.Atoi(pu.Query().Get("page"))
		return max(n, 0)
	}
	return 0
}

// spare refuses a read while fewer than readReserve requests of the token's hour are left, so writes and reconcile
// keep them. The count is the last reply's, so it no longer counts once its hour has reset.
func (g *GitHub) spare() error {
	if r := g.rate.Load(); r != nil && r.left < readReserve && time.Now().Unix() < r.reset {
		return &APIError{What: "rate_limited", Detail: fmt.Sprintf("%d requests left until %s: reads leave the last %d to writes",
			r.left, time.Unix(r.reset, 0).UTC().Format(time.RFC3339), readReserve)}
	}
	return nil
}

// newest keeps the newest items of the list at path that fit in room bytes, in GitHub's order. GitHub lists oldest
// first, so page 1 gives the last page, and the read goes back from there, at most readPages pages. used is the bytes
// the items take; cut says an item or a page was left out.
func (g *GitHub) newest(ctx context.Context, path string, item func(ghItem) ReadItem, room int) (kept []ReadItem, used int, cut bool, err error) {
	get := func(n int) (*readPage, error) {
		if err := g.spare(); err != nil {
			return nil, err
		}
		p := &readPage{proj: item}
		q := url.Values{"per_page": {strconv.Itoa(readPer)}, "page": {strconv.Itoa(n)}}
		return p, g.do(ctx, http.MethodGet, path+"?"+q.Encode(), nil, p)
	}
	first, err := get(1)
	if err != nil {
		return nil, 0, false, err
	}
	last := max(first.last, 1)
	cut, kept = last > readPages, []ReadItem{}
pages:
	for n := last; n > max(last-readPages, 0); n-- {
		p := first
		if n > 1 {
			if p, err = get(n); err != nil {
				return nil, 0, false, err
			}
		}
		for i := len(p.items) - 1; i >= 0; i-- {
			c := len(replyLine(p.items[i])) // the item and its comma
			if used+c > room {
				cut = true
				break pages
			}
			kept, used = append(kept, p.items[i]), used+c
		}
	}
	slices.Reverse(kept)
	return kept, used, cut, nil
}

// Read is gh.issue.read (pr false) or gh.pr.read of issue or pull request n on owner/repo, whose node id must still be
// node.
func (g *GitHub) Read(ctx context.Context, owner, repo, node string, n int64, pr bool) (Thread, error) {
	tok, err := g.Token()
	if err != nil {
		return Thread{}, &APIError{What: "other", Detail: err.Error()}
	}
	if err := g.spare(); err != nil {
		return Thread{}, err
	}
	info, err := g.Repo(ctx, owner, repo)
	if err != nil {
		return Thread{}, err
	}
	if info.NodeID != node {
		return Thread{}, errRemoteChanged
	}
	base, num := "/repos/"+owner+"/"+repo, strconv.FormatInt(n, 10)
	path := base + "/issues/" + num
	if pr {
		path = base + "/pulls/" + num
	}
	var it ghItem
	if err := g.spare(); err != nil {
		return Thread{}, err
	}
	if err := g.do(ctx, http.MethodGet, path, nil, &it); err != nil {
		return Thread{}, err
	}
	p := &proj{tok: tok}
	t := Thread{Number: it.Number, Title: p.text(it.Title, readTextMax), State: p.text(it.State, 64), Author: p.text(it.User.Login, 256),
		Body: p.text(it.Body, readTextMax), Labels: []string{}, PullRequest: pr || it.PullRequest != nil}
	for i, l := range it.Labels {
		if i == readLabels {
			p.cut = true
			break
		}
		t.Labels = append(t.Labels, p.text(l.Name, 256))
	}
	type list struct {
		path string
		dst  *[]ReadItem
	}
	lists := []list{{base + "/issues/" + num + "/comments", &t.Comments}}
	if pr {
		t.Draft, t.Merged, t.HeadRef, t.HeadSHA, t.BaseRef = it.Draft, it.Merged, p.text(it.Head.Ref, 256), p.text(it.Head.SHA, 64), p.text(it.Base.Ref, 256)
		lists = append(lists, list{base + "/pulls/" + num + "/reviews", &t.Reviews}, list{base + "/pulls/" + num + "/comments", &t.ReviewComments})
	}
	room := readReplyMax - len(replyLine(t))
	for _, l := range lists {
		kept, used, cut, err := g.newest(ctx, l.path, p.item, min(readListBytes, room))
		if err != nil {
			return Thread{}, err
		}
		*l.dst, room, p.cut = kept, room-used, p.cut || cut
	}
	t.Truncated = p.cut
	return t, nil
}

// read answers rootd's gh.read call: the remotes row's URL and node id come from rootd, never from the task.
func (s *Server) read(r ctlReq) map[string]any {
	owner, name, err := ParseRemoteURL(r.URL)
	if err != nil || r.Number < 1 || r.Number > 1<<31 || (r.Name != "gh.issue.read" && r.Name != "gh.pr.read") {
		return bad(errors.New("bad gh.read request"))
	}
	ctx, cancel := context.WithTimeout(context.Background(), ghReadTimeout)
	defer cancel()
	t, err := s.GitHub.Read(ctx, owner, name, r.NodeID, r.Number, r.Name == "gh.pr.read")
	switch {
	case errors.Is(err, errRemoteChanged):
		return map[string]any{"ok": false, "stale": "remote_changed"}
	case err != nil:
		return refused(err)
	case r.Name == "gh.pr.read":
		return ok("outputs", map[string]any{"pr": t})
	}
	return ok("outputs", map[string]any{"issue": t})
}
