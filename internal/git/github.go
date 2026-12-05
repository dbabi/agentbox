package git

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptrace"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// TokenName is the GitHub token's credential, which agentbox-git.service loads with LoadCredentialEncrypted= from
// what secret.set stored (#108): $CREDENTIALS_DIRECTORY/github-token.
const TokenName = "github-token"

// errNoToken is a box with no GitHub token set: the credential is rootd's empty placeholder.
var errNoToken = errors.New("no GitHub token: agentbox secret set --name github-token")

// Token reads the service's GitHub token from its systemd credentials. It is never logged, audited or put in argv.
func Token() (string, error) {
	d := os.Getenv("CREDENTIALS_DIRECTORY")
	if d == "" {
		return "", errNoToken
	}
	b, err := os.ReadFile(filepath.Join(d, TokenName))
	if err != nil {
		return "", errNoToken
	}
	t := strings.TrimSpace(string(b))
	if t == "" || strings.ContainsAny(t, " \t\r\n") {
		return "", errNoToken
	}
	return t, nil
}

// APIError is a remote write GitHub refused, or one that never reached it. What is the REMOTE_REJECTED what a task
// sees; Detail (GitHub's status and text) goes only to the DENY record and the journal. Unknown is a write whose
// request left but whose outcome GitHub never made plain: a timeout or a reset after it was sent, a 5xx, or a 2xx
// reply that doesn't read. GitHub may have stored it, so rootd reconciles it by its op marker and never resends it
// (§5.3, #316).
type APIError struct {
	What    string
	Detail  string
	Unknown bool
}

func (e *APIError) Error() string { return e.What + ": " + e.Detail }

// GitHub is the REST client of the service's token (§6.3). HTTP is a dial.Dialer client on resolve-git.sock: pinned
// dialing, no redirect followed, no cookies.
type GitHub struct {
	API   string // https://api.github.com
	HTTP  *http.Client
	Token func() (string, error)

	mu    sync.Mutex
	login string
	rate  atomic.Pointer[rateLeft] // the last reply's rate limit, nil before one has it
}

// rateLeft is a reply's X-RateLimit-Remaining and X-RateLimit-Reset (Unix seconds).
type rateLeft struct{ left, reset int64 }

// maxAPIBody is the most of a reply the client holds: a whole reply, or one item of a list page, which it reads an item
// at a time, so a page of any size reads (F2.31). A reply or an item past it is too large, never cut short.
const maxAPIBody = 8 << 20

var errTooLarge = errors.New("reply too large: a reply or a list item over 8 MiB")

// capped is a 2xx reply's body as its decoder reads it: the decoder never holds more than maxAPIBody bytes past the
// value it decodes, so a value over maxAPIBody fails with errTooLarge. err is a read error of the body itself.
type capped struct {
	body io.Reader
	dec  *json.Decoder
	read int64
	err  error
}

func (c *capped) Read(p []byte) (int, error) {
	room := maxAPIBody - (c.read - c.dec.InputOffset())
	if room <= 0 {
		return 0, errTooLarge
	}
	n, err := c.body.Read(p[:min(int64(len(p)), room)])
	c.read += int64(n)
	if err != nil && err != io.EOF {
		c.err = err
	}
	return n, err
}

// page is one page of a GitHub list, read an item at a time: n counts its items, and it keeps the first that match
// takes, so the client holds one item and the match.
type page struct {
	match func(Item) bool
	n     int
	it    Item
	found bool
}

func (p *page) read(dec *json.Decoder) error {
	t, err := dec.Token()
	if err != nil {
		return err
	}
	if t != json.Delim('[') {
		return errors.New("not a list")
	}
	for dec.More() {
		var it Item
		if err := dec.Decode(&it); err != nil {
			return err
		}
		p.n++
		if p.match(it) {
			p.it, p.found = it, true
			return nil
		}
	}
	_, err = dec.Token()
	return err
}

// do sends one request and decodes a 2xx JSON reply into out, a *page or a *readPage one item at a time. Any other
// outcome is an *APIError; a redirect is not_found.
func (g *GitHub) do(ctx context.Context, method, path string, in, out any) error {
	tok, err := g.Token()
	if err != nil {
		return &APIError{What: "other", Detail: err.Error()}
	}
	var body io.Reader
	if in != nil {
		b, err := json.Marshal(in)
		if err != nil {
			return err
		}
		body = bytes.NewReader(b)
	}
	// sent: the whole request was written once, so GitHub may act on it whatever comes back
	var sent atomic.Bool
	ctx = httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{WroteRequest: func(i httptrace.WroteRequestInfo) {
		if i.Err == nil {
			sent.Store(true)
		}
	}})
	maybe := func(e *APIError) *APIError {
		e.Unknown = method != http.MethodGet && sent.Load()
		return e
	}
	req, err := http.NewRequestWithContext(ctx, method, g.API+path, body)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+tok)
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("X-GitHub-Api-Version", "2022-11-28")
	req.Header.Set("User-Agent", "agentbox-git")
	if in != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := g.HTTP.Do(req)
	if err != nil && resp != nil && resp.StatusCode/100 == 3 {
		// a redirect, not followed: GitHub moved the repo or the item, and acted on nothing
		return &APIError{What: "not_found", Detail: method + " " + path + ": " + resp.Status + " to " + resp.Header.Get("Location")}
	}
	if err != nil {
		return maybe(&APIError{What: "unreachable", Detail: method + " " + path + ": " + err.Error()})
	}
	defer resp.Body.Close()
	if n, err := strconv.ParseInt(resp.Header.Get("X-RateLimit-Remaining"), 10, 64); err == nil {
		r, _ := strconv.ParseInt(resp.Header.Get("X-RateLimit-Reset"), 10, 64)
		g.rate.Store(&rateLeft{n, r})
	}
	if resp.StatusCode/100 == 2 {
		if out == nil {
			return nil
		}
		c := &capped{body: resp.Body}
		c.dec = json.NewDecoder(c)
		switch p := out.(type) {
		case *page:
			err = p.read(c.dec)
		case *readPage:
			err = p.read(resp.Header, c.dec)
		default:
			err = c.dec.Decode(out)
		}
		switch {
		case err == nil:
			return nil
		case c.err != nil:
			return maybe(&APIError{What: "unreachable", Detail: method + " " + path + ": " + c.err.Error()})
		case errors.Is(err, errTooLarge):
			return maybe(&APIError{What: "other", Detail: method + " " + path + ": " + err.Error()})
		}
		return maybe(&APIError{What: "other", Detail: method + " " + path + ": a 2xx reply that is not JSON"})
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, maxAPIBody))
	if err != nil {
		return maybe(&APIError{What: "unreachable", Detail: method + " " + path + ": " + err.Error()})
	}
	e := apiError(method+" "+path, resp, b)
	if resp.StatusCode >= 500 {
		return maybe(e) // a 502 or 504 can come after GitHub stored the write
	}
	return e
}

// apiError maps a GitHub refusal to its REMOTE_REJECTED what (§5.6): GitHub's text stays in Detail.
func apiError(what string, resp *http.Response, b []byte) *APIError {
	msg := string(b)
	d := fmt.Sprintf("%s: %d %s", what, resp.StatusCode, trunc(msg, 600))
	switch {
	case resp.StatusCode == http.StatusTooManyRequests, resp.StatusCode == http.StatusForbidden && (resp.Header.Get("X-Ratelimit-Remaining") == "0" ||
		strings.Contains(strings.ToLower(msg), "rate limit")):
		return &APIError{What: "rate_limited", Detail: d}
	case resp.StatusCode == http.StatusNotFound:
		return &APIError{What: "not_found", Detail: d}
	case resp.StatusCode == http.StatusUnprocessableEntity && strings.Contains(msg, "pull request already exists"):
		return &APIError{What: "pr_exists", Detail: d}
	case resp.StatusCode == http.StatusUnprocessableEntity && strings.Contains(msg, "No commits between"):
		return &APIError{What: "no_commits", Detail: d}
	case resp.StatusCode == http.StatusConflict && strings.Contains(strings.ToLower(msg), "rule"):
		return &APIError{What: "ruleset", Detail: d}
	case resp.StatusCode >= 500:
		return &APIError{What: "unreachable", Detail: d}
	}
	return &APIError{What: "other", Detail: d}
}

// RepoInfo is what remote.set stores and execution re-checks (§5.3 Remote re-check).
type RepoInfo struct {
	NodeID     string `json:"node_id"`
	Visibility string `json:"visibility"`
}

// Repo reads owner/repo (GET /repos/{o}/{r}).
func (g *GitHub) Repo(ctx context.Context, owner, repo string) (RepoInfo, error) {
	var r RepoInfo
	if err := g.do(ctx, http.MethodGet, "/repos/"+owner+"/"+repo, nil, &r); err != nil {
		return r, err
	}
	switch r.Visibility {
	case "private", "internal", "public":
	default:
		return r, &APIError{What: "other", Detail: "GET /repos: no visibility in the reply"}
	}
	if r.NodeID == "" || len(r.NodeID) > 128 {
		return r, &APIError{What: "other", Detail: "GET /repos: no node_id in the reply"}
	}
	return r, nil
}

// Login is the token's own user (GET /user), cached: reconcile matches only items it wrote (§5.3 step 3).
func (g *GitHub) Login(ctx context.Context) (string, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.login != "" {
		return g.login, nil
	}
	var u struct {
		Login string `json:"login"`
	}
	if err := g.do(ctx, http.MethodGet, "/user", nil, &u); err != nil {
		return "", err
	}
	if u.Login == "" {
		return "", &APIError{What: "other", Detail: "GET /user: no login"}
	}
	g.login = u.Login
	return u.Login, nil
}

// Item is one created PR or comment: its number (a PR) or id (a comment), and its URL. GitHub generates both.
type Item struct {
	Number int64  `json:"number,omitempty"`
	ID     int64  `json:"id,omitempty"`
	URL    string `json:"html_url"`
	Body   string `json:"body"`
	User   struct {
		Login string `json:"login"`
	} `json:"user"`
	Head struct {
		SHA string `json:"sha"`
	} `json:"head"` // a pull request's head commit, as GitHub has it
}

// CreatePR opens a pull request (POST /repos/{o}/{r}/pulls).
func (g *GitHub) CreatePR(ctx context.Context, owner, repo, title, head, base, body string) (Item, error) {
	var it Item
	err := g.do(ctx, http.MethodPost, "/repos/"+owner+"/"+repo+"/pulls", map[string]string{"title": title, "head": head, "base": base, "body": body}, &it)
	return it, err
}

// Comment comments on an issue or a pull request's conversation (POST /repos/{o}/{r}/issues/{n}/comments).
func (g *GitHub) Comment(ctx context.Context, owner, repo string, n int64, body string) (Item, error) {
	var it Item
	err := g.do(ctx, http.MethodPost, "/repos/"+owner+"/"+repo+"/issues/"+strconv.FormatInt(n, 10)+"/comments", map[string]string{"body": body}, &it)
	return it, err
}

// Marker is the op marker rootd appends to every gh.* body (§5.3 step 1).
func Marker(id string) string { return "\n<!-- agentbox-op:" + id + " -->" }

// mine reports whether it is the token user's and ends with id's marker (§5.3 step 3).
func mine(it Item, login, id string) bool {
	return it.User.Login == login && strings.HasSuffix(strings.TrimRight(it.Body, " \t\r\n"), strings.TrimPrefix(Marker(id), "\n"))
}

const maxPages = 50

// FindComment lists issue n's comments since since, every page (§5.3 step 2), and returns the token user's comment
// that ends with id's marker.
func (g *GitHub) FindComment(ctx context.Context, owner, repo string, n int64, since time.Time, id string) (Item, bool, error) {
	return g.find(ctx, "/repos/"+owner+"/"+repo+"/issues/"+strconv.FormatInt(n, 10)+"/comments", url.Values{"since": {since.UTC().Format(time.RFC3339)}}, id)
}

// FindPR lists the pull requests from head to base in every state (§5.3 step 2) and returns the token user's that
// ends with id's marker.
func (g *GitHub) FindPR(ctx context.Context, owner, repo, head, base, id string) (Item, bool, error) {
	return g.find(ctx, "/repos/"+owner+"/"+repo+"/pulls", url.Values{"head": {owner + ":" + head}, "base": {base}, "state": {"all"}}, id)
}

// find lists path with q, 100 items a page up to maxPages, and returns the token user's item that ends with id's marker.
func (g *GitHub) find(ctx context.Context, path string, q url.Values, id string) (Item, bool, error) {
	login, err := g.Login(ctx)
	if err != nil {
		return Item{}, false, err
	}
	q.Set("per_page", "100")
	for n := 1; n <= maxPages; n++ {
		q.Set("page", strconv.Itoa(n))
		p := &page{match: func(it Item) bool { return mine(it, login, id) }}
		if err := g.do(ctx, http.MethodGet, path+"?"+q.Encode(), nil, p); err != nil {
			return Item{}, false, err
		}
		if p.found {
			return p.it, true, nil
		}
		if p.n < 100 {
			break
		}
	}
	return Item{}, false, nil
}
