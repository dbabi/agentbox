package git

import (
	"bytes"
	"crypto/rand"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"testing/iotest"
	"time"
)

// readBox is a repo whose git a test can stop, once: right before it reads the repo, right after, or while it sends.
type readBox struct {
	*holdBox
	dir string
}

func newReadBox(t *testing.T) *readBox {
	t.Helper()
	b := &readBox{newHoldBox(t), t.TempDir()}
	backend := filepath.Join(b.dir, "backend")
	if err := os.WriteFile(backend, []byte(strings.NewReplacer("DIR", b.dir, "REAL", b.s.Backend).Replace(`#!/bin/sh
if mv DIR/before DIR/ran 2>/dev/null; then env -i PATH="$PATH" HOME=DIR sh DIR/ran >DIR/log 2>&1 || exit 1; fi
if mv DIR/after DIR/ran 2>/dev/null; then
	'REAL' >DIR/reply
	env -i PATH="$PATH" HOME=DIR sh DIR/ran >DIR/log 2>&1 || exit 1
	exec cat DIR/reply
fi
if mv DIR/while DIR/ran 2>/dev/null; then
	'REAL' >DIR/reply
	head -c 100000 DIR/reply
	env -i PATH="$PATH" HOME=DIR sh DIR/ran >DIR/log 2>&1 || exit 1
	exec tail -c +100001 DIR/reply
fi
exec 'REAL'
`)), 0o755); err != nil {
		t.Fatal(err)
	}
	b.s.Backend = backend
	return b
}

// once has the next request run sh when git is about to read the repo ("before"), has just read it ("after"), or has sent
// the first 100,000 bytes ("while").
func (b *readBox) once(t *testing.T, when, sh string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(b.dir, when), []byte(sh), 0o600); err != nil {
		t.Fatal(err)
	}
}

// many gives the repo n branches, of about 170 bytes each in a listing.
func (b *readBox) many(t *testing.T, n int) (refs []string) {
	t.Helper()
	packed := bytes.NewBufferString("# pack-refs with: peeled fully-peeled sorted \n")
	for i := range n {
		refs = append(refs, fmt.Sprintf("refs/heads/agent/claude/%0100d", i))
		fmt.Fprintf(packed, "%s %s\n", b.x, refs[i])
	}
	if err := os.WriteFile(filepath.Join(b.repo, "packed-refs"), packed.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}
	return refs
}

// post sends a protocol v2 request, and gives the reply, its headers, and how the body ended.
func (b *readBox) post(t *testing.T, body, enc string) (resp, http.Header, error) {
	t.Helper()
	req, _ := http.NewRequest(http.MethodPost, b.url+"/app/git-upload-pack", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/x-git-upload-pack-request")
	req.Header.Set("Git-Protocol", "version=2")
	if enc != "" {
		req.Header.Set("Content-Encoding", enc)
	}
	r, err := httpClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Body.Close()
	out, err := io.ReadAll(r.Body)
	return resp{r.StatusCode, r.Header.Get("Content-Type"), string(out)}, r.Header, err
}

// told lists the refs that auditd got a READ_INTENT of since from, and how many it has had.
func (b *readBox) told(from int) (refs []string, n int) {
	l := b.audit.seen("type", "READ_INTENT")
	for _, m := range l[from:] {
		refs = append(refs, strings.TrimPrefix(m["source"].(string), "ref:claude/app:refs/heads/"))
	}
	return refs, len(l)
}

const lsRefs = "0014command=ls-refs\n0001"

// A tainted push can land after a read was asked for and before git reads the repo. Then git sends what it brought, and
// the task is tainted by it all the same, before the first byte. The branch may be gone again by then.
func TestReadTaintWhatGitRead(t *testing.T) {
	b := newReadBox(t)
	b.taintedPush = true
	post := func(body, enc string) func() (resp, error) {
		return func() (resp, error) {
			r, _, err := b.post(t, body, enc)
			return r, err
		}
	}
	for i, c := range []struct {
		name string
		ask  func(oid string) func() (resp, error)
		pack bool
	}{
		{"the listing of protocol v2", func(string) func() (resp, error) { return post(lsRefs+"0000", "") }, false},
		{"one that the service can't read", func(string) func() (resp, error) { return post(lsRefs+"0000", "br") }, false},
		{"the listing of protocol v0", func(string) func() (resp, error) {
			return func() (resp, error) { return infoRefs(b.url+"/app", "service=git-upload-pack", "", "") }
		}, false},
		{"the listing for a push", func(string) func() (resp, error) {
			return func() (resp, error) { return infoRefs(b.url+"/app", "service=git-receive-pack", "", "") }
		}, false},
		{"objects", func(oid string) func() (resp, error) {
			return post(pkt("command=fetch\n")+"0001"+pkt("want "+oid+"\n")+pkt("done\n")+"0000", "")
		}, true},
	} {
		branch := fmt.Sprint("agent/claude/new", i)
		oid := commit(t, b.w, branch[13:]+".txt", branch+"\n")
		_, n := b.told(0)
		// straight into the repo, as the service's own push would read the listing too; its hook's records first
		if err := markTainted(b.s.store, "claude/app", b.t.id, []string{"refs/heads/" + branch}, []string{oid}, 1); err != nil {
			t.Fatal(err)
		}
		b.once(t, "before", "git -C '"+b.w+"' push -q '"+b.repo+"' "+oid+":refs/heads/"+branch)
		r, err := c.ask(oid)()
		if err != nil || r.status != http.StatusOK || !strings.Contains(r.body, map[bool]string{true: "PACK", false: branch}[c.pack]) {
			log, _ := os.ReadFile(filepath.Join(b.dir, "log"))
			t.Fatalf("%s: %v, %d %q\n%s", c.name, err, r.status, r.body, log)
		}
		if l, _ := b.told(n); !slices.Contains(l, branch) {
			t.Errorf("%s: git sent %s, which a tainted push brought just before, and auditd heard of %q only", c.name, branch, l)
		}
	}
	_, n := b.told(0)
	b.once(t, "after", "git -C '"+b.repo+"' update-ref -d refs/heads/agent/claude/new0")
	if r, _, err := b.post(t, lsRefs+"0000", ""); err != nil || !strings.Contains(r.body, "agent/claude/new0") {
		t.Fatalf("%v: %q", err, r.body)
	}
	if l, _ := b.told(n); !slices.Contains(l, "agent/claude/new0") {
		t.Errorf("a listed branch that is gone by now: auditd heard of %q only", l)
	}
	if r, _, err := b.post(t, lsRefs+"0000", ""); err != nil || strings.Contains(r.body, "agent/claude/new0") {
		t.Fatalf("%v: %q", err, r.body)
	}
	if l, _ := b.told(n); len(l) != 5+4 { // the listing before had five
		t.Errorf("a later listing doesn't have it: auditd heard of %q", l)
	}
}

// main's tip is in a listing as HEAD too, and protocol v0's first line has a NUL and more after the name.
func TestReadTaintNames(t *testing.T) {
	b := newReadBox(t)
	refs := []string{"refs/heads/main", "refs/heads/agent/claude/x"}
	if err := markTainted(b.s.store, "claude/app", b.t.id, refs, nil, 1); err != nil {
		t.Fatal(err)
	}
	gitIn(t, b.repo, "update-ref", "refs/heads/main", b.x)
	_, n := b.told(0)
	check := func(what string, want ...string) {
		t.Helper()
		l, m := b.told(n)
		if n = m; !slices.Equal(l, want) {
			t.Errorf("%s: auditd heard of %q, want %q", what, l, want)
		}
	}
	list := func(prefix string) string {
		t.Helper()
		r, _, err := b.post(t, lsRefs+pkt("peel\n")+pkt("symrefs\n")+pkt("ref-prefix "+prefix+"\n")+"0000", "")
		if err != nil || r.status != http.StatusOK {
			t.Fatal(r, err)
		}
		return r.body
	}
	if out := list("HEAD"); !strings.Contains(out, b.x+" HEAD symref-target:refs/heads/main\n") {
		t.Fatalf("%q", out)
	}
	check("a listing of HEAD", "main")
	list("refs/heads/agent/claude/none")
	check("an empty listing")
	list("refs/heads/agent/claude/x")
	check("a listing of x", "agent/claude/x")
	if err := markTainted(b.s.store, "claude/app", b.t.id, []string{"refs/heads/agent/claude/y"}, nil, 1); err != nil {
		t.Fatal(err)
	}
	gitIn(t, b.repo, "update-ref", "refs/heads/agent/claude/x-y", b.x)
	list("refs/heads/agent/claude/x-")
	check("a listing of a clean branch whose name starts as a tainted one's")
	gitIn(t, b.repo, "update-ref", "-d", "refs/heads/main")
	r, err := infoRefs(b.url+"/app", "service=git-upload-pack", "", "")
	if err != nil || !strings.Contains(r.body, b.x+" refs/heads/agent/claude/x\x00") {
		t.Fatalf("x isn't on the first line, so this shows nothing: %v %q", err, r.body)
	}
	check("protocol v0's first line", "agent/claude/x")
	if r, err := infoRefs(b.url+"/app", "service=git-upload-pack", "version=2", ""); err != nil || !strings.Contains(r.body, "version 2") {
		t.Fatal(r, err)
	}
	check("protocol v2's capabilities")
}

// While auditd refuses the READ_INTENT, the task gets the denial in place of git's reply, with none of git's headers. A long
// listing goes out in parts, each judged first: it breaks off before the part with the branch that auditd can't record.
func TestReadTaintRefused(t *testing.T) {
	b := newReadBox(t)
	const last = "refs/heads/agent/claude/zz"
	if err := markTainted(b.s.store, "claude/app", b.t.id, []string{last}, nil, 1); err != nil {
		t.Fatal(err)
	}
	gitIn(t, b.repo, "update-ref", last, b.x)
	refuse := func(m map[string]any) map[string]any { return map[string]any{"ok": m["type"] != "READ_INTENT"} }
	v0 := func() (resp, error) { return infoRefs(b.url+"/app", "service=git-upload-pack", "", "") }
	b.audit.set(refuse, 0)
	r, h, err := b.post(t, lsRefs+"0000", "")
	if err != nil || r.status != http.StatusServiceUnavailable || !strings.Contains(r.body, "AUDIT_UNAVAILABLE") || strings.Contains(r.body, "zz") {
		t.Errorf("%v %+v", err, r)
	}
	if h.Get("Content-Type") != "text/plain; charset=utf-8" || h.Get("Cache-Control")+h.Get("Expires")+h.Get("Pragma") != "" {
		t.Errorf("the denial has git's headers: %v", h)
	}
	denies(t, b.httpBox, 1)
	b.s.Revoked(b.t.id) // or the next denial would only be counted

	const n = 1000
	all := b.many(t, n)
	for i, list := range []func() (resp, error){v0, func() (resp, error) {
		r, _, err := b.post(t, lsRefs+"0000", "")
		return r, err
	}} {
		name := []string{"v0", "v2"}[i]
		b.audit.set(refuse, 0)
		r, err := list()
		if err == nil && name == "v2" { // infoRefs doesn't tell
			t.Error("a listing that breaks off looks whole")
		}
		if k := strings.Count(r.body, "agent/claude/0"); k < 300 || k == n || strings.Contains(r.body, "zz") || strings.Contains(r.body, "AUDIT_UNAVAILABLE") {
			t.Errorf("%s: %d of %d branches, zz %v: %.200q", name, k, n, strings.Contains(r.body, "zz"), r.body)
		}
		denies(t, b.httpBox, i+2)
		b.s.Revoked(b.t.id)
		b.audit.set(ack, 0)
		if r, err := list(); err != nil || strings.Count(r.body, "agent/claude/0") != n || !strings.HasSuffix(r.body, "zz\n0000") {
			t.Errorf("%s: with auditd back: %v, %d branches, ends %q", name, err, strings.Count(r.body, "agent/claude/0"), r.body[max(0, len(r.body)-60):])
		}
	}
	if out, err := gitTry(b.w, nil, "ls-remote", b.url+"/app"); err != nil || strings.Count(out, "\n") != n+2 { // x and zz too
		t.Errorf("ls-remote: %v, %d lines", err, strings.Count(out, "\n"))
	}
	b.audit.set(refuse, 0)
	if out, err := gitTry(b.w, nil, "ls-remote", b.url+"/app"); err == nil {
		t.Errorf("git takes a listing that breaks off for a whole one: %d lines", strings.Count(out, "\n"))
	}
	b.audit.set(ack, 0)
	if err := markTainted(b.s.store, "claude/app", b.t.id, all, nil, 1); err != nil {
		t.Fatal(err)
	}
	_, from := b.told(0)
	if _, err := v0(); err != nil {
		t.Fatal(err)
	}
	if l, _ := b.told(from); len(l) != n+1 {
		t.Errorf("auditd heard of %d branches of a long listing, all %d tainted", len(l), n+1)
	}
}

// git still reads refs while it sends a long listing, so a later part can name a branch that was tainted after the first part
// went out.
func TestReadTaintWhileGitSends(t *testing.T) {
	b := newReadBox(t)
	refs := b.many(t, 1000)
	for i, enc := range []string{"", "br"} { // the second is one that the service can't read
		late, half, on := refs[900+i], filepath.Join(b.dir, "half"), filepath.Join(b.dir, "on")
		b.once(t, "while", "mkdir "+half+"; until rmdir "+on+"; do sleep 0.02; done")
		_, n := b.told(0)
		done := make(chan resp, 1)
		go func() {
			r, _, _ := b.post(t, lsRefs+"0000", enc)
			done <- r
		}()
		for end := time.Now().Add(20 * time.Second); os.Remove(half) != nil; time.Sleep(20 * time.Millisecond) {
			if time.Now().After(end) || len(done) > 0 {
				t.Fatal("the listing doesn't get to its first part")
			}
		}
		if err := markTainted(b.s.store, "claude/app", b.t.id, []string{late}, nil, 1); err != nil {
			t.Fatal(err)
		}
		if err := os.Mkdir(on, 0o700); err != nil {
			t.Fatal(err)
		}
		if r := within(t, done, "the listing"); strings.Count(r.body, "agent/claude/0") != len(refs) {
			t.Errorf("%q: %d, %d branches", enc, r.status, strings.Count(r.body, "agent/claude/0"))
		}
		if l, _ := b.told(n); !slices.Contains(l, strings.TrimPrefix(late, "refs/heads/")) {
			t.Errorf("%q: auditd heard of %q", enc, l)
		}
	}
}

// A tainted push can be recorded and land only once a fetch is with git. The fetch is judged after that, one that the
// service can't read too.
func TestReadTaintObjectsLate(t *testing.T) {
	b := newReadBox(t)
	half, on := filepath.Join(b.dir, "half"), filepath.Join(b.dir, "on")
	for i, enc := range []string{"", "br"} {
		branch := fmt.Sprint("agent/claude/late", i)
		oid := commit(t, b.w, fmt.Sprint("late", i), branch+"\n")
		b.once(t, "before", "mkdir "+half+"; until rmdir "+on+"; do sleep 0.02; done")
		_, n := b.told(0)
		done := make(chan resp, 1)
		go func() {
			r, _, _ := b.post(t, pkt("command=fetch\n")+"0001"+pkt("want "+oid+"\n")+pkt("done\n")+"0000", enc)
			done <- r
		}()
		for end := time.Now().Add(20 * time.Second); os.Remove(half) != nil; time.Sleep(20 * time.Millisecond) {
			if time.Now().After(end) || len(done) > 0 {
				t.Fatal("the fetch doesn't get to git")
			}
		}
		if err := markTainted(b.s.store, "claude/app", b.t.id, []string{"refs/heads/" + branch}, []string{oid}, 1); err != nil {
			t.Fatal(err)
		}
		gitIn(t, b.w, "push", "-q", b.repo, oid+":refs/heads/"+branch)
		if err := os.Mkdir(on, 0o700); err != nil {
			t.Fatal(err)
		}
		if r := within(t, done, "the fetch"); r.status != http.StatusOK || !strings.Contains(r.body, "PACK") {
			t.Fatalf("%q: %d %q", enc, r.status, r.body)
		}
		if l, _ := b.told(n); !slices.Contains(l, branch) {
			t.Errorf("%q: auditd heard of %q", enc, l)
		}
	}
}

// Objects that go out as a listing does, for a request that the service can't read, may have no newline: little of them is
// held back.
func TestJudgedNoLines(t *testing.T) {
	j := judged{w: httptest.NewRecorder(), lines: true, judge: func([]byte, bool) error { return nil }}
	for range 32 {
		if _, err := j.Write(bytes.Repeat([]byte("A"), 32<<10)); err != nil || j.body.Len() >= 2*listPart {
			t.Fatalf("%v, %d bytes are held back", err, j.body.Len())
		}
	}
}

// A git that is killed in the middle of a line leaves the start of a name. It counts as each tainted ref that it can be. A ref
// that an earlier part named needs no second record, and text that names no branch no lookup, however many lines it has.
func TestReadTaintCutLine(t *testing.T) {
	b := newReadBox(t)
	if err := markTainted(b.s.store, "claude/app", b.t.id, []string{"refs/heads/agent/claude/x", "refs/heads/agent/claude/zz-the-end"}, nil, 1); err != nil {
		t.Fatal(err)
	}
	gitIn(t, b.repo, "update-ref", "refs/heads/agent/claude/zz-the-end", b.x)
	b.once(t, "after", `cd ~ && printf %s "$(sed -e '/zz-the/!b' -e 's/zz-the.*/zz-the/' -e q reply)" >cut && mv cut reply`)
	if r, _, err := b.post(t, lsRefs+"0000", ""); err != nil || !strings.HasSuffix(r.body, " refs/heads/agent/claude/zz-the") {
		t.Fatalf("%v: %q", err, r.body)
	}
	if l, _ := b.told(0); !slices.Equal(l, []string{"agent/claude/x", "agent/claude/zz-the-end"}) {
		t.Errorf("auditd heard of %q", l)
	}
	seen, x := map[string]bool{}, "004a"+b.x+" refs/heads/agent/claude/x\n"
	for _, c := range []struct {
		part string
		last bool
		want []string
	}{
		{x + "0050" + b.x + " refs/heads/agent/claude/zz-the", false, []string{"agent/claude/x"}}, // in objects, a part can end anywhere
		{x + "0050" + b.x + " refs/heads/agent/claude/zz-the", true, []string{"agent/claude/zz-the-end"}},
		{x + "0000", true, nil},
	} {
		_, n := b.told(0)
		if err := b.s.readListed(b.t, "app", []byte(c.part), c.last, seen); err != nil {
			t.Fatal(err)
		}
		if l, _ := b.told(n); !slices.Equal(l, c.want) {
			t.Errorf("%q, last %v: auditd heard of %q, want %q", c.part, c.last, l, c.want)
		}
	}
	b.s.store.Close()
	if err := b.s.readListed(b.t, "app", bytes.Repeat([]byte("0032"+b.x+" HEAD2\n\n"), 1000), false, seen); err != nil {
		t.Errorf("a lookup for text that names no branch: %v", err)
	}
}

// A request that breaks off in its body is the client's fault: nothing says that auditd is away.
func TestReadBrokenOff(t *testing.T) {
	b := newReadBox(t)
	for _, n := range []int64{4, -1} { // of a known length, and of none, which goes through the spool
		w, r := httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, "/app/git-upload-pack", iotest.ErrReader(io.ErrUnexpectedEOF))
		r.Header.Set("Content-Type", "application/x-git-upload-pack-request")
		r.ContentLength = n
		b.s.handler(b.t).ServeHTTP(w, r)
		if w.Code != http.StatusInternalServerError || w.Body.String() != "agentbox-git: the request body could not be read\n" {
			t.Errorf("length %d: %d %q", n, w.Code, w.Body)
		}
	}
	if _, err := httpGet(b.url + "/none/info/refs?service=git-upload-pack"); err != nil { // the only denial that auditd hears of
		t.Fatal(err)
	}
	b.s.Revoked(b.t.id)
	if l := denies(t, b.httpBox, 1); l[0]["code"] != "NOT_FOUND_OR_NOT_OWNED" {
		t.Errorf("auditd heard of %v", l)
	}
}

// What git itself answers when it can't serve a read reaches the task as it is, a reply with no body too.
func TestReadGitError(t *testing.T) {
	b := newReadBox(t)
	r, err := httpClient.Post(b.url+"/app/git-upload-pack", "text/plain", strings.NewReader("0000"))
	if err != nil {
		t.Fatal(err)
	}
	out, _ := io.ReadAll(r.Body)
	r.Body.Close()
	if r.StatusCode != http.StatusUnsupportedMediaType || !strings.Contains(string(out), "text/plain") {
		t.Errorf("a wrong type: %d %q", r.StatusCode, out)
	}
	b.s.Backend = filepath.Join(b.dir, "none")
	if r, err := infoRefs(b.url+"/app", "service=git-upload-pack", "", ""); err != nil || r.status != http.StatusInternalServerError {
		t.Errorf("no http-backend: %+v %v", r, err)
	}
}

// Objects in many parts arrive as git sent them.
func TestFetchBig(t *testing.T) {
	b := newReadBox(t)
	big := make([]byte, 300<<10)
	rand.Read(big)
	oid := commit(t, b.w, "big.bin", string(big))
	b.taintedPush = true
	if err := within(t, b.push(t, "app", "x"), "the push"); err != nil {
		t.Fatal(err)
	}
	c := filepath.Join(t.TempDir(), "c")
	if out, err := gitTry(b.w, nil, "clone", "-q", "-b", "agent/claude/x", b.url+"/app", c); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	gitIn(t, c, "fsck", "--full", "--strict")
	if got, err := os.ReadFile(filepath.Join(c, "big.bin")); err != nil || !bytes.Equal(got, big) || gitIn(t, c, "rev-parse", "HEAD") != oid {
		t.Errorf("%v, %d bytes", err, len(got))
	}
}
