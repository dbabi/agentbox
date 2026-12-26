package git

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"agentbox/internal/broker"
	"agentbox/internal/ids"
)

// A write whose request left but whose outcome GitHub didn't settle is unknown (#316): a 502, a timeout or a reset
// after the request was sent, and a 201 whose body doesn't read. One that never left (a refused dial, no token), a 4xx
// and any read are not: rootd records those as failed and reconciles only the unknown.
func TestGitHubUnknown(t *testing.T) {
	ctx := context.Background()
	var mode, got atomic.Value // a slow reply can outlast its case; the last body that came
	mode.Store("")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		got.Store(string(b))
		switch mode.Load().(string) {
		case "502":
			w.WriteHeader(502)
		case "422":
			w.WriteHeader(422)
			io.WriteString(w, `{"message":"Validation Failed"}`)
		case "reset": // the request came; the connection goes before any answer
			c, _, _ := http.NewResponseController(w).Hijack()
			c.Close()
		case "short201": // GitHub stored it, and the reply body is cut
			c, _, _ := http.NewResponseController(w).Hijack()
			fmt.Fprintf(c, "HTTP/1.1 201 Created\r\nContent-Type: application/json\r\nContent-Length: 500\r\n\r\n{\"id\":1")
			c.Close()
		case "html201":
			w.WriteHeader(201)
			io.WriteString(w, "<html>")
		case "slow": // no answer while the client waits
			<-r.Context().Done()
		}
	}))
	t.Cleanup(srv.Close)
	g := &GitHub{API: srv.URL, HTTP: &http.Client{}, Token: func() (string, error) { return "tok", nil }}
	for _, c := range []struct {
		mode    string
		unknown bool
	}{{"502", true}, {"reset", true}, {"short201", true}, {"html201", true}, {"slow", true}, {"422", false}} {
		mode.Store(c.mode)
		g.HTTP.Timeout = time.Minute // so a busy machine doesn't make another answer slow
		if c.mode == "slow" {
			g.HTTP.Timeout = 100 * time.Millisecond
		}
		var err error
		for try := 1; ; try++ {
			text := fmt.Sprint("hello ", try)
			_, err = g.Comment(ctx, "acme", "app", 7, text)
			if b, _ := got.Load().(string); c.mode != "slow" || strings.Contains(b, text) || try == 9 {
				break
			}
			g.HTTP.Timeout *= 2 // this machine was too slow to send the request in time
		}
		var ae *APIError
		if !errors.As(err, &ae) || ae.Unknown != c.unknown {
			t.Errorf("POST, %s: %+v", c.mode, err)
		}
		if r := refused(err); (r["unknown"] == true) != c.unknown {
			t.Errorf("POST, %s: exec answers %v", c.mode, r)
		}
		if _, err := g.Repo(ctx, "acme", "app"); errors.As(err, &ae) && ae.Unknown {
			t.Errorf("GET, %s: a read is never unknown: %+v", c.mode, ae)
		}
	}
	g.API = "http://127.0.0.1:1" // nothing listens there: the request never leaves
	var ae *APIError
	if _, err := g.Comment(ctx, "acme", "app", 7, "hello"); !errors.As(err, &ae) || ae.What != "unreachable" || ae.Unknown {
		t.Errorf("a refused dial: %+v", err)
	}
	g.Token = func() (string, error) { return "", errNoToken }
	if _, err := g.Comment(ctx, "acme", "app", 7, "hello"); !errors.As(err, &ae) || ae.Unknown {
		t.Errorf("no token: %+v", err)
	}
}

// regTask registers a task the way rootd does and returns its git.sock, served through internal/broker's admission.
func regTask(t *testing.T, b *httpBox) (string, string) {
	t.Helper()
	b.s.AgentIDs = func(string) (uint32, uint32, error) { return uint32(os.Getuid()), uint32(os.Getgid()), nil }
	b.s.Peer = func(net.Conn) (uint32, error) { return uint32(os.Getuid()), nil }
	b.s.adm.Peer = b.s.Peer
	id := ids.New(ids.Task)
	dir := filepath.Join(b.s.TaskDir, "t", id)
	if err := os.MkdirAll(dir, 0o750); err != nil {
		t.Fatal(err)
	}
	os.Chown(dir, -1, os.Getgid())
	os.Chmod(dir, 0o750|os.ModeSetgid)
	l, _ := json.Marshal(map[string]any{"call": "register", "task": id, "agent": "claude"})
	if r := b.s.Control(l); r["ok"] != true {
		t.Fatalf("register: %v", r)
	}
	t.Cleanup(func() { b.s.revoke(id) })
	return id, filepath.Join(dir, "git.sock")
}

// denialOf reads a raw reply's status and its CAP_REACHED what, from the git text body.
func denialOf(t *testing.T, c net.Conn) (int, string) {
	t.Helper()
	c.SetReadDeadline(time.Now().Add(broker.BodyGrace + 10*time.Second))
	resp, err := http.ReadResponse(bufio.NewReader(c), nil)
	if err != nil {
		t.Fatalf("no reply: %v", err)
	}
	b, _ := io.ReadAll(resp.Body)
	if !strings.HasPrefix(string(b), "agentbox CAP_REACHED: ") {
		return resp.StatusCode, ""
	}
	var d struct{ What string }
	json.Unmarshal([]byte(strings.TrimPrefix(strings.Split(string(b), "\n")[1], "agentbox-denial/v1 ")), &d)
	return resp.StatusCode, d.What
}

// git.sock has the brokers' admission (#316): past broker.DefaultConns connections the next gets
// CAP_REACHED{connections} in git's text format; a chunked POST that stops sending gets CAP_REACHED{read_timeout}
// after broker.BodyGrace, and leaves no spool file.
func TestSocketAdmission(t *testing.T) {
	b := newHTTPBox(t)
	_, sock := regTask(t, b)
	var held []net.Conn
	defer func() {
		for _, c := range held {
			c.Close()
		}
	}()
	for range broker.DefaultConns {
		c, err := net.Dial("unix", sock)
		if err != nil {
			t.Fatal(err)
		}
		held = append(held, c)
	}
	time.Sleep(100 * time.Millisecond)
	c, err := net.Dial("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	if st, what := denialOf(t, c); st != 429 || what != "connections" {
		t.Errorf("connection %d: %d %q", broker.DefaultConns+1, st, what)
	}
	c.Close()
	for _, c := range held {
		c.(*net.UnixConn).CloseWrite()
		c.SetReadDeadline(time.Now().Add(time.Minute))
		io.Copy(io.Discard, c) // until the server has closed its end too, and so counts the connection no more
		c.Close()
	}
	held = nil

	c, err = net.Dial("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	t0 := time.Now()
	io.WriteString(c, "POST /app/git-receive-pack HTTP/1.1\r\nHost: x\r\nContent-Type: application/x-git-receive-pack-request\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n")
	spool := filepath.Join(b.s.Root, ".spool")
	for i := 0; i < 100; i++ {
		if l, _ := os.ReadDir(spool); len(l) == 1 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if l, _ := os.ReadDir(spool); len(l) != 1 {
		t.Errorf("the body is not spooling: %v", l)
	}
	if st, what := denialOf(t, c); st != 408 || what != "read_timeout" || time.Since(t0) < broker.BodyGrace {
		t.Errorf("a stalled chunked push: %d %q after %v", st, what, time.Since(t0))
	}
	if l, _ := os.ReadDir(spool); len(l) != 0 {
		t.Errorf("spool files left: %v", l)
	}
}

// Each agent spools at most AgentSpools chunked bodies at once (#316): another waits, with no spool file. Its pace
// starts once it has a slot, so the wait never cuts it.
func TestAgentSpools(t *testing.T) {
	b := newHTTPBox(t)
	_, sock := regTask(t, b)
	files := func() int { l, _ := os.ReadDir(filepath.Join(b.s.Root, ".spool")); return len(l) }
	var cs []net.Conn
	for i := range AgentSpools + 1 {
		c, err := net.Dial("unix", sock)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		io.WriteString(c, "POST /app/git-receive-pack HTTP/1.1\r\nHost: x\r\nContent-Type: application/x-git-receive-pack-request\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n")
		cs = append(cs, c)
		for n := 0; n < 100 && files() <= i && i < AgentSpools; n++ { // each has its slot before the next comes: the last one waits
			time.Sleep(10 * time.Millisecond)
		}
	}
	time.Sleep(100 * time.Millisecond) // for one too many
	if n := files(); n != AgentSpools {
		t.Fatalf("%d spool files for %d bodies of one agent", n, AgentSpools+1)
	}
	// the first ones stall and are cut after the grace; the last then takes a slot, with a grace of its own
	for _, c := range cs[:AgentSpools] {
		if st, what := denialOf(t, c); st != 408 || what != "read_timeout" {
			t.Errorf("a stalled push that held a slot: %d %q", st, what)
		}
	}
	time.Sleep(100 * time.Millisecond) // a pace that had started with the wait would cut it now
	io.WriteString(cs[AgentSpools], "0\r\n\r\n")
	if st, what := denialOf(t, cs[AgentSpools]); st == 408 || what != "" {
		t.Errorf("the push that waited for a slot: %d %q", st, what)
	}
}
