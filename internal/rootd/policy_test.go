package rootd

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io/fs"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"agentbox/internal/policy"
)

const testForbid = `@id("no-tainted-push") forbid(principal, action == Agentbox::Action::"repo.push", resource) when { context.tainted };` + "\n"

func mustLoad(t *testing.T, src string) *policy.Set {
	t.Helper()
	s, err := policy.Load([]byte(src))
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// policyBox is a rootd with a stand-in auditd and agentboxd: each records what it saw, in order, with the file on disk
// and rootd's digest at that moment.
type policyBox struct {
	s        *server
	path     string
	mu       sync.Mutex
	events   []string
	gateFn   func() string // the reply line agentboxd's policy.reload gives; "" closes with no reply
	nack     map[string]bool
	restarts []string
}

func (b *policyBox) gate(f func() string) {
	b.mu.Lock()
	b.gateFn = f
	b.mu.Unlock()
}

// readTest is ReadCustom without its owner check: a test's files are not root's.
func readTest(p string) ([]byte, error) {
	c, err := os.ReadFile(p)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	return c, err
}

func (b *policyBox) seen(e string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	file, err := os.ReadFile(b.path)
	if errors.Is(err, fs.ErrNotExist) {
		file = []byte("(none)")
	}
	b.events = append(b.events, e+" file="+strings.TrimSpace(string(file))+" rootd="+b.s.policy.Load().Digest())
}

// log is a copy of the events so far, taken under mu as the stand-ins append them
func (b *policyBox) log() []string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return slices.Clone(b.events)
}

func newPolicyBox(t *testing.T) *policyBox {
	dir, err := os.MkdirTemp("/tmp", "rd") // short: a socket path holds 104 bytes on macOS
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	old, oldTimeout := svcDir, reloadTimeout
	svcDir, reloadTimeout = dir, time.Minute // a machine that stands still must not look like an agentboxd that does
	t.Cleanup(func() { svcDir, reloadTimeout = old, oldTimeout })
	b := &policyBox{path: filepath.Join(dir, "policy", "custom.cedar"), nack: map[string]bool{}}
	b.s = &server{cfg: Config{Policy: b.path, Restart: func(unit string, ifRunning bool) error {
		b.mu.Lock()
		b.restarts = append(b.restarts, unit)
		b.mu.Unlock()
		b.seen("restart " + unit)
		return nil
	}}, audit: func(r map[string]any) error {
		j, _ := json.Marshal(r)
		b.seen(string(j))
		if b.nack[r["type"].(string)] {
			return errors.New("no ACK")
		}
		return nil
	}, readPolicy: readTest}
	b.s.policy.Store(mustLoad(t, ""))
	l, err := net.Listen("unix", filepath.Join(dir, "svc-gate.sock"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			// each connection on its own goroutine, as agentboxd serves them: a reply late past rootd's reloadTimeout
			// holds up no later request, so no case sees an event of the one before (#695)
			go func() {
				defer c.Close()
				line, _ := bufio.NewReader(c).ReadString('\n')
				b.seen("gate " + strings.TrimSpace(line))
				b.mu.Lock()
				f := b.gateFn
				b.mu.Unlock()
				if rep := f(); rep != "" {
					c.Write([]byte(rep + "\n"))
				}
			}()
		}
	}()
	b.gate(func() string { // agentboxd as it is: it loads the file now on disk
		c, err := readTest(b.path)
		set, lerr := policy.Load(c)
		if err != nil || lerr != nil {
			return `{"ok":false,"error":"load"}`
		}
		return `{"ok":true,"policyDigest":"` + set.Digest() + `"}`
	})
	return b
}

func (b *policyBox) set(t *testing.T, src string) map[string]any {
	t.Helper()
	b.mu.Lock()
	b.events, b.restarts = nil, nil
	b.mu.Unlock()
	req, _ := json.Marshal(map[string]any{"op": "policy.set", "policy": src})
	var rep map[string]any
	if err := json.Unmarshal(b.s.lineFrom(sockAdmin, peer{}, req), &rep); err != nil {
		t.Fatal(err)
	}
	return rep
}

// policy.set: a candidate Load refuses writes nothing and sends no INTENT; one it takes goes INTENT ({sha256, len}
// only), the file (0644 in a 0755 dir), agentboxd's policy.reload, rootd's own set, then RESULT with policyDigest.
func TestPolicySetOrder(t *testing.T) {
	b := newPolicyBox(t)
	def := b.s.policy.Load().Digest()
	for _, bad := range []string{`@id("let") permit(principal, action, resource);`, `@id("tainted-ask") forbid(principal, action, resource);`,
		`@id("x") forbid(principal, action, resource) when { context.taintd };`, "// \u202e\n", strings.Repeat("/", policy.MaxCustom+1)} {
		rep := b.set(t, bad)
		if errs, _ := rep["errors"].([]any); rep["ok"] != false || len(errs) == 0 || len(b.events) != 0 || b.s.policy.Load().Digest() != def {
			t.Fatalf("a refused candidate: reply %v, events %q", rep, b.events)
		}
		if _, err := os.Stat(b.path); !errors.Is(err, fs.ErrNotExist) {
			t.Fatalf("a refused candidate wrote the file: %v", err)
		}
	}
	want := mustLoad(t, testForbid).Digest()
	rep := b.set(t, testForbid)
	if rep["ok"] != true || rep["policyDigest"] != want || rep["warning"] != nil {
		t.Fatalf("reply %v", rep)
	}
	sum := sha256.Sum256([]byte(testForbid))
	file := strings.TrimSpace(testForbid)
	wantEvents := []string{
		`{"args":{"policy":{"len":` + itoa(len(testForbid)) + `,"sha256":"` + hex.EncodeToString(sum[:]) + `"}},"name":"policy.set","opId":"` + opID(b.events[0]) + `","origin":"admin","type":"INTENT"} file=(none) rootd=` + def,
		`gate {"call":"policy.reload"} file=` + file + " rootd=" + def,
		`{"opId":"` + opID(b.events[0]) + `","outputs":{"policyDigest":"` + want + `"},"status":"executed","type":"RESULT"} file=` + file + " rootd=" + want,
	}
	if !slices.Equal(b.events, wantEvents) || len(b.restarts) != 0 {
		t.Fatalf("events:\n%s\nwant:\n%s\nrestarts %q", strings.Join(b.events, "\n"), strings.Join(wantEvents, "\n"), b.restarts)
	}
	if fi, err := os.Stat(b.path); err != nil || fi.Mode().Perm() != 0o644 {
		t.Fatalf("custom.cedar: %v, %v", fi, err)
	}
	if fi, err := os.Stat(filepath.Dir(b.path)); err != nil || fi.Mode().Perm() != 0o755 {
		t.Fatalf("its dir: %v, %v", fi, err)
	}
	// "" is Appendix D alone (agentbox policy set --file /dev/null)
	if rep := b.set(t, ""); rep["ok"] != true || rep["policyDigest"] != def || b.s.policy.Load().Digest() != def {
		t.Fatalf("an empty policy: %v", rep)
	}
	if c, err := os.ReadFile(b.path); err != nil || len(c) != 0 {
		t.Fatalf("an empty policy left %q, %v", c, err)
	}
	// no ACK for the INTENT: nothing changes
	b.nack["INTENT"] = true
	if rep := b.set(t, testForbid); rep["ok"] != false || len(b.events) != 1 || !strings.Contains(b.events[0], `"type":"INTENT"`) || b.s.policy.Load().Digest() != def {
		t.Fatalf("no INTENT ACK: %v, events %q", rep, b.events)
	}
	if c, _ := os.ReadFile(b.path); len(c) != 0 {
		t.Fatalf("no INTENT ACK, and the file changed: %q", c)
	}
	b.nack["INTENT"] = false
	// no ACK for the RESULT: the set has changed, and the reply says it went unaudited
	b.nack["RESULT"] = true
	if rep := b.set(t, testForbid); rep["ok"] != false || !strings.Contains(rep["error"].(string), "RESULT was not ACKed") || b.s.policy.Load().Digest() != want {
		t.Fatalf("no RESULT ACK: %v", rep)
	}
	b.nack["RESULT"] = false
	// a file rootd can't write (its dir is a file): RESULT failed, and rootd keeps its set
	b.set(t, "")
	blocker := filepath.Join(filepath.Dir(b.path), "blocker")
	os.WriteFile(blocker, nil, 0o644)
	b.s.cfg.Policy = filepath.Join(blocker, "custom.cedar")
	if rep := b.set(t, testForbid); rep["ok"] != false || !strings.Contains(rep["error"].(string), "custom.cedar was not written") ||
		b.s.policy.Load().Digest() != def || len(b.events) != 2 || !strings.Contains(b.events[1], `"status":"failed"`) {
		t.Fatalf("an unwritable file: %v, events %q", rep, b.events)
	}
	b.s.cfg.Policy = b.path
	if rep := b.set(t, `{"op":"x"}`); rep["ok"] != false {
		t.Fatalf("a policy that is no Cedar: %v", rep)
	}
	var r map[string]any
	if json.Unmarshal(b.s.lineFrom(sockAdmin, peer{}, []byte(`{"op":"policy.set"}`)), &r); r["ok"] != false || !strings.Contains(r["error"].(string), "needs policy") {
		t.Fatalf("no policy: %v", r)
	}
}

// A reload that fails, is refused, answers late or gives another digest restarts agentboxd; a failed restart is the
// reply's warning. rootd's own set moves in every case: the file is written.
func TestPolicyReloadPaths(t *testing.T) {
	b := newPolicyBox(t)
	reloadTimeout = 200 * time.Millisecond // each case ends in a restart, also one whose answer comes too late by chance
	want := mustLoad(t, testForbid).Digest()
	for _, c := range []struct {
		name string
		gate func() string
	}{
		{"refused", func() string { return `{"ok":false,"error":"custom.cedar: not owned by root"}` }},
		{"another digest", func() string { return `{"ok":true,"policyDigest":"` + strings.Repeat("0", 64) + `"}` }},
		{"no reply", func() string { return "" }},
		{"late", func() string {
			select {
			case <-t.Context().Done():
			case <-time.After(30 * time.Second):
			}
			return `{"ok":true,"policyDigest":"` + want + `"}`
		}},
		{"not JSON", func() string { return "x" }},
	} {
		b.set(t, "")
		b.gate(c.gate)
		rep := b.set(t, testForbid)
		if rep["ok"] != true || rep["policyDigest"] != want || rep["warning"] != nil || !slices.Equal(b.restarts, []string{"agentboxd.service"}) || b.s.policy.Load().Digest() != want {
			t.Errorf("%s: reply %v, restarts %q", c.name, rep, b.restarts)
		}
		// the stand-in's own event may come only once rootd has given up on it
		ev := slices.DeleteFunc(b.log(), func(e string) bool { return strings.HasPrefix(e, "gate ") })
		if len(ev) < 3 || !strings.HasPrefix(ev[len(ev)-2], "restart agentboxd.service") || !strings.Contains(ev[len(ev)-1], `"type":"RESULT"`) {
			t.Errorf("%s: events %q", c.name, ev)
		}
	}
	b.s.cfg.Restart = func(string, bool) error { return errors.New("systemctl restart agentboxd.service: exit status 1") }
	b.set(t, "")
	if rep := b.set(t, testForbid); rep["ok"] != true || !strings.Contains(rep["warning"].(string), "its restart failed: systemctl restart agentboxd.service: exit status 1") {
		t.Fatalf("a failed restart: %v", rep)
	}
	// no agentboxd socket at all
	os.Remove(filepath.Join(svcDir, "svc-gate.sock"))
	b.s.cfg.Restart = func(unit string, _ bool) error { b.restarts = append(b.restarts, unit); return nil }
	b.set(t, "")
	if rep := b.set(t, testForbid); rep["ok"] != true || !slices.Equal(b.restarts, []string{"agentboxd.service"}) {
		t.Fatalf("no svc-gate.sock: %v, restarts %q", rep, b.restarts)
	}
}

// policy.check is read only: the set in force's digest, and custom.cedar's problems for the next start.
func TestPolicyCheck(t *testing.T) {
	b := newPolicyBox(t)
	def := b.s.policy.Load().Digest()
	check := func() map[string]any {
		var r map[string]any
		if err := json.Unmarshal(b.s.lineFrom(sockAdmin, peer{}, []byte(`{"op":"policy.check"}`)), &r); err != nil {
			t.Fatal(err)
		}
		return r
	}
	if r := check(); r["ok"] != true || r["policyDigest"] != def || len(r["errors"].([]any)) != 0 {
		t.Fatalf("no file: %v", r)
	}
	b.set(t, testForbid)
	want := b.s.policy.Load().Digest()
	if r := check(); r["ok"] != true || r["policyDigest"] != want || len(r["errors"].([]any)) != 0 {
		t.Fatalf("after policy.set: %v", r)
	}
	os.WriteFile(b.path, []byte(`@id("let") permit(principal, action, resource);`), 0o644) // by hand
	r := check()
	if errs := r["errors"].([]any); r["ok"] != false || r["policyDigest"] != want || len(errs) != 1 || errs[0] != "custom.cedar:1:1: a custom policy may only forbid" {
		t.Fatalf("a bad file: %v", r)
	}
	os.WriteFile(b.path, nil, 0o644)
	r = check()
	if errs := r["errors"].([]any); r["ok"] != false || r["policyDigest"] != want || len(errs) != 1 || !strings.Contains(errs[0].(string), "loads as policyDigest "+def+", not the set in force") {
		t.Fatalf("a file that loads as another set: %v", r)
	}
	b.s.readPolicy = func(string) ([]byte, error) { return nil, errors.New("custom.cedar: not owned by root") }
	if r := check(); r["ok"] != false || r["errors"].([]any)[0] != "custom.cedar: not owned by root" {
		t.Fatalf("a file ReadCustom refuses: %v", r)
	}
	if len(b.restarts) != 0 {
		t.Fatalf("policy.check restarted %q", b.restarts)
	}
}

// rootd's start loads custom.cedar and refuses, naming the fix, on any error: here a dir root doesn't own.
func TestStartPolicy(t *testing.T) {
	dir := t.TempDir()
	set, err := startPolicy(filepath.Join(dir, "none", "custom.cedar"))
	if err != nil || set.Digest() != mustLoad(t, "").Digest() {
		t.Fatalf("no file: %v, %v", set, err)
	}
	if os.Getuid() == 0 {
		return // as root every temp dir is root's
	}
	p := filepath.Join(dir, "custom.cedar")
	_, err = startPolicy(p)
	if !errors.Is(err, ErrRefused) || !strings.HasPrefix(err.Error(), "the Cedar policy set does not load, refusing to start (§5.2): "+dir+": not owned by root; fix or remove "+p+" as root; agentbox policy check --file "+p+" lists its problems") {
		t.Fatalf("a dir root doesn't own: %v", err)
	}
}

func opID(intent string) string {
	_, after, _ := strings.Cut(intent, `"opId":"`)
	id, _, _ := strings.Cut(after, `"`)
	return id
}

func itoa(n int) string { b, _ := json.Marshal(n); return string(b) }
