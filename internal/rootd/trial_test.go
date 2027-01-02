package rootd

import (
	"context"
	"encoding/json"
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"agentbox/internal/rootd/cas"
	"agentbox/internal/rootd/gens"
	"agentbox/internal/rootd/osplan"
)

// onTrial is what agentbox-release.sh writes in the first boot of an update's trial in gen-4.
const onTrial = "release=B\nfrom=A\ngen=gen-4\n"

// dataRelease makes text b's record of whose the data is.
func dataRelease(t *testing.T, b *osBox, text string) {
	t.Helper()
	must(t, os.MkdirAll(b.dir, 0o755))
	must(t, os.WriteFile(filepath.Join(b.dir, "data-release"), []byte(text), 0o644))
}

// trying has m run the first boot of an update's trial (#1167): gen-4 is for release B, and the box keeps gen-3 until kept.
func (m *osSim) trying(t *testing.T) (kept func()) {
	dataRelease(t, m.s.osb, onTrial)
	m.s.cfg.Version = "B"
	m.mu.Lock()
	m.gen, m.trial = "gen-4", &gens.Pending{Gen: "gen-4", Entry: gens.Entry("gen-4", genKernel), Release: "B", BootID: "boot-0"}
	m.mu.Unlock()
	return func() { m.mu.Lock(); m.committed, m.trial = m.trial.Entry, nil; m.mu.Unlock() }
}

// TestTrial: rootd takes an update's trial for one from the first look until the commit, with whichever kernel it runs, and
// no other boot (#1167). What it can't read counts as one, but on a box with no update it reads nothing but the record: a
// pending.json that is damaged closes no such box. Once there is no trial it reads nothing any more.
func TestTrial(t *testing.T) {
	no := errors.New("unreadable")
	for _, tc := range []struct {
		name   string
		record string // "" for none
		gen    string
		kernel string
		kept   string
		unread string
		want   bool
	}{
		{"a box from before the record", "", "gen-3", genKernel, "gen-3", "booted", false},
		{"no update", "release=B\n", "gen-3", genKernel, "gen-3", "booted", false},
		{"an OS change's trial", "release=B\n", "gen-4", genKernel, "gen-3", "", false},
		{"an update that waits for its restart", "release=A\n", "gen-3", genKernel, "gen-3", "", false},
		{"an update's trial", onTrial, "gen-4", genKernel, "gen-3", "", true},
		{"an update's trial with its other kernel", onTrial, "gen-4", "7.0.0-1-generic", "gen-3", "", true},
		{"its commit is under way", onTrial, "gen-4", genKernel, "gen-4", "", false},
		{"its commit was cut and its other kernel runs", onTrial, "gen-4", "7.0.0-1-generic", "gen-4", "", false},
		{"the older release's system", onTrial, "gen-3", genKernel, "gen-3", "", false},
		{"the record can't be read", onTrial, "gen-3", genKernel, "gen-3", "record", true},
		{"a boot that can't be told", onTrial, "gen-4", genKernel, "gen-3", "booted", true},
		{"what is kept can't be read", onTrial, "gen-4", genKernel, "gen-3", "committed", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := newOSSim(t)
			m.s.osb.pending = func() (*gens.Pending, error) { return nil, no } // it is never asked
			if tc.record != "" {
				dataRelease(t, m.s.osb, tc.record)
			}
			if tc.unread == "record" {
				must(t, os.Remove(filepath.Join(m.s.osb.dir, "data-release")))
				must(t, os.Mkdir(filepath.Join(m.s.osb.dir, "data-release"), 0o755))
			}
			booted = func() (string, string, error) {
				if tc.unread == "booted" {
					return "", "", no
				}
				return tc.gen, tc.kernel, nil
			}
			committedEntry = func() (string, error) {
				if tc.unread == "committed" {
					return "", no
				}
				return gens.Entry(tc.kept, genKernel), nil
			}
			for range 2 {
				if got := m.s.trial(); got != tc.want {
					t.Errorf("trial: %v", got)
				}
			}
			// the next look finds the other answer, and only a trial takes another look
			os.Remove(filepath.Join(m.s.osb.dir, "data-release"))
			booted = func() (string, string, error) { return "gen-4", genKernel, nil }
			committedEntry = func() (string, error) { return gens.Entry("gen-3", genKernel), nil }
			if !tc.want {
				dataRelease(t, m.s.osb, onTrial)
			}
			if m.s.trial() {
				t.Error("a trial, once there was none")
			}
		})
	}
}

// adminOps are the operations that rootd-admin.sock knows: each case of admin's switch, read from its source, and the streams.
func adminOps(t *testing.T) []string {
	t.Helper()
	named := map[string]string{"opShow": opShow}
	f, err := parser.ParseFile(token.NewFileSet(), "rootd.go", nil, 0)
	must(t, err)
	all := slices.Clone(streams)
	for _, d := range f.Decls {
		fn, ok := d.(*ast.FuncDecl)
		if !ok || fn.Recv == nil || fn.Name.Name != "admin" {
			continue
		}
		for _, c := range fn.Body.List[0].(*ast.SwitchStmt).Body.List {
			for _, e := range c.(*ast.CaseClause).List {
				op := ""
				switch e := e.(type) {
				case *ast.BasicLit:
					op, _ = strconv.Unquote(e.Value)
				case *ast.Ident:
					op = named[e.Name]
				}
				if op == "" {
					t.Fatalf("admin has a case that this test can't read: %v", e)
				}
				all = append(all, op)
			}
		}
	}
	if len(all) < 60 {
		t.Fatalf("admin's operations: %q", all)
	}
	return all
}

// TestTrialList: of what is taken in a trial only health's and the commit's own calls and a stop change anything, and those
// are taken; each other one reads, by its name (#1167).
func TestTrialList(t *testing.T) {
	changes := []string{"os.healthy", "os.settled", "quota.check", "maint.run", "task.stop"}
	for _, op := range changes {
		if !slices.Contains(inTrial[sockAdmin], op) {
			t.Errorf("%s isn't taken", op)
		}
	}
	reads := regexp.MustCompile(`^status$|\.(status|list|list_live|show|result|output|get|bound|who|check)$`)
	for sock, ops := range inTrial {
		for _, op := range ops {
			if !slices.Contains(changes, op) && !reads.MatchString(op) {
				t.Errorf("%s %s is taken, and its name isn't a read's", sock, op)
			}
		}
	}
}

// TestTrialRefuses: while an update is on trial rootd refuses every operation that isn't named in inTrial, so a new one too:
// on a fallback the older release gets its data back as it was, and what was done in between would be gone without a word
// (#1167). A refused one runs nothing. Once the update is kept each is taken again.
func TestTrialRefuses(t *testing.T) {
	m := newOSSim(t)
	kept := m.trying(t)
	gate := []string{"task.op", "task.start", "task.stop", "task.list_live", "task.probed", "budget.left", "onfailure.wait", "canary.hit"}
	socks := map[string][]string{sockAdmin: adminOps(t), sockGate: gate}
	for sock, ops := range socks {
		for _, op := range inTrial[sock] {
			if !slices.Contains(ops, op) {
				t.Errorf("%s has no operation %s", sock, op)
			}
		}
		for _, op := range ops {
			if slices.Contains(inTrial[sock], op) {
				if rep := m.s.closed(sock, request{Op: op}); rep != nil {
					t.Errorf("%s %s in a trial: %v", sock, op, rep)
				}
				continue
			}
			line, _ := json.Marshal(map[string]any{"op": op})
			var rep struct {
				OK            bool
				Reason, Error string
			}
			if b := m.s.lineFrom(sock, peer{uid: 0}, line); json.Unmarshal(b, &rep) != nil || rep.OK || rep.Reason != "trial" ||
				op != "task.op" && rep.Error != "agentbox B is on trial after the update, and takes nothing new until it is kept: try again in two minutes" {
				t.Errorf("%s %s in a trial: %s", sock, op, b)
			}
		}
	}
	// a task's op gets what a busy box says, and the agent isn't told why
	task := m.taskFor(t, "claude", 5)
	rep := m.s.closed(sockGate, request{Op: "task.op", Name: "os.pkg.install", Task: task, Agent: "claude", Args: json.RawMessage(`{"packages":["hello"]}`)})
	if d := denial(rep); d.Code != "BUSY" || d.What != "" || rep["reason"] != "trial" {
		t.Errorf("a task's op: %v", rep)
	}
	if b := m.s.lineFrom(sockApprove, peer{}, []byte(`{"id":"pnd_1"}`)); strings.TrimSpace(string(b)) != `{"ok":false,"reason":"refused"}` {
		t.Errorf("an approval: %s", b)
	}
	// the services of the box itself
	for sock, op := range map[string]string{sockSeal: "", "resolve-proxy": "resolve", "resolve-git": "push.report", "resolve-keys": "task.list_live"} {
		if rep := m.s.closed(sock, request{Op: op}); rep != nil {
			t.Errorf("%s in a trial: %v", sock, rep)
		}
	}
	if n := m.n(t, `SELECT count(*) FROM pending`); n != 0 || len(m.did()) != 0 || len(m.alerts) != 0 {
		t.Errorf("the refused operations left %d rows, alerts %q", n, m.alerts)
	}
	kept()
	for sock, ops := range socks {
		for _, op := range ops {
			if rep := m.s.closed(sock, request{Op: op}); rep != nil {
				t.Errorf("%s %s once the update is kept: %v", sock, op, rep)
			}
		}
	}
	if rep := m.s.closed(sockApprove, request{}); rep != nil {
		t.Errorf("an approval once the update is kept: %v", rep)
	}
}

// TestTrialStream: a connection that an operation would keep ends with the refusal, and nothing after it (#1167).
func TestTrialStream(t *testing.T) {
	m := newOSSim(t)
	kept := m.trying(t)
	m.s.cfg.AuditDir = t.TempDir()
	asIDs(t, map[string]uint32{"agentbox": uint32(os.Getuid())}, map[string]uint32{"agentbox-admin": uint32(os.Getgid())})
	ask := func(op string) string {
		cli, srv := pair(t)
		go m.s.serve(sockAdmin, srv)
		line, _ := json.Marshal(map[string]any{"op": op})
		cli.Write(append(line, '\n'))
		cli.CloseWrite()
		b, _ := io.ReadAll(cli)
		return string(b)
	}
	for _, op := range streams {
		if got := ask(op); !strings.Contains(got, `"reason":"trial"`) || strings.Count(got, "\n") != 1 {
			t.Errorf("%s: %q", op, got)
		}
	}
	kept()
	if got := ask("audit.export"); !strings.HasPrefix(got, `{"ok":true}`+"\n") {
		t.Errorf("audit.export once the update is kept: %q", got)
	}
}

// TestTrialWaits: what rootd does by itself, and what the older release could not take back, waits for the commit (#1167):
// approved rows, the content store, the package lists, and the nightly maintenance, whose unit still ends well.
func TestTrialWaits(t *testing.T) {
	m := newOSSim(t)
	id := m.askFor(t, "claude", "hello")
	moveTo(t, m.s.db, id, "approved")
	object := m.s.cas.Path(cas.File, strings.Repeat("a", 64)) // of a row that has ended
	must(t, os.MkdirAll(filepath.Dir(object), 0o755))
	must(t, os.WriteFile(object, []byte("x"), 0o444))
	_, err := m.s.db.Exec(`INSERT INTO cas VALUES('file', ?, 1, 0)`, filepath.Base(object))
	must(t, err)
	stale := filepath.Join(m.s.cas.Dir, ".stage", "x.p", "w")
	lists := filepath.Join(m.dir, "lists")
	for _, d := range []string{stale, filepath.Join(lists, ".new-1", "w"), filepath.Join(m.dir, "apt")} {
		must(t, os.MkdirAll(d, 0o755))
	}
	must(t, os.WriteFile(filepath.Join(m.dir, "apt", "apt.conf"), nil, 0o644))
	there := func(p string) bool { _, err := os.Lstat(p); return err == nil }
	state := func(id string) (st string) {
		must(t, m.s.db.QueryRow(`SELECT state FROM pending WHERE id=?`, id).Scan(&st))
		return st
	}
	units := m.count(osplan.ModeLists)
	kept := m.trying(t)

	poll, every, gitEvery := keptPoll, sweepEvery, gitPoll
	keptPoll, sweepEvery, gitPoll = time.Millisecond, 10*time.Millisecond, time.Millisecond
	t.Cleanup(func() { keptPoll, sweepEvery, gitPoll = poll, every, gitEvery })
	var looks, asked atomic.Int32
	boot, git := booted, m.gitFn
	booted = func() (string, string, error) { looks.Add(1); return boot() }
	m.gitFn = func(r map[string]any) (map[string]any, error) { asked.Add(1); return git(r) }
	gone, end := context.WithCancel(t.Context())
	end()
	m.s.sweepLoop(gone) // rootd stops while the update is on trial
	ctx, cancel := context.WithCancel(t.Context())
	swept := make(chan struct{})
	go func() { m.s.sweepLoop(ctx); close(swept) }()
	t.Cleanup(func() { cancel(); <-swept })
	if !eventually(func() bool { return looks.Load() > 20 }) {
		t.Fatal("the sweep doesn't look for the commit")
	}
	m.s.sweepCAS()
	m.s.collectCAS()
	if rep := m.s.maintRun(peer{uid: 0}); rep["ok"] != true || rep["lists"] != "none" || rep["os"] != "busy" {
		t.Errorf("maint.run in a trial: %v", rep)
	}
	if asked.Load() != 0 || state(id) != "approved" || !there(stale) || !there(object) || m.count(osplan.ModeLists) != units {
		t.Errorf("in a trial: git was asked %d times, the approved row is %s, staging dir %v, object %v, %d lists units", asked.Load(), state(id), there(stale),
			there(object), m.count(osplan.ModeLists)-units)
	}
	planner, record, dir := m.s.osp, SnapshotRecord, gens.StateDir
	t.Cleanup(func() { SnapshotRecord, gens.StateDir = record, dir })
	SnapshotRecord, gens.StateDir, m.s.cfg.AptDir = filepath.Join(lists, "current.json"), filepath.Join(m.dir, "state"), filepath.Join(m.dir, "apt")
	m.s.startPlanner()
	if !there(filepath.Join(lists, ".new-1")) {
		t.Error("the planner's start deleted package lists in a trial")
	}
	m.s.osp = planner

	kept()
	if !eventually(func() bool { return asked.Load() > 0 && state(id) != "approved" }) {
		t.Errorf("once the update is kept: git was asked %d times, the approved row is %s", asked.Load(), state(id))
	}
	cancel()
	<-swept
	m.s.collectCAS()
	if there(object) || !there(stale) {
		t.Errorf("once the update is kept, a collect: object %v, staging dir %v", there(object), there(stale))
	}
	m.s.sweepCAS()
	m.s.startPlanner()
	if there(filepath.Join(lists, ".new-1")) || there(filepath.Dir(stale)) {
		t.Errorf("once the update is kept: lists %v, staging dir %v", there(filepath.Join(lists, ".new-1")), there(filepath.Dir(stale)))
	}
}

// TestTrialImages: the task image and the bases' archives stay as the older release has them until the update is kept (#1167).
func TestTrialImages(t *testing.T) {
	r := newBenchRig(t)
	must(t, os.Remove(filepath.Join(r.box.rel, "SHA256SUMS"))) // the task image's loop ends there
	r.s.stopPulls = func() error { return nil }
	none := filepath.Join(r.box.dir, "none")
	r.s.cfg.BasesList, r.s.cfg.BasesDir, r.s.cfg.PullDir = none, none, none
	boot, committed := booted, committedEntry
	var looks, kept atomic.Int32 // kept: the committed generation
	kept.Store(3)
	booted = func() (string, string, error) { looks.Add(1); return "gen-4", genKernel, nil }
	committedEntry = func() (string, error) { return gens.Entry(gens.Gen(int(kept.Load())), genKernel), nil }
	t.Cleanup(func() { booted, committedEntry = boot, committed })
	short(t, &keptPoll, time.Millisecond)
	r.s.osb = &osBox{dir: t.TempDir()}
	dataRelease(t, r.s.osb, onTrial)
	ctx, cancel := context.WithCancel(t.Context())
	ended := make(chan struct{})
	go func() { r.s.imageLoops(ctx); close(ended) }()
	t.Cleanup(func() { cancel(); <-ended })
	stops := func() (n int) { r.box.set(func() { n = len(r.ctl) }); return n }
	if !eventually(func() bool { return looks.Load() > 20 }) || stops() != 0 {
		t.Errorf("in a trial: %d looks for the commit, systemctl %q", looks.Load(), r.ctl)
	}
	kept.Store(4)
	if !eventually(func() bool { return stops() > 0 }) {
		t.Error("once the update is kept no image is looked after")
	}
}

// TestTrialStatus: agentbox status and the login banner say that an update is on trial, and what waits for that (#1167).
func TestTrialStatus(t *testing.T) {
	m := newOSSim(t)
	saved := hostOS
	t.Cleanup(func() { hostOS = saved })
	hostOS = *m.s.osb
	kept := m.trying(t)
	said := func() (string, string) {
		s, _ := m.s.admin(request{Op: "status"}, peer{uid: 0})["os"].(map[string]any)
		w, _ := s["warning"].(string)
		return w, OSBanner(filepath.Join(m.dir, "rootd.db"))
	}
	const want = "agentbox B is on trial after the update, and takes nothing new until it is kept; edits in /etc and manual apt runs made now are lost if gen-4 falls back"
	if w, b := said(); w != want || !strings.Contains(b, "  "+want+"\n") {
		t.Errorf("in a trial: %q, banner %q", w, b)
	}
	kept()
	if w, b := said(); w != "" || b != "" {
		t.Errorf("once the update is kept: %q, banner %q", w, b)
	}
}
