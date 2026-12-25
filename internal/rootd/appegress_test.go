package rootd

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"agentbox/internal/apprun"
	"agentbox/internal/appspec"
	"agentbox/internal/fw"
	"agentbox/internal/rootd/accounts"
	"agentbox/internal/rootd/resolve"
)

// aList is the list of the rig's app a (egressApps), as the fake proxy prints it.
const aList = "[api.example.com:443 cdn.example.com:8443]"

// egressProxy gives g's rootd an egress dir in a temp dir and a proxy that answers {"ok":true}, or what the returned
// func sets. Each call to the proxy lands among f's calls with what is true at that moment: the app's row, its list and
// whether its egress dir is there as the proxy wants it.
func egressProxy(t *testing.T, g *gitRig, f *fakeRuntime) (answer func(func() (map[string]any, error))) {
	t.Helper()
	g.s.cfg.EgressDir = filepath.Join(g.dir, "egress")
	uid := lookupUID
	lookupUID = func(n string) (uint32, bool) {
		if n == "agentbox-proxy" {
			return 991, true
		}
		return uid(n)
	}
	t.Cleanup(func() { lookupUID = uid })
	var mu sync.Mutex
	say := func() (map[string]any, error) { return map[string]any{"ok": true}, nil }
	g.s.tasks.cfg.Svc = func(svc string, req map[string]any) (map[string]any, error) {
		b, _ := json.Marshal(req)
		m, _ := req["app"].(int)
		var state string
		g.s.db.QueryRow(`SELECT state FROM apps WHERE m=?`, m).Scan(&state)
		list := "unread"
		if l, err := resolve.LoadLists(g.s.cfg.EgressDir); err == nil {
			list = fmt.Sprint(l.App[m])
		}
		dir := dirAs(filepath.Join(g.s.appRun(), strconv.Itoa(m), "egress"), 991, 0o750|fs.ModeSetgid)
		f.call(fmt.Sprintf("%s %s row=%s list=%s dir=%v", svc, b, state, list, dir))
		mu.Lock()
		reply := say
		mu.Unlock()
		return reply()
	}
	return func(f func() (map[string]any, error)) { mu.Lock(); say = f; mu.Unlock() }
}

// registers and revokes are the fake proxy's lines of claude's app a's register and revoke, with the app's row, list
// and dir at that moment.
func registers(a accounts.App, row, list string) string {
	return fmt.Sprintf(`proxy {"app":%d,"call":"app.register","owner":"claude#1","uid":%d} row=%s list=%s dir=true`, a.M, a.UID(), row, list)
}

func revokes(a accounts.App, row string, dir bool) string {
	return fmt.Sprintf(`proxy {"app":%d,"call":"app.revoke"} row=%s list=[] dir=%v`, a.M, row, dir)
}

// proxyCalls are the calls to the proxy among calls.
func proxyCalls(calls []string) []string {
	return slices.DeleteFunc(slices.Clone(calls), func(c string) bool { return !strings.HasPrefix(c, "proxy ") })
}

// egressApps is a rig whose app a is deployed with a signed egress list, aList, beside a fake proxy (egressProxy).
func egressApps(t *testing.T, g *gitRig, f *fakeRuntime) (a accounts.App, answer func(func() (map[string]any, error))) {
	t.Helper()
	answer = egressProxy(t, g, f)
	g.s.applyOS = func() error { return nil }
	must(t, setEgress(g, "a", "api.example.com:443", "cdn.example.com:8443"))
	return deployed(t, g, "a"), answer
}

// setEgress records egress as the deployed manifest's of claude's app name.
func setEgress(g *gitRig, name string, egress ...string) error {
	b, _ := json.Marshal(append([]string{}, egress...))
	_, err := g.s.db.Exec(`UPDATE apps SET egress=? WHERE owner='claude' AND name=? AND state!='retired'`, string(b), name)
	return err
}

// liveApps is the apps of task.list_live on resolve-proxy.sock.
func liveApps(t *testing.T, s *server) string {
	t.Helper()
	rep := s.handle("resolve-proxy", peer{}, request{Op: "task.list_live"})
	b, _ := json.Marshal(rep["apps"])
	if rep["ok"] != true {
		t.Fatalf("task.list_live: %v", rep)
	}
	return string(b)
}

// #750: an app whose signed manifest lists hosts goes out through the proxy while it runs. Its start makes egress/ in
// its run dir and writes its list from its row, then registers it, all before its units start; from then on
// task.list_live names it, for a proxy that starts. Its stop takes the list away and revokes it while the row still
// says running and the pod still runs, and its run dir goes. An app with an empty list has no call, no dir and no list.
func TestAppEgress(t *testing.T) {
	g := newGitRig(t)
	f := withRuntime(t, g.s, g.dir)
	g.s.podman = imagePodman("/app/run")
	a, _ := egressApps(t, g, f)
	deployed(t, g, "claude") // app 2, whose manifest lists no host
	m := strconv.Itoa(a.M)
	f.take()
	index := func(calls []string, sub string) int {
		return slices.IndexFunc(calls, func(c string) bool { return strings.Contains(c, sub) })
	}
	if got := liveApps(t, g.s); got != "[]" {
		t.Errorf("before the start task.list_live has apps %s", got)
	}
	if rep := g.op("app.start", map[string]any{"app": "a"}); rep["ok"] != true {
		t.Fatalf("app.start: %v", rep)
	}
	got, want := f.take(), registers(a, "stopped", aList)
	if !slices.Equal(proxyCalls(got), []string{want}) || slices.Index(got, want) > index(got, " start "+a.User()+"-pod.service") {
		t.Errorf("the start's calls %q: want one %q before the units start", got, want)
	}
	if !slices.Contains(f.dirs, filepath.Join(g.dir, "run", m, "egress")+" agentbox-proxy "+strconv.Itoa(a.UID())) {
		t.Errorf("the run dirs %q", f.dirs)
	}
	if got, want := liveApps(t, g.s), `[{"app":`+m+`,"owner":"claude#1","uid":`+strconv.Itoa(a.UID())+`}]`; got != want {
		t.Errorf("task.list_live's apps %s, want %s", got, want)
	}
	for _, sock := range []string{"resolve-keys", "resolve-git", sockGate} {
		if rep := g.s.handle(sock, peer{}, request{Op: "task.list_live"}); rep["ok"] != true || rep["apps"] != nil {
			t.Errorf("task.list_live on %s: %v", sock, rep)
		}
	}
	// a start of the running app registers it again, and keeps the dir, which its shim has mounted
	dir := g.s.egressDir(a)
	was, _ := os.Stat(dir)
	if rep := g.op("app.start", map[string]any{"app": "a"}); rep["ok"] != true {
		t.Fatalf("a second app.start: %v", rep)
	}
	if now, err := os.Stat(dir); err != nil || !os.SameFile(was, now) || !slices.Equal(proxyCalls(f.take()), []string{registers(a, "running", aList)}) {
		t.Errorf("a second start: %v", err)
	}
	if rep := g.op("app.stop", map[string]any{"app": "a"}); rep["ok"] != true {
		t.Fatalf("app.stop: %v", rep)
	}
	got, want = f.take(), revokes(a, "running", true)
	if !slices.Equal(proxyCalls(got), []string{want}) || slices.Index(got, want) > index(got, " stop "+a.User()+"-pod.service") {
		t.Errorf("the stop's calls %q: want one %q before the units stop", got, want)
	}
	if _, err := os.Lstat(dir); !errors.Is(err, os.ErrNotExist) || liveApps(t, g.s) != "[]" {
		t.Errorf("after the stop: %v, list_live %s", err, liveApps(t, g.s))
	}
	// no egress in the manifest: nothing at all
	for _, op := range []string{"app.start", "app.stop"} {
		if rep := g.op(op, map[string]any{"app": "claude"}); rep["ok"] != true {
			t.Fatalf("%s: %v", op, rep)
		}
		if op == "app.start" {
			if es, _ := os.ReadDir(filepath.Join(g.dir, "run", "2")); len(es) != 1 {
				t.Errorf("an app with no egress has run dirs %v", es)
			}
		}
	}
	if fs, _ := os.ReadDir(g.s.cfg.EgressDir); len(proxyCalls(f.take())) != 0 || len(fs) != 0 {
		t.Errorf("an app with no egress: files %v", fs)
	}
}

// §5.3's order for a deploy with egress: P binds the hosts it adds and removes; the app's old list goes and the proxy
// revokes it before the old pod stops, while the row still has the old image; the new image's start writes the new list
// and registers it. A deploy whose record fails puts the old list back with the old image. One with an empty list ends
// the app's egress.
func TestAppEgressDeploy(t *testing.T) {
	g := newBuildRig(t)
	egressProxy(t, g.gitRig, g.rt)
	manifest := func(egress string) map[string]string {
		return map[string]string{appspec.ManifestFile: `{"v":1,"port":8000,"exposure":"none","egress":[` + egress + `]}`}
	}
	deploy := func(rel, egress string) (bound map[string]any, rep reply, calls []string) {
		t.Helper()
		g.context(t, rel, manifest(egress))
		g.rt.take()
		_, bound, rep = g.approved(t, "web", rel)
		return bound, rep, g.rt.take()
	}
	bound, rep, calls := deploy("v1", `"api.example.com:443"`)
	a, err := accounts.LookupApp(g.s.db, 1, "web")
	if err != nil || rep["ok"] != true || fmt.Sprint(bound["egressAdded"], bound["egressRemoved"]) != "[api.example.com:443] []" ||
		!slices.Equal(proxyCalls(calls), []string{registers(a, "stopped", "[api.example.com:443]")}) {
		t.Fatalf("the first deploy: %v %v, P %v, calls %q", rep, err, bound, calls)
	}

	var atStop []string
	g.rt.onStop = func() { atStop = append(atStop, g.appRow(t, "web")["egress"]) }
	bound, rep, calls = deploy("v2", `"cdn.example.com:8443"`)
	want := []string{revokes(a, "running", true), "stop", registers(a, "running", "[cdn.example.com:8443]"), "start"}
	order := func(calls []string) (out []string) {
		for _, c := range calls {
			for _, verb := range []string{"stop", "start"} {
				if strings.Contains(c, " "+verb+" "+a.User()+"-pod.service") {
					out = append(out, verb)
				}
			}
			if strings.HasPrefix(c, "proxy ") {
				out = append(out, c)
			}
		}
		return out
	}
	if rep["ok"] != true || fmt.Sprint(bound["egressAdded"], bound["egressRemoved"]) != "[cdn.example.com:8443] [api.example.com:443]" ||
		!slices.Equal(order(calls), want) || !slices.Equal(atStop, []string{`["api.example.com:443"]`}) {
		t.Errorf("a deploy that changes the list: %v, P %v, the row's list at the stop %q, calls\n got %q\nwant %q", rep, bound, atStop, order(calls), want)
	}
	g.rt.onStop = nil

	if _, err := g.s.db.Exec(`CREATE TRIGGER no_record BEFORE UPDATE OF ctx_digest ON apps BEGIN SELECT RAISE(ABORT, 'injected'); END`); err != nil {
		t.Fatal(err)
	}
	_, rep, calls = deploy("v3", `"new.example.com:443"`)
	if rep["reason"] != "EFFECT_FAILED" || !slices.Equal(order(calls), want) {
		t.Errorf("a deploy whose record fails: %v, calls\n got %q\nwant %q", rep, order(calls), want)
	}
	if _, err := g.s.db.Exec(`DROP TRIGGER no_record`); err != nil {
		t.Fatal(err)
	}

	if _, rep, calls = deploy("v4", ""); rep["ok"] != true || !slices.Equal(order(calls), []string{want[0], "stop", "start"}) ||
		resolve.HasAppList(g.s.cfg.EgressDir, a.M) || liveApps(t, g.s) != "[]" {
		t.Errorf("a deploy with an empty list: %v, calls %q", rep, order(calls))
	}
	if _, err := os.Lstat(g.s.egressDir(a)); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("its egress dir: %v", err)
	}
}

// A deploy can change an app's list and its exposure (#749) at once: the revoke comes before the old pod's stop, the serve
// write after it, and the register with the new list before the new pod's start. A serve write that fails puts the old
// list and its socket back before the old image runs again.
func TestAppEgressExposed(t *testing.T) {
	x := newServeRig(t) // a box with no tag: the write of a Service fails
	egressProxy(t, x.gitRig, x.rt)
	deploy := func(exposure, host string) (rep reply, order []string) {
		t.Helper()
		x.context(t, "x", map[string]string{appspec.ManifestFile: `{"v":1,"port":8000,"exposure":"` + exposure + `","egress":["` + host + `:443"]}`})
		x.rt.take()
		_, _, rep = x.approved(t, "web", "x")
		for _, c := range x.rt.take() {
			switch {
			case strings.HasPrefix(c, "proxy "):
				order = append(order, c)
			case strings.HasPrefix(c, "tailscale "):
				order = append(order, "serve")
			case strings.Contains(c, " stop app-"):
				order = append(order, "stop")
			case strings.Contains(c, " start app-"):
				order = append(order, "start")
			}
		}
		return rep, order
	}
	if rep, _ := deploy("none", "one.example.com"); rep["ok"] != true {
		t.Fatal(rep)
	}
	a, err := accounts.LookupApp(x.s.db, 1, "web")
	if err != nil {
		t.Fatal(err)
	}
	want := []string{revokes(a, "running", true), "stop", "serve", registers(a, "running", "[two.example.com:443]"), "start"}
	if rep, got := deploy("tailnet", "two.example.com"); rep["ok"] != true || !slices.Equal(got, want) {
		t.Errorf("a deploy that changes both: %v, calls\n got %q\nwant %q", rep, got, want)
	}
	if rep, got := deploy("service", "three.example.com"); rep["reason"] != "EFFECT_FAILED" || !slices.Equal(got, want) {
		t.Errorf("a deploy whose serve write fails: %v, calls\n got %q\nwant %q", rep, got, want)
	}
}

// A register that fails, for a proxy that refuses it, is not installed or gives no answer, doesn't fail the app: it runs
// and keeps its list, so the proxy's next start binds its socket. A list or a dir rootd can't make does fail the start.
func TestAppEgressRegisterFails(t *testing.T) {
	g := newGitRig(t)
	f := withRuntime(t, g.s, g.dir)
	g.s.podman = imagePodman("/app/run")
	a, answer := egressApps(t, g, f)
	wait := sessionSvcWait
	sessionSvcWait = 50 * time.Millisecond
	t.Cleanup(func() { sessionSvcWait = wait })
	hang := make(chan struct{})
	t.Cleanup(func() { close(hang) })
	for name, down := range map[string]func() (map[string]any, error){
		"refused":       func() (map[string]any, error) { return map[string]any{"ok": false, "error": "want a dir"}, nil },
		"not installed": func() (map[string]any, error) { return nil, ErrNoSvc },
		"no answer":     func() (map[string]any, error) { <-hang; return nil, errors.New("late") },
	} {
		answer(down)
		rep := g.op("app.start", map[string]any{"app": "a"})
		cur, _ := accounts.LookupApp(g.s.db, 1, "a")
		if rep["ok"] != true || cur.State != "running" || !strings.Contains(liveApps(t, g.s), `"app":`+strconv.Itoa(a.M)) {
			t.Errorf("%s: %v, row %s, list_live %s", name, rep, cur.State, liveApps(t, g.s))
		}
		answer(func() (map[string]any, error) { return map[string]any{"ok": true}, nil })
		if rep := g.op("app.stop", map[string]any{"app": "a"}); rep["ok"] != true {
			t.Fatal(rep)
		}
	}
	must(t, os.RemoveAll(g.s.cfg.EgressDir))
	must(t, os.WriteFile(g.s.cfg.EgressDir, nil, 0o600)) // no dir to write the list in
	d := denialOf(t, "app.start", map[string]any{"app": "a"}, g.op("app.start", map[string]any{"app": "a"}))
	if cur, _ := accounts.LookupApp(g.s.db, 1, "a"); d.Code != "EFFECT_FAILED" || cur.State != "failed" {
		t.Errorf("a start with no list written: %s, row %s", d.JSON(), cur.State)
	}
}

// An app that fails is revoked before its row moves: at its start, when its units don't come up, and later, when its
// watch sees a container end.
func TestAppEgressFailure(t *testing.T) {
	g := newGitRig(t)
	f := withRuntime(t, g.s, g.dir)
	g.s.podman = imagePodman("/app/run")
	g.s.noAppWatch = false
	a, _ := egressApps(t, g, f)
	f.fail[apprun.AppUnit(a)] = apprun.ExitBoundary
	f.take()
	d := denialOf(t, "app.start", map[string]any{"app": "a"}, g.op("app.start", map[string]any{"app": "a"}))
	if got := f.take(); d.Code != "EFFECT_FAILED" || !slices.Contains(got, revokes(a, "stopped", true)) || resolve.HasAppList(g.s.cfg.EgressDir, a.M) {
		t.Errorf("a start that fails: %s, calls %q", d.JSON(), got)
	}
	delete(f.fail, apprun.AppUnit(a))
	if rep := g.op("app.start", map[string]any{"app": "a"}); rep["ok"] != true {
		t.Fatal(rep)
	}
	f.take()
	f.setLive(a, apprun.ShimUnit(a), false)
	waitFor(t, func() bool { cur, _ := accounts.LookupApp(g.s.db, 1, "a"); return cur.State == "failed" })
	var got []string
	waitFor(t, func() bool { got = append(got, f.take()...); return slices.Contains(got, revokes(a, "running", true)) })
	if resolve.HasAppList(g.s.cfg.EgressDir, a.M) {
		t.Error("a failed app keeps its list")
	}
}

// rootd's start settles the lists before READY=1, with no call to the proxy: a running app's dir and list are there for
// a proxy that starts after it, and any other app's list goes, even of one whose pod still runs. After READY=1 appsUp
// registers the running app and revokes the one it stops.
func TestAppEgressReconcile(t *testing.T) {
	g := newGitRig(t)
	f := withRuntime(t, g.s, g.dir)
	g.s.podman = imagePodman("/app/run")
	a, _ := egressApps(t, g, f)
	if rep := g.op("app.start", map[string]any{"app": "a"}); rep["ok"] != true { // keeps the image's command
		t.Fatal(rep)
	}
	must(t, os.RemoveAll(filepath.Join(g.dir, "run", strconv.Itoa(a.M)))) // a boot: /run is empty
	must(t, setEgress(g, "claude", "other.example.com:443"))
	b := deployed(t, g, "claude")
	dir := g.s.egressDir(a)
	for _, state := range []string{"stopped", "failed", "retired"} {
		must(t, resolve.WriteAppList(g.s.cfg.EgressDir, b.M, b.Egress))
		if _, err := g.s.db.Exec(`UPDATE apps SET state=? WHERE m=?`, state, b.M); err != nil {
			t.Fatal(err)
		}
		f.setLive(b, apprun.AppUnit(b), state == "stopped")
		f.take()
		g.s.reconcileApps()
		if got := f.take(); len(got) != 0 || resolve.HasAppList(g.s.cfg.EgressDir, b.M) || !resolve.HasAppList(g.s.cfg.EgressDir, a.M) || !dirAs(dir, 991, 0o750|fs.ModeSetgid) {
			t.Errorf("beside a %s app: calls %q", state, got)
		}
		if state != "stopped" {
			continue
		}
		g.s.appsUp()
		got := f.take()
		for _, want := range []string{registers(a, "running", aList), revokes(b, "stopped", false)} {
			if !slices.Contains(got, want) {
				t.Errorf("appsUp's calls %q lack %q", got, want)
			}
		}
	}
}

// agent.remove revokes the egress of the agent's apps, and of no other agent's, before its transaction retires them, and
// a removal that fails puts back that of the ones that run. A start under way at the removal, which turned it on again,
// has it off at its end, and task.list_live doesn't name the app even before that.
func TestAppEgressRemoved(t *testing.T) {
	g, _ := agentRig(t)
	f := withRuntime(t, g.s, g.dir)
	g.s.podman = imagePodman("/app/run")
	g.s.noAppWatch = false
	a, _ := egressApps(t, g, f)
	if rep := g.op("app.start", map[string]any{"app": "a"}); rep["ok"] != true {
		t.Fatal(rep)
	}
	must(t, setEgress(g, "claude", "other.example.com:443"))
	b := deployed(t, g, "claude")
	c := otherApp(t, g, "codex", "web")
	if _, err := g.s.db.Exec(`UPDATE apps SET state='failed' WHERE m=?`, b.M); err != nil {
		t.Fatal(err)
	}
	must(t, os.MkdirAll(filepath.Dir(g.s.egressDir(b)), 0o755)) // left by a stop that failed
	if _, err := g.s.db.Exec(`UPDATE apps SET state='running', egress='["other.example.com:443"]' WHERE m=?`, c.M); err != nil {
		t.Fatal(err)
	}
	must(t, resolve.WriteAppList(g.s.cfg.EgressDir, c.M, []string{"other.example.com:443"}))
	f.take()
	revoke := revokes(a, "running", true)
	if _, err := g.s.db.Exec(`CREATE TRIGGER no_retire BEFORE UPDATE ON apps WHEN NEW.state='retired' BEGIN SELECT RAISE(ABORT, 'injected'); END`); err != nil {
		t.Fatal(err)
	}
	if rep := agentCall(g.s, "agent.remove", "claude"); rep["ok"] == true {
		t.Fatal("the injected failure did not fail the removal")
	}
	if got := f.take(); !slices.Equal(got, []string{revoke, revokes(b, "failed", false), registers(a, "running", aList)}) || !resolve.HasAppList(g.s.cfg.EgressDir, a.M) {
		t.Errorf("a removal that fails: %q", got)
	}
	if _, err := g.s.db.Exec(`DROP TRIGGER no_retire`); err != nil {
		t.Fatal(err)
	}
	if rep := agentCall(g.s, "agent.remove", "claude"); rep["ok"] != true {
		t.Fatalf("agent.remove: %v", rep)
	}
	if got := f.take(); !slices.Contains(got, revoke) || resolve.HasAppList(g.s.cfg.EgressDir, a.M) {
		t.Errorf("a removal: %q", got)
	}
	if !resolve.HasAppList(g.s.cfg.EgressDir, c.M) {
		t.Error("a removal took the egress of another agent's app")
	}
	must(t, resolve.WriteAppList(g.s.cfg.EgressDir, a.M, a.Egress)) // a start under way wrote it after the removal's revoke
	if got, want := liveApps(t, g.s), fmt.Sprintf(`[{"app":%d,"owner":"codex#%d","uid":%d}]`, c.M, c.OwnerN, c.UID()); got != want {
		t.Errorf("task.list_live's apps %s, want codex's alone, %s", got, want)
	}
	f.setLive(a, apprun.AppUnit(a), false) // and its pod ended with the account
	var got []string
	waitFor(t, func() bool { got = append(got, f.take()...); return slices.Contains(got, revokes(a, "retired", false)) }) // its run dirs went with the removal (#752)
	if resolve.HasAppList(g.s.cfg.EgressDir, a.M) {
		t.Error("a removed app whose pod ended keeps its list")
	}
	must(t, resolve.WriteAppList(g.s.cfg.EgressDir, a.M, a.Egress))
	if err := g.s.appFailure(a, errors.New("no user"), g.s.appStruct(a)); err == nil || resolve.HasAppList(g.s.cfg.EgressDir, a.M) {
		t.Errorf("a start whose app was removed: %v, its list there: %v", err, resolve.HasAppList(g.s.cfg.EgressDir, a.M))
	}
}

// noName is resolved on a box where no name exists.
type noName struct{}

func (noName) ResolveHostname(context.Context, string) ([]netip.Addr, error) {
	return nil, &resolve.Refused{Reason: resolve.NoSuchName}
}

// resolve-proxy.sock resolves for an app by its number, against its own list. No other broker names an app, and a
// request names a task or an app, never both.
func TestResolveForApp(t *testing.T) {
	g := newGitRig(t)
	g.s.cfg.EgressDir = filepath.Join(g.dir, "egress")
	must(t, resolve.WriteAppList(g.s.cfg.EgressDir, 7, []string{"api.example.com:443"}))
	g.s.svc = &resolve.Service{DB: g.s.db, Dir: g.s.cfg.EgressDir, Now: time.Now, Clock: fw.Clock, Resolver: noName{}, TaskAgents: g.s.tasks.agentsOf}
	for _, c := range []struct {
		sock, want string
		r          request
	}{
		{"resolve-proxy", resolve.NotAllowlisted, request{App: 7, Host: "other.example.com", Port: 443}},
		{"resolve-proxy", resolve.NotAllowlisted, request{App: 8, Host: "api.example.com", Port: 443}},
		{"resolve-proxy", resolve.NotAllowlisted, request{Host: "api.example.com", Port: 443}},
		{"resolve-proxy", resolve.NoSuchName, request{App: 7, Host: "api.example.com", Port: 443}}, // past the list: resolved has no such name
		{"resolve-proxy", "bad_request", request{App: 7, Task: "T1", Host: "api.example.com", Port: 443}},
		{"resolve-keys", "bad_request", request{App: 7, Host: "api.example.com", Port: 443}},
		{"resolve-git", "bad_request", request{App: 7, Host: "api.example.com", Port: 443}},
	} {
		c.r.Op = "resolve"
		if rep := g.s.handle(c.sock, peer{}, c.r); rep["ok"] != false || rep["reason"] != c.want {
			t.Errorf("%s %+v: %v, want %s", c.sock, c.r, rep, c.want)
		}
	}
}
