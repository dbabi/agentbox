package rootd

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"agentbox/internal/apprun"
	"agentbox/internal/fw"
	"agentbox/internal/ops"
	"agentbox/internal/rootd/accounts"
)

// fakeRuntime is a test server's app runtime: temp dirs for the Quadlet dirs, run dirs and cgroups, and a systemctl
// that records each call and makes or empties each app unit's cgroup as a start and a stop would. fail names a unit
// whose start fails, with the ExecMainStatus its show then reports. manager is each user@'s ActiveState and Result, as
// the watch asks for them, and looks counts the times it did. onStop runs at each stop of a pod.
type fakeRuntime struct {
	t       *testing.T
	s       *server
	mu      sync.Mutex
	calls   []string
	fail    map[string]int64
	dirs    []string // the dirs MakeDir made, with owner and gid
	manager [2]string
	looks   int
	onStop  func()
}

func withRuntime(t *testing.T, s *server, dir string) *fakeRuntime {
	t.Helper()
	f := &fakeRuntime{t: t, s: s, fail: map[string]int64{}, manager: [2]string{"active", "success"}}
	for _, d := range []string{"units", "run", "cgroup"} {
		must(t, os.MkdirAll(filepath.Join(dir, d), 0o755))
	}
	s.cfg.AppUnits, s.cfg.AppRun, s.cfg.Tasks.Cgroup = filepath.Join(dir, "units"), filepath.Join(dir, "run"), filepath.Join(dir, "cgroup")
	if s.cfg.AppImages == "" {
		s.cfg.AppImages = filepath.Join(dir, "images")
	}
	if s.cfg.Systemctl == nil {
		s.cfg.Systemctl = f.systemctl
	}
	s.admins = func() ([]int, error) { return []int{1000}, nil }
	s.refillPorts = func() error { f.call("refill"); return nil }
	s.noAppWatch = true
	if s.tasks != nil {
		s.tasks.cfg.MakeDir = func(p, owner string, gid uint32) error {
			f.mu.Lock()
			f.dirs = append(f.dirs, fmt.Sprintf("%s %s %d", p, owner, gid))
			f.mu.Unlock()
			if err := os.Mkdir(p, 0o700); err != nil {
				return err
			}
			if os.Geteuid() == 0 { // dirAs then reads the owner too
				uid, _ := lookupUID(owner)
				if m, ok := strings.CutPrefix(owner, "app-"); ok {
					n, _ := strconv.Atoi(m)
					uid = uint32(accounts.App{M: n}.UID())
				}
				if err := os.Chown(p, int(uid), int(gid)); err != nil {
					return err
				}
			}
			return os.Chmod(p, 0o750|os.ModeSetgid)
		}
	}
	gid := lookupGID
	lookupGID = func(name string) (uint32, bool) {
		if name == "agentbox-ingress" {
			return 4242, true
		}
		return gid(name)
	}
	t.Cleanup(func() { lookupGID = gid })
	// no app's watch outlives the test, or it would write into the temp dir while that is removed: one that handles a
	// failure has the app's lock and ends first, and any other finds a later start and does nothing
	t.Cleanup(func() {
		apps, err := accounts.ListApps(s.db)
		if err != nil {
			t.Error(err)
		}
		for _, a := range apps {
			unlock := s.appLocks.lockWithin(appLockKey(a.Owner, a.Name), 10*time.Second)
			if unlock == nil {
				t.Errorf("the test left %s's lock held", a.User())
				continue
			}
			s.appGen(a.M, true)
			unlock()
		}
	})
	return f
}

func (f *fakeRuntime) call(c string) {
	f.mu.Lock()
	f.calls = append(f.calls, c)
	f.mu.Unlock()
}

// setManager sets each user@'s ActiveState and Result from here on.
func (f *fakeRuntime) setManager(state, result string) {
	f.mu.Lock()
	f.manager, f.looks = [2]string{state, result}, 0
	f.mu.Unlock()
}

// looked: the watch has looked at a user manager since setManager.
func (f *fakeRuntime) looked() bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.looks > 0
}

// callsNow are the calls so far, and none after.
func (f *fakeRuntime) take() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	c := f.calls
	f.calls = nil
	return c
}

// setLive writes app a's unit's cgroup.events as systemd would: populated 1 while it runs.
func (f *fakeRuntime) setLive(a accounts.App, unit string, live bool) {
	cg := f.s.unitCgroup(a, unit)
	must(f.t, os.MkdirAll(cg, 0o755))
	must(f.t, os.WriteFile(filepath.Join(cg, "cgroup.events"), []byte(fmt.Sprintf("populated %d\nfrozen 0\n", map[bool]int{true: 1}[live])), 0o644))
}

func (f *fakeRuntime) systemctl(args ...string) ([]byte, error) {
	if u := args[len(args)-1]; args[0] == "show" && strings.HasPrefix(u, "user@") { // the watch's look at the manager
		f.mu.Lock()
		defer f.mu.Unlock()
		f.looks++
		return fmt.Appendf(nil, "Id=%s\nActiveState=%s\nResult=%s\n", u, f.manager[0], f.manager[1]), nil
	}
	f.call(strings.Join(args, " "))
	if len(args) < 4 || args[0] != "--user" {
		return nil, nil
	}
	m, _ := strconv.Atoi(strings.TrimSuffix(strings.TrimPrefix(args[2], "app-"), "@"))
	a := accounts.App{M: m}
	switch args[3] {
	case "start":
		for _, u := range args[4:] {
			if st, ok := f.fail[u]; ok {
				return nil, fmt.Errorf("systemctl start %s: exit %d", u, st)
			}
			f.setLive(a, u, true)
		}
	case "stop":
		for _, u := range args[4:] {
			f.setLive(a, u, false)
		}
		if f.onStop != nil {
			f.onStop()
		}
	case "show":
		var b strings.Builder
		for _, u := range args[len(args)-2:] {
			st, failed := f.fail[u]
			state, result, code := "inactive", "success", 0
			if failed {
				state, result, code = "failed", "exit-code", 1
			}
			fmt.Fprintf(&b, "Id=%s\nActiveState=%s\nResult=%s\nExecMainCode=%d\nExecMainStatus=%d\nNRestarts=0\nActiveEnterTimestamp=\nInactiveEnterTimestamp=\n\n",
				u, state, result, code, st)
		}
		return []byte(b.String()), nil
	}
	return nil, nil
}

// imagePodman is podman as an app for image inspect: the image's config, with its command.
func imagePodman(cmd ...string) podmanRun {
	return func(_ context.Context, _ accounts.App, _ string, out io.Writer, args ...string) error {
		if len(args) < 2 || args[0] != "image" || args[1] != "inspect" {
			return fmt.Errorf("podman %v: not faked", args)
		}
		q := make([]string, len(cmd))
		for i, c := range cmd {
			q[i] = strconv.Quote(c)
		}
		_, err := fmt.Fprintf(out, `{"Entrypoint":null,"Cmd":[%s],"Env":["PATH=/usr/bin"]}`, strings.Join(q, ","))
		return err
	}
}

// deployed gives claude's app name an image and a port, as a deploy records them.
func deployed(t *testing.T, g *gitRig, name string) accounts.App {
	t.Helper()
	if _, err := g.s.db.Exec(`UPDATE apps SET image_digest=?, port=8000, deployed_at=1 WHERE owner='claude' AND name=?`, strings.Repeat("ab", 32), name); err != nil {
		t.Fatal(err)
	}
	a, err := accounts.LookupApp(g.s.db, 1, name)
	if err != nil {
		t.Fatal(err)
	}
	if g.s.cfg.AppImages != "" { // the app's image store, as its account step makes it
		must(t, os.MkdirAll(g.s.appImages(a), 0o711))
	}
	return a
}

// app.start, app.stop and app.restart (§5.3): Safe and unsigned on the caller's own app, clean or tainted, each with
// its INTENT and RESULT. A start runs agentbox-accounts.service, then the port tuples into rows and nft, then the
// app's user manager, its three Quadlet files with [Install], its run dirs and log, a reload and its three units, and
// only then says running. A stop takes [Install] away first, stops the units and the ingress service, and removes the
// run dirs once the cgroups are empty. app.status reads the live state.
func TestAppRun(t *testing.T) {
	old := syscall.Umask(0o077) // rootd's unit's UMask: the app's generator reads its Quadlet dir as the app
	t.Cleanup(func() { syscall.Umask(old) })
	g := newGitRig(t)
	f := withRuntime(t, g.s, g.dir)
	g.s.podman = imagePodman("/app/run", "--port", "8000")
	var osRuns int
	g.s.applyOS = func() error { osRuns++; f.call("accounts"); return nil }
	a := deployed(t, g, "a")
	u := a.User()
	f.take()

	rep := g.op("app.start", map[string]any{"app": "a"})
	if rep["ok"] != true {
		t.Fatalf("app.start: %v", rep)
	}
	// the ingress instance stops before the units start: one a connection started while the app was down has no in/.
	// systemd's count of the units' starts goes back to 0 first, so no number of starts in a row meets its limit
	units := u + "-pod.service " + u + "-app.service " + u + "-shim.service"
	want := []string{"accounts", "refill", "start user@" + strconv.Itoa(a.UID()) + ".service", "stop agentbox-ingress@" + strconv.Itoa(a.M) + ".service",
		"--user -M " + u + "@ daemon-reload", "--user -M " + u + "@ reset-failed " + units, "--user -M " + u + "@ start " + units}
	if got := f.take(); !slices.Equal(got, want) {
		t.Errorf("the start's calls:\n got %q\nwant %q", got, want)
	}
	cur, _ := accounts.LookupApp(g.s.db, 1, "a")
	if cur.State != "running" || g.s.appState(cur) != "running" {
		t.Errorf("after the start: row %s, state %s", cur.State, g.s.appState(cur))
	}
	pod, err := os.ReadFile(filepath.Join(g.s.appUnits(a), u+".pod"))
	if err != nil || !strings.Contains(string(pod), "[Install]\nWantedBy=default.target\n") {
		t.Errorf("the pod file: %s %v", pod, err)
	}
	for _, name := range []string{"", u + ".pod", u + "-app.container", u + "-shim.container"} {
		want := fs.FileMode(0o644)
		if name == "" {
			want = fs.ModeDir | 0o755
		}
		if fi, err := os.Stat(filepath.Join(g.s.appUnits(a), name)); err != nil || fi.Mode() != want {
			t.Errorf("Quadlet %q: %v %v, want %v", name, fi.Mode(), err, want)
		}
	}
	argv, _ := apprun.Argv(nil, []string{"/app/run", "--port", "8000"})
	if b, err := os.ReadFile(filepath.Join(g.s.appUnits(a), u+"-app.container")); err != nil || !strings.Contains(string(b), "\nExec=app-exec "+argv+"\n") {
		t.Errorf("the app container: %s %v", b, err)
	}
	for _, p := range []string{"run/" + strconv.Itoa(a.M), "run/" + strconv.Itoa(a.M) + "/in", "images/" + u + "/logs/app.log", "images/" + u + "/exec.json"} {
		if _, err := os.Lstat(filepath.Join(g.dir, p)); err != nil {
			t.Errorf("%s: %v", p, err)
		}
	}
	if !slices.Equal(f.dirs, []string{filepath.Join(g.dir, "run", strconv.Itoa(a.M), "in") + " " + u + " 4242"}) {
		t.Errorf("in/: %q", f.dirs)
	}
	var tuples []string
	rows, _ := g.s.db.Query(`SELECT element FROM set_elements WHERE set_name='port_allow' ORDER BY element`)
	for rows.Next() {
		var e string
		rows.Scan(&e)
		tuples = append(tuples, e)
	}
	rows.Close()
	if p := strconv.Itoa(a.IngressPort()); !slices.Contains(tuples, "0 . "+p) || !slices.Contains(tuples, "1000 . "+p) {
		t.Errorf("port_allow: %q", tuples)
	}
	if n := strings.Count(g.chain(), `"name":"app.start"`); n != 1 || !strings.Contains(g.chain(), `"status":"executed"`) {
		t.Errorf("app.start's INTENT and RESULT: %d INTENTs\n%s", n, g.chain())
	}
	st := g.op("app.status", map[string]any{"app": "a"})
	if res, _ := st["result"].(map[string]any); res["state"] != "running" {
		t.Errorf("app.status: %v", st)
	}

	// a stop: the row first, then the pod file without [Install], the units, the ingress service, and the run dir
	if rep := g.op("app.stop", map[string]any{"app": "a"}); rep["ok"] != true {
		t.Fatalf("app.stop: %v", rep)
	}
	want = []string{"--user -M " + u + "@ daemon-reload", "--user -M " + u + "@ stop " + units,
		"stop agentbox-ingress@" + strconv.Itoa(a.M) + ".service"}
	if got := f.take(); !slices.Equal(got, want) {
		t.Errorf("the stop's calls:\n got %q\nwant %q", got, want)
	}
	cur, _ = accounts.LookupApp(g.s.db, 1, "a")
	pod, _ = os.ReadFile(filepath.Join(g.s.appUnits(a), u+".pod"))
	if _, err := os.Lstat(filepath.Join(g.dir, "run", strconv.Itoa(a.M))); cur.State != "stopped" || strings.Contains(string(pod), "[Install]") || !errors.Is(err, os.ErrNotExist) {
		t.Errorf("after the stop: row %s, pod %s, run dir %v", cur.State, pod, err)
	}

	// a tainted task's restart runs unsigned too: a stop, then a start
	g.taintTask(t, g.task)
	if rep := g.op("app.restart", map[string]any{"app": "a"}); rep["ok"] != true {
		t.Fatalf("a tainted app.restart: %v", rep)
	}
	if got := f.take(); len(got) != 10 || !strings.Contains(got[1], " stop ") || !strings.Contains(got[9], " start "+u+"-pod.service") {
		t.Errorf("the restart's calls: %q", got)
	}
	if cur, _ = accounts.LookupApp(g.s.db, 1, "a"); cur.State != "running" || osRuns != 2 {
		t.Errorf("after the restart: %s, agentbox-accounts.service ran %d times", cur.State, osRuns)
	}
}

// A start runs the pause check before its podman calls (§4.2), as a build does: a stale pause.pid of the app is
// removed and audited as PAUSE_PID_STALE naming app-<M>, one podman call makes a new pause process, and the start goes
// on; a check that can't read the file fails the start before any podman call or unit start, as the app's failure. A
// podman whose state is of containers that died with the user manager fails that call: its runtime dirs go while the
// user manager is stopped, and the start goes on. While the app's pod runs, they stay.
func TestAppStartPause(t *testing.T) {
	g := newGitRig(t)
	f := withRuntime(t, g.s, g.dir)
	var steps []string
	var stuck bool
	run := userRun
	userRun = filepath.Join(g.dir, "user")
	t.Cleanup(func() { userRun = run })
	g.s.podman = func(ctx context.Context, a accounts.App, unit string, out io.Writer, args ...string) error {
		steps = append(steps, "podman "+args[0])
		if _, err := os.Lstat(filepath.Join(userRun, strconv.Itoa(a.UID()), "libpod")); stuck && err == nil {
			return errors.New("invalid internal status: could not find any running process")
		}
		if args[0] == "ps" {
			return nil
		}
		return imagePodman("/app/run")(ctx, a, unit, out, args...)
	}
	g.s.applyOS = func() error { return nil }
	a := deployed(t, g, "a")
	why, perr := "dead", error(nil)
	g.s.tasks.cfg.Pause = func(p Account) (string, error) {
		steps = append(steps, "pause "+p.Name)
		if p.UID != uint32(a.UID()) || p.SubID != uint32(a.SubID()) {
			t.Errorf("the check's account: %+v", p)
		}
		return why, perr
	}
	if rep := g.op("app.start", map[string]any{"app": "a"}); rep["ok"] != true {
		t.Fatalf("app.start: %v", rep)
	}
	if want := []string{"pause " + a.User(), "podman ps", "podman image"}; !slices.Equal(steps, want) {
		t.Errorf("the start's steps %q, want %q", steps, want)
	}
	if !eventually(func() bool {
		return strings.Contains(g.chain(), `"type":"PAUSE_PID_STALE"`) && strings.Contains(g.chain(), `"app":"`+a.User()+`","reason":"dead"`)
	}) {
		t.Errorf("no PAUSE_PID_STALE naming %s:\n%s", a.User(), g.chain())
	}
	if rep := g.op("app.stop", map[string]any{"app": "a"}); rep["ok"] != true {
		t.Fatal(rep)
	}
	steps, why, perr = nil, "", errors.New("pause.pid: EMFILE")
	f.take()
	d := denialOf(t, "app.start", map[string]any{"app": "a"}, g.op("app.start", map[string]any{"app": "a"}))
	cur, _ := accounts.LookupApp(g.s.db, 1, "a")
	if d.Code != "EFFECT_FAILED" || cur.State != "failed" || !slices.Equal(steps, []string{"pause " + a.User()}) ||
		slices.ContainsFunc(f.take(), func(c string) bool { return strings.Contains(c, " start "+a.User()+"-pod.service") }) {
		t.Errorf("a check that fails: %s, row %s, steps %q", d.JSON(), cur.State, steps)
	}
	// a running app's start that fails so leaves it running
	perr = nil
	if rep := g.op("app.start", map[string]any{"app": "a"}); rep["ok"] != true {
		t.Fatal(rep)
	}
	perr = errors.New("pause.pid: EMFILE")
	d = denialOf(t, "app.start", map[string]any{"app": "a"}, g.op("app.start", map[string]any{"app": "a"}))
	if cur, _ = accounts.LookupApp(g.s.db, 1, "a"); d.Code != "EFFECT_FAILED" || cur.State != "running" || !g.s.appLive(a) || strings.Count(g.chain(), `"reason":"app_failed"`) != 1 {
		t.Errorf("a running app's: %s, row %s, live %v", d.JSON(), cur.State, g.s.appLive(a))
	}
	// podman's state of containers that died with the user manager
	mk := func() {
		for _, d := range []string{"libpod/tmp", "containers", "crun", "systemd"} {
			must(t, os.MkdirAll(filepath.Join(userRun, strconv.Itoa(a.UID()), d), 0o700))
		}
	}
	left := func() string {
		es, _ := os.ReadDir(filepath.Join(userRun, strconv.Itoa(a.UID())))
		var out []string
		for _, e := range es {
			out = append(out, e.Name())
		}
		return strings.Join(out, " ")
	}
	mk()
	perr, why, stuck, steps = nil, PauseAbsent, true, nil
	d = denialOf(t, "app.start", map[string]any{"app": "a"}, g.op("app.start", map[string]any{"app": "a"}))
	if d.Code != "EFFECT_FAILED" || left() != "containers crun libpod systemd" || !g.s.appLive(a) {
		t.Errorf("while its pod runs: %s, left %q", d.JSON(), left())
	}
	f.setLive(a, apprun.AppUnit(a), false)
	f.setLive(a, apprun.ShimUnit(a), false)
	steps = nil
	f.take()
	u := "user@" + strconv.Itoa(a.UID()) + ".service"
	g.s.cfg.Systemctl = func(args ...string) ([]byte, error) {
		if slices.Equal(args, []string{"stop", u}) && g.s.agentMu.TryLock() { // an account step's enable-linger would start it again
			g.s.agentMu.Unlock()
			t.Error("the user manager stops without agentMu held")
		}
		return f.systemctl(args...)
	}
	if rep := g.op("app.start", map[string]any{"app": "a"}); rep["ok"] != true || left() != "systemd" {
		t.Errorf("a stuck podman: %v, left %q", rep, left())
	}
	if got, want := f.take()[:5], []string{"refill", "start " + u, "stop " + u, "start " + u, "stop agentbox-ingress@1.service"}; !slices.Equal(got, want) ||
		!slices.Equal(steps, []string{"pause " + a.User(), "podman ps", "podman ps", "podman image"}) {
		t.Errorf("its calls %q, steps %q", got, steps)
	}
	// a failure that stays, once: podman's first words come back (#851)
	mk()
	f.setLive(a, apprun.AppUnit(a), false)
	f.setLive(a, apprun.ShimUnit(a), false)
	f.take()
	n := 0
	g.s.podman = func(context.Context, accounts.App, string, io.Writer, ...string) error {
		n++
		return fmt.Errorf("failure %d", n)
	}
	if err := g.s.appPause(a); err == nil || err.Error() != "failure 1" || n != 2 || left() != "systemd" || !slices.Equal(f.take(), []string{"stop " + u, "start " + u}) {
		t.Errorf("a podman that fails again: %v after %d calls, left %q", err, n, left())
	}
}

// An app with no image can't start: EFFECT_FAILED, with INTENT and RESULT, and no unit starts. Another agent's app is
// one NOT_FOUND_OR_NOT_OWNED with a missing one. While the app's lock is held, as a build holds it, the op is BUSY with
// no run row and no INTENT.
func TestAppRunRefusals(t *testing.T) {
	g := newGitRig(t)
	f := withRuntime(t, g.s, g.dir)
	g.s.podman = imagePodman("/app/run")
	g.s.applyOS = func() error { return nil }
	f.take()
	d := denialOf(t, "app.start", map[string]any{"app": "claude"}, g.op("app.start", map[string]any{"app": "claude"}))
	if d.Code != "EFFECT_FAILED" || slices.ContainsFunc(f.take(), func(c string) bool { return strings.Contains(c, " start ") }) {
		t.Errorf("no image: %s", d.JSON())
	}
	otherApp(t, g, "codex", "theirs")
	for _, name := range []string{"theirs", "nosuch"} {
		if d := denialOf(t, "app.stop", map[string]any{"app": name}, g.op("app.stop", map[string]any{"app": name})); d.Code != "NOT_FOUND_OR_NOT_OWNED" {
			t.Errorf("%s: %s", name, d.JSON())
		}
	}
	deployed(t, g, "a")
	unlock := g.s.appLocks.lock(appLockKey("claude", "a"))
	var n0, n1 int
	g.s.db.QueryRow(`SELECT count(*) FROM pending`).Scan(&n0)
	d = denialOf(t, "app.start", map[string]any{"app": "a"}, shortWait(func() reply { return g.op("app.start", map[string]any{"app": "a"}) }))
	g.s.db.QueryRow(`SELECT count(*) FROM pending`).Scan(&n1)
	unlock()
	if d.Code != "BUSY" || n1 != n0 || len(f.take()) != 0 {
		t.Errorf("during a build: %s, rows %d to %d", d.JSON(), n0, n1)
	}
	if rep := g.op("app.start", map[string]any{"app": "a"}); rep["ok"] != true {
		t.Errorf("after the build: %v", rep)
	}
}

// A start whose app container fails the boundary check (exit 78): the row is failed, the pod stopped, one ALERT
// app_failed naming app-<M>, one ntfy alert naming exit 78, the owner's triage row with the struct of the app
// container, and EFFECT_FAILED to the agent.
func TestAppStartFails(t *testing.T) {
	g := newGitRig(t)
	f := withRuntime(t, g.s, g.dir)
	g.s.podman = imagePodman("/app/run")
	g.s.applyOS = func() error { return nil }
	a := deployed(t, g, "a")
	if rep := g.s.admin(request{Op: "onfailure.set", Args: []byte(`{"agent":"claude"}`)}, peer{}); rep["ok"] != true {
		t.Fatal(rep)
	}
	f.fail[apprun.AppUnit(a)] = apprun.ExitBoundary
	d := denialOf(t, "app.start", map[string]any{"app": "a"}, g.op("app.start", map[string]any{"app": "a"}))
	cur, _ := accounts.LookupApp(g.s.db, 1, "a")
	if d.Code != "EFFECT_FAILED" || cur.State != "failed" {
		t.Fatalf("%s, row %s", d.JSON(), cur.State)
	}
	if n := strings.Count(g.chain(), `"reason":"app_failed"`); n != 1 || !strings.Contains(g.chain(), `"app":"`+a.User()+`"`) {
		t.Errorf("%d ALERT app_failed:\n%s", n, g.chain())
	}
	if len(g.alerts) != 1 || !strings.Contains(g.alerts[0], "Exit 78 is the network boundary check") {
		t.Errorf("alerts: %q", g.alerts)
	}
	var unit, st string
	g.s.db.QueryRow(`SELECT unit, struct FROM onfailure_queue WHERE m=?`, a.M).Scan(&unit, &st)
	if unit != "app:a" || !strings.Contains(st, `"exit_code":78`) || !strings.Contains(st, `"result":"exit-code"`) {
		t.Errorf("triage row: %q %s", unit, st)
	}
	if _, err := os.Lstat(filepath.Join(g.dir, "run", strconv.Itoa(a.M))); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the run dir after the failure: %v", err)
	}
	// its agent can start it again and again: each failure is audited, but only one an hour alerts, and says how many didn't
	for n := 2; n <= 3; n++ {
		g.op("app.start", map[string]any{"app": "a"})
		if got := strings.Count(g.chain(), `"reason":"app_failed"`); got != n || len(g.alerts) != 1 {
			t.Errorf("failure %d within the hour: %d ALERTs, %d ntfy alerts", n, got, len(g.alerts))
		}
	}
	g.s.db.Exec(`UPDATE task_alerts SET sent_at=sent_at-3600000`)
	g.op("app.start", map[string]any{"app": "a"})
	if len(g.alerts) != 2 || !strings.HasSuffix(g.alerts[1], "(2 more since the last alert)") {
		t.Errorf("an hour later: %q", g.alerts)
	}
}

// #926: a start or restart that fails as the kernel ends one of its processes for the app's part of RAM is
// EFFECT_FAILED{memory}, whether that was podman's read of the image or a unit's, and the app's triage row says oom-kill,
// which systemd gives no unit of a pod.
func TestAppStartPartFull(t *testing.T) {
	g := newGitRig(t)
	f := withRuntime(t, g.s, g.dir)
	g.s.applyOS = func() error { return nil }
	a := deployed(t, g, "a")
	setPart(t, g.s, a, "75497472", 20<<20)
	if rep := g.s.admin(request{Op: "onfailure.set", Args: []byte(`{"agent":"claude"}`)}, peer{}); rep["ok"] != true {
		t.Fatal(rep)
	}
	podman, systemctl := imagePodman("/app/run"), g.s.cfg.Systemctl
	unit := func(args ...string) ([]byte, error) {
		if slices.Contains(args, "start") && slices.Contains(args, apprun.AppUnit(a)) {
			oomEvent(t, g.s, a, true, true)
		}
		return systemctl(args...)
	}
	inspect := func(context.Context, accounts.App, string, io.Writer, ...string) error {
		oomEvent(t, g.s, a, true, true)
		return errors.New("podman image as app-1: exit status 1")
	}
	f.fail[apprun.AppUnit(a)] = 137
	for _, c := range []struct {
		op        string
		podman    podmanRun
		systemctl func(...string) ([]byte, error)
	}{{"app.start", podman, unit}, {"app.restart", podman, unit}, {"app.start", inspect, systemctl}} {
		g.s.podman, g.s.cfg.Systemctl = c.podman, c.systemctl
		d := denialOf(t, c.op, map[string]any{"app": "a"}, g.op(c.op, map[string]any{"app": "a"}))
		if cur, _ := accounts.LookupApp(g.s.db, 1, "a"); d.Code != "EFFECT_FAILED" || d.What != "memory" || d.Next != ops.Fix || cur.State != "failed" {
			t.Errorf("%s: %s, row %s", c.op, d.JSON(), cur.State)
		}
		var st string
		g.s.db.QueryRow(`SELECT struct FROM onfailure_queue WHERE m=? ORDER BY rowid DESC`, a.M).Scan(&st)
		if !strings.Contains(st, `"result":"oom-kill"`) {
			t.Errorf("%s: triage row %s", c.op, st)
		}
	}
}

// A start whose ingress fails (agentbox-accounts.service, the port tuples) is the app's failure: failed, audited and
// alerted on, since after a deploy's stop nothing else says that the app is down. An app whose pod runs keeps running.
func TestAppIngressFails(t *testing.T) {
	g := newGitRig(t)
	f := withRuntime(t, g.s, g.dir)
	g.s.podman = imagePodman("/app/run")
	var fails error
	g.s.applyOS = func() error { return fails }
	a := deployed(t, g, "a")
	fails = errors.New("accounts: a foreign sub-id line")
	f.fail[apprun.AppUnit(a)] = 143 // its unit still shows the end an earlier stop gave it, which is not this failure's
	d := denialOf(t, "app.start", map[string]any{"app": "a"}, g.op("app.start", map[string]any{"app": "a"}))
	cur, _ := accounts.LookupApp(g.s.db, 1, "a")
	if n := strings.Count(g.chain(), `"reason":"app_failed"`); d.Code != "EFFECT_FAILED" || cur.State != "failed" || n != 1 || len(g.alerts) != 1 ||
		!strings.Contains(g.alerts[0], "failed: other, exit code 0, signal 0") {
		t.Errorf("a stopped app: %s, row %s, %d ALERTs, alerts %q", d.JSON(), cur.State, n, g.alerts)
	}
	fails = nil
	delete(f.fail, apprun.AppUnit(a))
	if rep := g.op("app.start", map[string]any{"app": "a"}); rep["ok"] != true {
		t.Fatal(rep)
	}
	f.take()
	fails = errors.New("accounts: a foreign sub-id line")
	d = denialOf(t, "app.start", map[string]any{"app": "a"}, g.op("app.start", map[string]any{"app": "a"}))
	cur, _ = accounts.LookupApp(g.s.db, 1, "a")
	if n := strings.Count(g.chain(), `"reason":"app_failed"`); d.Code != "EFFECT_FAILED" || cur.State != "running" || n != 1 || !g.s.appLive(a) || len(f.take()) != 0 {
		t.Errorf("a running app: %s, row %s, %d ALERTs in all", d.JSON(), cur.State, n)
	}
}

// A start's account step waits for agentMu, which agent.add and agent.remove hold from their row to their own step: a
// systemctl start that joins a run already going would leave that row unread.
func TestAppIngressSerial(t *testing.T) {
	g := newGitRig(t)
	f := withRuntime(t, g.s, g.dir)
	g.s.podman = imagePodman("/app/run")
	g.s.applyOS = func() error { f.call("accounts"); return nil }
	deployed(t, g, "a")
	f.take()
	g.s.agentMu.Lock() // an agent.add between its row and its account step
	done := make(chan reply, 1)
	go func() { done <- g.op("app.start", map[string]any{"app": "a"}) }()
	time.Sleep(300 * time.Millisecond)
	if got := f.take(); len(got) != 0 {
		t.Errorf("while agentMu is held: %q", got)
	}
	g.s.agentMu.Unlock()
	if rep := <-done; rep["ok"] != true || !slices.Contains(f.take(), "accounts") {
		t.Errorf("then: %v", rep)
	}
}

// The watch: a running pod's container whose cgroup empties with no stop of rootd's is the app's failure, once; a
// stop of rootd's, and a start since the watch began, are not.
func TestAppWatch(t *testing.T) {
	g := newGitRig(t)
	f := withRuntime(t, g.s, g.dir)
	g.s.podman = imagePodman("/app/run")
	g.s.applyOS = func() error { return nil }
	g.s.noAppWatch = false
	a := deployed(t, g, "a")
	if rep := g.op("app.start", map[string]any{"app": "a"}); rep["ok"] != true {
		t.Fatal(rep)
	}
	f.setLive(a, apprun.ShimUnit(a), false) // the shim ended
	deadline := time.Now().Add(10 * time.Second)
	for {
		if cur, _ := accounts.LookupApp(g.s.db, 1, "a"); cur.State == "failed" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the watch never saw the shim end")
		}
		time.Sleep(20 * time.Millisecond)
	}
	waitFor(t, func() bool { return strings.Count(g.chain(), `"reason":"app_failed"`) == 1 })
	// a stop of rootd's: no failure
	if rep := g.op("app.start", map[string]any{"app": "a"}); rep["ok"] != true {
		t.Fatal(rep)
	}
	if rep := g.op("app.stop", map[string]any{"app": "a"}); rep["ok"] != true {
		t.Fatal(rep)
	}
	time.Sleep(1500 * time.Millisecond) // past the watch's poll
	if n := strings.Count(g.chain(), `"reason":"app_failed"`); n != 1 {
		t.Errorf("a stop made %d failures in all", n)
	}
	// a start since the watch began, as app.restart makes one: the older watch saw the stop, and says nothing
	if rep := g.op("app.start", map[string]any{"app": "a"}); rep["ok"] != true {
		t.Fatal(rep)
	}
	unlock := g.s.appLocks.lock(appLockKey("claude", "a"))
	f.setLive(a, apprun.AppUnit(a), false)
	time.Sleep(1500 * time.Millisecond) // the watch saw it, and waits for the lock
	cur, _ := accounts.LookupApp(g.s.db, 1, "a")
	must(t, g.s.appUp(cur))
	unlock()
	time.Sleep(200 * time.Millisecond)
	if cur, _ := accounts.LookupApp(g.s.db, 1, "a"); cur.State != "running" || strings.Count(g.chain(), `"reason":"app_failed"`) != 1 {
		t.Errorf("a start since: row %s, %d failures in all", cur.State, strings.Count(g.chain(), `"reason":"app_failed"`))
	}
	// a pod whose user manager was told to stop, as at a shutdown or rootd's restart, stops with it: no failure, and the row
	// stays running, also when the stop ran into its timeout and systemd killed the manager. One whose manager was killed or
	// crashed is the app's failure, though the watch looks before its last process is gone: nothing starts that manager
	// again but a start. So is one whose manager runs on, also while it reloads
	for _, c := range []struct{ state, result, row string }{
		{"deactivating", "success", "running"}, {"deactivating", "timeout", "running"}, {"failed", "timeout", "running"},
		{"deactivating", "signal", "failed"}, {"failed", "signal", "failed"}, {"reloading", "success", "failed"},
	} {
		n := strings.Count(g.chain(), `"reason":"app_failed"`)
		if rep := g.op("app.start", map[string]any{"app": "a"}); rep["ok"] != true {
			t.Fatal(rep)
		}
		f.setManager(c.state, c.result)
		f.setLive(a, apprun.AppUnit(a), false)
		waitFor(t, f.looked)
		if c.row == "failed" {
			n++
			waitFor(t, func() bool { return strings.Count(g.chain(), `"reason":"app_failed"`) == n })
		} else {
			time.Sleep(200 * time.Millisecond)
		}
		if cur, _ := accounts.LookupApp(g.s.db, 1, "a"); cur.State != c.row || strings.Count(g.chain(), `"reason":"app_failed"`) != n {
			t.Errorf("a manager %s, %s: row %s, %d failures in all, want row %s, %d", c.state, c.result, cur.State, strings.Count(g.chain(), `"reason":"app_failed"`), c.row, n)
		}
	}
}

// A running app whose agent is removed ends with its account: no failure of the app's, and its run dirs go. Nor is a start
// under way meanwhile one: it fails, for the app's user is gone, and leaves no run dir. One that waited for agent.remove's
// agentMu starts no user manager, which would leave user@ failed.
func TestAppWatchRemoved(t *testing.T) {
	g := newGitRig(t)
	f := withRuntime(t, g.s, g.dir)
	g.s.podman = imagePodman("/app/run")
	g.s.applyOS = func() error { return nil }
	g.s.noAppWatch = false
	a := deployed(t, g, "a")
	if rep := g.op("app.start", map[string]any{"app": "a"}); rep["ok"] != true {
		t.Fatal(rep)
	}
	run := filepath.Join(g.dir, "run", strconv.Itoa(a.M))
	if _, err := os.Lstat(run); err != nil {
		t.Fatal(err)
	}
	g.s.db.Exec(`UPDATE apps SET state='retired' WHERE m=?`, a.M)
	f.setLive(a, apprun.AppUnit(a), false)
	f.setLive(a, apprun.ShimUnit(a), false)
	waitFor(t, func() bool { _, err := os.Lstat(run); return errors.Is(err, os.ErrNotExist) })
	for name, at := range map[string]string{"b": "the account step", "c": "podman image inspect"} {
		testApp(t, g.s.db, "claude", name)
		a := deployed(t, g, name)
		f.fail[apprun.PodUnit(a)] = 1
		remove := func(step string) {
			if step == at {
				g.s.db.Exec(`UPDATE apps SET state='retired' WHERE m=?`, a.M)
			}
		}
		g.s.applyOS = func() error { remove("the account step"); return nil }
		g.s.podman = func(ctx context.Context, a accounts.App, unit string, out io.Writer, args ...string) error {
			remove("podman image inspect")
			return imagePodman("/app/run")(ctx, a, unit, out, args...)
		}
		f.take()
		d := denialOf(t, "app.start", map[string]any{"app": name}, g.op("app.start", map[string]any{"app": name}))
		manager := slices.Contains(f.take(), "start user@"+strconv.Itoa(a.UID())+".service")
		_, err := os.Lstat(filepath.Join(g.dir, "run", strconv.Itoa(a.M)))
		if d.Code != "EFFECT_FAILED" || manager != (at != "the account step") || !errors.Is(err, os.ErrNotExist) {
			t.Errorf("a start whose app is removed at %s: %s, its user manager started: %v, its run dirs: %v", at, d.JSON(), manager, err)
		}
	}
	if n := strings.Count(g.chain(), `"reason":"app_failed"`); n != 0 || len(g.alerts) != 0 {
		t.Errorf("%d failures, alerts %q", n, g.alerts)
	}
}

// eventually reports whether ok holds within 10 s; waitFor fails the test when it doesn't.
func eventually(ok func() bool) bool {
	for end := time.Now().Add(10 * time.Second); !ok(); time.Sleep(20 * time.Millisecond) {
		if time.Now().After(end) {
			return false
		}
	}
	return true
}

// untilEnough calls read until it has enough of what goroutines send, for at most 10 s, and once more a moment later, for
// one too many.
func untilEnough(read func() bool) {
	eventually(read)
	time.Sleep(50 * time.Millisecond)
	read()
}

// shortWait is what op answers when it waits only 20 ms for a lock that is held. An op that finds its lock free has
// appWait: a machine that stands still for 20 ms makes a free lock look held.
func shortWait(op func() reply) reply {
	wait := appWait
	appWait = 20 * time.Millisecond
	defer func() { appWait = wait }()
	return op()
}

func waitFor(t *testing.T, ok func() bool) {
	t.Helper()
	if !eventually(ok) {
		t.Fatal("timed out")
	}
}

// An app op whose INTENT has no RESULT settles at rootd's next start, and never runs again: a start that ran before the
// crash is executed, with the row running; one that never ran its effect is failed, and no unit started. A stop or a
// restart that never began is failed too, though its app runs: nobody stopped it. One that ran is executed. So it is
// whether the sweep settles it before rootd starts the running apps again, or after, which is usual: the sweep waits for
// agentbox-git. A reconcile waits for the app's lock.
func TestAppRunReconcile(t *testing.T) {
	g := newGitRig(t)
	f := withRuntime(t, g.s, g.dir)
	g.s.podman = imagePodman("/app/run")
	g.s.applyOS = func() error { return nil }
	a := deployed(t, g, "a")
	digest := g.s.policy.Load().Digest()
	starts := func() (n int) {
		for _, call := range f.take() {
			if strings.Contains(call, " start "+a.User()+"-pod.service") {
				n++
			}
		}
		return n
	}
	cases := []struct {
		op, before, point, want, row string
		starts                       int
	}{
		{"app.start", "stopped", "pending.effect", "executed", "running", 1}, {"app.start", "stopped", "pending.intent", "failed", "stopped", 0},
		{"app.stop", "running", "pending.effect", "executed", "stopped", 0}, {"app.stop", "running", "pending.intent", "failed", "running", 0},
		{"app.stop", "stopped", "pending.intent", "executed", "stopped", 0},
		{"app.restart", "running", "pending.effect", "executed", "running", 1}, {"app.restart", "running", "pending.intent", "failed", "running", 0},
	}
	for i := range 2 * len(cases) {
		c, appsFirst := cases[i/2], i%2 == 1
		g.s.db.Exec(`UPDATE apps SET state=?, updated_at=1 WHERE m=?`, c.before, a.M)
		f.setLive(a, apprun.AppUnit(a), c.before == "running")
		g.task, g.c = g.startTask(t)
		d := denialOf(t, c.op, map[string]any{"app": "a"}, g.cedarOp(c.op, map[string]any{"app": "a"}, "ask", "review", nil, digest))
		if d.Code != "NEEDS_SIGNATURE" {
			t.Fatalf("Cedar's ask: %s", d.JSON())
		}
		time.Sleep(2 * time.Millisecond)
		g.s.db.Exec(`UPDATE apps SET updated_at=? WHERE m=?`, time.Now().UnixMilli(), a.M) // another op, between the ask and its approval
		time.Sleep(2 * time.Millisecond)
		f.take()
		fired := g.crashAt(c.point)
		g.approveOnly(t, g.key, d.ID)
		g.wait()
		if !fired() {
			t.Fatalf("%s %s never fired", c.op, c.point)
		}
		own := starts()
		time.Sleep(2 * time.Millisecond)
		g.s.reconcileApps()
		if appsFirst {
			g.s.appsUp()
		}
		g.restart()
		if !appsFirst {
			g.s.appsUp()
		}
		var state string
		g.s.db.QueryRow(`SELECT state FROM pending WHERE id=?`, d.ID).Scan(&state)
		cur, _ := accounts.LookupApp(g.s.db, 1, "a")
		// appsUp starts a running app once, and the reconcile starts nothing
		if again := starts(); state != c.want || cur.State != c.row || own != c.starts || again != map[string]int{"running": 1}[c.row] {
			t.Errorf("%s of a %s app at %s, appsUp first %v: row %s, app %s, %d starts, then %d", c.op, c.before, c.point, appsFirst, state, cur.State, own, again)
		}
	}
	// a reconcile waits for the app's lock, which an op or appsUp holds while it moves the pod
	g.task, g.c = g.startTask(t)
	d := denialOf(t, "app.stop", map[string]any{"app": "a"}, g.cedarOp("app.stop", map[string]any{"app": "a"}, "ask", "review", nil, digest))
	fired := g.crashAt("pending.effect")
	g.approveOnly(t, g.key, d.ID)
	g.wait()
	unlock := g.s.appLocks.lock(appLockKey("claude", "a"))
	done := make(chan struct{})
	go func() { g.restart(); close(done) }()
	state := func() (st string) {
		g.s.db.QueryRow(`SELECT state FROM pending WHERE id=?`, d.ID).Scan(&st)
		return st
	}
	time.Sleep(200 * time.Millisecond)
	if st := state(); !fired() || st != "executing" {
		t.Errorf("under the app's lock: row %s", st)
	}
	unlock()
	<-done
	if st := state(); st != "executed" {
		t.Errorf("then: row %s", st)
	}
	// while the quota fence is up, which froze the app's user manager, an approved one is refused BUSY, and nothing runs
	g.task, g.c = g.startTask(t)
	d = denialOf(t, "app.stop", map[string]any{"app": "a"}, g.cedarOp("app.stop", map[string]any{"app": "a"}, "ask", "review", nil, digest))
	f.take()
	g.s.fenced.Store(true)
	rep := g.approve(t, d.ID)
	g.s.fenced.Store(false)
	if rep["state"] != "refused" || rep["reason"] != "BUSY" || len(f.take()) != 0 {
		t.Errorf("under the fence: %v", rep)
	}
}

// rootd's app step after READY=1: a running app is started and a pod still up for a stopped one stops, each once, with
// one ingress step for them all; a stopped app with no pod is left alone. While the quota fence is up, which freezes
// the apps' user managers, no app is touched. One that comes up again just before the start lets no user manager start:
// the step waits for the thaw, and the app doesn't fail (#898).
func TestAppsUp(t *testing.T) {
	g := newGitRig(t)
	f := withRuntime(t, g.s, g.dir)
	g.s.podman = imagePodman("/app/run")
	g.s.applyOS = func() error { f.call("accounts"); return nil }
	poll := fencePoll
	fencePoll = 10 * time.Millisecond
	t.Cleanup(func() { fencePoll = poll })
	a, b := deployed(t, g, "a"), deployed(t, g, "claude")
	g.s.db.Exec(`UPDATE apps SET state='running' WHERE m=?`, a.M)
	f.setLive(b, apprun.AppUnit(b), true)
	f.take()
	g.s.fenced.Store(true)
	done := make(chan struct{})
	go func() { g.s.appsUp(); close(done) }()
	time.Sleep(200 * time.Millisecond)
	if got := f.take(); len(got) != 0 {
		t.Errorf("under the fence: %q", got)
	}
	g.s.fenced.Store(false)
	<-done
	got := f.take()
	n := func(want string) (n int) {
		for _, c := range got {
			if strings.Contains(c, want) {
				n++
			}
		}
		return n
	}
	if n("accounts") != 1 || n(" start "+a.User()+"-pod.service") != 1 || n(" stop "+b.User()+"-pod.service") != 1 || n(" start "+b.User()+"-pod.service") != 0 {
		t.Errorf("the step's calls: %q", got)
	}
	if !g.s.appLive(a) || g.s.appLive(b) {
		t.Errorf("live: %v %v", g.s.appLive(a), g.s.appLive(b))
	}
	f.take()
	g.s.db.Exec(`UPDATE apps SET state='stopped' WHERE m=?`, a.M)
	f.setLive(a, apprun.AppUnit(a), false)
	g.s.appsUp()
	if got := f.take(); len(got) != 0 {
		t.Errorf("two stopped apps: %q", got)
	}
	g.s.db.Exec(`UPDATE apps SET state='running' WHERE m=?`, a.M)
	refused := false
	g.s.cfg.Systemctl = func(args ...string) ([]byte, error) {
		if !refused && args[0] == "start" && strings.HasPrefix(args[1], "user@") {
			refused = true
			g.s.fenced.Store(true)
			time.AfterFunc(50*time.Millisecond, func() { g.s.fenced.Store(false) })
			return nil, errors.New("Assertion failed on job for " + args[1])
		}
		return f.systemctl(args...)
	}
	g.s.appsUp()
	if cur, err := accounts.LookupApp(g.s.db, a.OwnerN, "a"); err != nil || cur.State != "running" || !g.s.appLive(a) || !refused {
		t.Errorf("a fence just before the start: %v, state %s, live %v, refused %v", err, cur.State, g.s.appLive(a), refused)
	}
}

// The port tuples (§6.1): 0 and each admin for every live app's 45000+M, none for a retired app's, and the fixed
// tuples kept.
func TestSyncAppPorts(t *testing.T) {
	g := newGitRig(t)
	db := g.s.db
	must(t, fw.RecordFixed(db))
	admins := []int{1000, 1001}
	sync := func() []string {
		must(t, syncAppPorts(db, func() ([]int, error) { return admins, nil }))
		var out []string
		rows, _ := db.Query(`SELECT element FROM set_elements WHERE set_name='port_allow' ORDER BY element`)
		for rows.Next() {
			var e string
			rows.Scan(&e)
			out = append(out, e)
		}
		rows.Close()
		return out
	}
	if got := sync(); !slices.Equal(got, []string{"0 . 43100", "0 . 43200", "0 . 45001", "0 . 45002", "1000 . 45001", "1000 . 45002", "1001 . 45001", "1001 . 45002"}) {
		t.Errorf("two apps, two admins: %q", got)
	}
	admins = []int{1000}
	if _, err := db.Exec(`UPDATE apps SET state='retired' WHERE m=2`); err != nil {
		t.Fatal(err)
	}
	if got := sync(); !slices.Equal(got, []string{"0 . 43100", "0 . 43200", "0 . 45001", "1000 . 45001"}) {
		t.Errorf("an admin gone, an app retired: %q", got)
	}
}

// adminUIDs reads the group's members and the users whose primary group it is, each once, sorted.
func TestAdminUIDsFrom(t *testing.T) {
	d := t.TempDir()
	must(t, os.WriteFile(filepath.Join(d, "group"), []byte("root:x:0:\nagentbox-admin:x:990:boxadmin,ops\nsudo:x:27:boxadmin\n"), 0o644))
	must(t, os.WriteFile(filepath.Join(d, "passwd"), []byte("root:x:0:0::/root:/bin/sh\nboxadmin:x:1000:1000::/home/b:/bin/sh\nops:x:1002:1002::/:/bin/sh\n"+
		"svc:x:1003:990::/:/bin/sh\nother:x:1004:1004::/:/bin/sh\n"), 0o644))
	got, err := adminUIDsFrom(filepath.Join(d, "group"), filepath.Join(d, "passwd"))
	if err != nil || !slices.Equal(got, []int{1000, 1002, 1003}) {
		t.Errorf("%v %v", got, err)
	}
	if got, err := adminUIDsFrom(filepath.Join(d, "passwd"), filepath.Join(d, "passwd")); err != nil || len(got) != 0 {
		t.Errorf("no such group: %v %v", got, err)
	}
}

// rootd's start rewrites every live app's units from its row: [Install] only for a running one, the containers only
// with the command a start kept for the row's image, and the run dirs of a running one. A stopped or retired app's run
// dirs go, unless its pod still runs, which appsUp stops. Nothing calls systemctl.
func TestReconcileApps(t *testing.T) {
	g := newGitRig(t)
	f := withRuntime(t, g.s, g.dir)
	a := deployed(t, g, "a")
	b := deployed(t, g, "claude")
	argv, _ := apprun.Argv(nil, []string{"/app/run"})
	must(t, os.MkdirAll(g.s.appImages(a), 0o711))
	must(t, os.WriteFile(filepath.Join(g.s.appImages(a), "exec.json"), []byte(`{"image":"`+a.Image+`","argv":"`+argv+`"}`), 0o600))
	if _, err := g.s.db.Exec(`UPDATE apps SET state='running' WHERE m=?`, a.M); err != nil {
		t.Fatal(err)
	}
	f.take()
	left := func(state string, live, gone bool) {
		t.Helper()
		dir := filepath.Join(g.dir, "run", strconv.Itoa(b.M))
		must(t, os.MkdirAll(filepath.Join(dir, "in"), 0o711))
		if _, err := g.s.db.Exec(`UPDATE apps SET state=? WHERE m=?`, state, b.M); err != nil {
			t.Fatal(err)
		}
		f.setLive(b, apprun.AppUnit(b), live)
		g.s.reconcileApps()
		if _, err := os.Lstat(dir); errors.Is(err, os.ErrNotExist) != gone {
			t.Errorf("the run dirs of a %s app (its pod runs: %v): %v", state, live, err)
		}
	}
	left("stopped", true, false)
	left("stopped", false, true)
	if got := f.take(); len(got) != 0 {
		t.Errorf("systemctl ran: %q", got)
	}
	ls := func(a accounts.App) []string {
		es, _ := os.ReadDir(g.s.appUnits(a))
		var out []string
		for _, e := range es {
			out = append(out, e.Name())
		}
		return out
	}
	pod, _ := os.ReadFile(filepath.Join(g.s.appUnits(a), a.User()+".pod"))
	if got := ls(a); len(got) != 3 || !strings.Contains(string(pod), "[Install]") {
		t.Errorf("the running app: %q %s", got, pod)
	}
	pod, _ = os.ReadFile(filepath.Join(g.s.appUnits(b), b.User()+".pod"))
	if got := ls(b); !slices.Equal(got, []string{b.User() + ".pod"}) || strings.Contains(string(pod), "[Install]") {
		t.Errorf("the stopped app with no kept command: %q %s", got, pod)
	}
	// a running app whose kept command is another image's (a deploy recorded the image, and rootd stopped before its
	// start): no [Install], so the boot starts none of its earlier containers; appsUp starts it
	if _, err := g.s.db.Exec(`UPDATE apps SET state='running' WHERE m=?`, b.M); err != nil {
		t.Fatal(err)
	}
	must(t, os.WriteFile(filepath.Join(g.s.appImages(b), "exec.json"), []byte(`{"image":"`+strings.Repeat("cd", 32)+`","argv":"`+argv+`"}`), 0o600))
	g.s.reconcileApps()
	pod, _ = os.ReadFile(filepath.Join(g.s.appUnits(b), b.User()+".pod"))
	if _, err := os.Lstat(filepath.Join(g.dir, "run", strconv.Itoa(b.M))); strings.Contains(string(pod), "[Install]") || !errors.Is(err, os.ErrNotExist) {
		t.Errorf("a running app with no command kept for its image: %s, run dir %v", pod, err)
	}
	if _, err := os.Lstat(filepath.Join(g.dir, "run", strconv.Itoa(a.M), "in")); err != nil {
		t.Errorf("the running app's in/: %v", err)
	}
	for _, e := range apprun.ShimRootEntries {
		if _, err := os.Lstat(filepath.Join(g.s.shimRoot(), e)); err != nil {
			t.Errorf("shim root %s: %v", e, err)
		}
	}
	left("retired", false, true)
}

// ALERT shared_stores_full (§11): once at 92% of 2/0's limit, not again while above 85%, again after a dip below.
func TestStoresFull(t *testing.T) {
	g := newGitRig(t)
	var use uint64
	g.s.qparent = func() (uint64, uint64, error) { return use, 1000, nil }
	for _, c := range []struct {
		use  uint64
		want int
	}{{910, 0}, {920, 1}, {990, 1}, {860, 1}, {849, 1}, {930, 2}} {
		use = c.use
		g.s.storesFull()
		var got int
		untilEnough(func() bool { // the ALERT goes to auditd in the background
			got = strings.Count(g.chain(), `"reason":"shared_stores_full"`)
			return got >= c.want
		})
		if got != c.want {
			t.Errorf("at %d‰: %d ALERTs, want %d", c.use, got, c.want)
		}
	}
	if len(g.alerts) != 2 || !strings.HasPrefix(g.alerts[0], "agentbox: disk: ") {
		t.Errorf("alerts: %q", g.alerts)
	}
}
