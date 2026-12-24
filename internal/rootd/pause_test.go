package rootd

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"agentbox/internal/ids"
	"agentbox/internal/image"
	"agentbox/internal/rootd/accounts"
)

// checkPause (#125, #149): only a live pause process of the agent uid, in the agent's user namespace and its user
// manager outside any task or build unit, keeps pause.pid; anything else is removed and named.
func TestCheckPause(t *testing.T) {
	a := Account{Name: "claude", UID: 70001, SubID: 0x70010000}
	good := map[string]string{
		"status":  "Name:\tpodman\nUid:\t70001\t70001\t70001\t70001\nGid:\t70001\t70001\t70001\t70001\n",
		"uid_map": "         0      70001          1\n         1 1879113728      65536\n",
		"cgroup":  "0::/user.slice/user-70001.slice/user@70001.service/user.slice/podman-pause-1.scope\n",
	}
	for _, c := range []struct {
		name, pid, file, content, want string
	}{
		{"live in the user manager", "4242", "", "", ""},
		{"dead", "4243", "", "", "dead"},
		{"bad pid", "x", "", "", "bad_pid"},
		{"another uid", "4242", "status", "Name:\tsleep\nUid:\t0\t0\t0\t0\n", "wrong_uid"},
		{"no user namespace", "4242", "uid_map", "0 0 4294967295\n", "wrong_userns"},
		{"a namespace the agent made", "4242", "uid_map", "0 70001 1\n", "wrong_userns"},
		{"in a task unit", "4242", "cgroup", "0::/user.slice/user-70001.slice/user@70001.service/app.slice/agentbox-task-T1.service/x\n", "outside_user_manager"},
		// #748: an app build's unit ends, and its stop would kill the pause process too
		{"in a build unit", "4242", "cgroup", "0::/user.slice/user-70001.slice/user@70001.service/app.slice/agentbox-build-pnd_1.service/x\n", "outside_user_manager"},
		{"outside the user manager", "4242", "cgroup", "0::/system.slice/run-u1.service\n", "outside_user_manager"},
	} {
		t.Run(c.name, func(t *testing.T) {
			dir := t.TempDir()
			run, proc := filepath.Join(dir, "run"), filepath.Join(dir, "proc")
			tmp := filepath.Join(run, "70001", "libpod", "tmp")
			must(t, os.MkdirAll(tmp, 0o700), os.MkdirAll(filepath.Join(proc, "4242"), 0o755))
			for f, s := range good {
				if f == c.file {
					s = c.content
				}
				must(t, os.WriteFile(filepath.Join(proc, "4242", f), []byte(s), 0o644))
			}
			must(t, os.WriteFile(filepath.Join(tmp, "pause.pid"), []byte(c.pid), 0o644))
			why, err := checkPause(run, proc, a)
			if err != nil || why != c.want {
				t.Fatalf("checkPause = %q, %v; want %q", why, err, c.want)
			}
			if _, err := os.Stat(filepath.Join(tmp, "pause.pid")); (err == nil) != (c.want == "") {
				t.Errorf("pause.pid kept: %v; want kept only when live", err == nil)
			}
		})
	}
	// #222: a /proc read that fails, but not because the process is gone, may hide a live pause process: pause.pid
	// stays, and the check fails (a directory gives EISDIR, also as root)
	for _, f := range []string{"status", "uid_map", "cgroup"} {
		dir := t.TempDir()
		run, proc := filepath.Join(dir, "run"), filepath.Join(dir, "proc")
		tmp := filepath.Join(run, "70001", "libpod", "tmp")
		must(t, os.MkdirAll(tmp, 0o700), os.MkdirAll(filepath.Join(proc, "4242", f), 0o755))
		for g, s := range good {
			if g != f {
				must(t, os.WriteFile(filepath.Join(proc, "4242", g), []byte(s), 0o644))
			}
		}
		must(t, os.WriteFile(filepath.Join(tmp, "pause.pid"), []byte("4242"), 0o644))
		if why, err := checkPause(run, proc, a); err == nil {
			t.Errorf("unreadable %s: %q, no error", f, why)
		}
		if _, err := os.Stat(filepath.Join(tmp, "pause.pid")); err != nil {
			t.Errorf("unreadable %s: pause.pid removed", f)
		}
	}
	dir := t.TempDir()
	if why, err := checkPause(filepath.Join(dir, "run"), dir, a); why != PauseAbsent || err != nil {
		t.Errorf("no runtime dir: %q, %v", why, err)
	}
	tmp := filepath.Join(dir, "run", "70001", "libpod", "tmp")
	must(t, os.MkdirAll(tmp, 0o700))
	if why, err := checkPause(filepath.Join(dir, "run"), dir, a); why != PauseAbsent || err != nil {
		t.Errorf("no pause.pid: %q, %v", why, err)
	}
	// the agent owns its runtime dir: a symlink is never followed, and a planted one is removed
	must(t, os.WriteFile(filepath.Join(dir, "target"), []byte("4242"), 0o644), os.Symlink(filepath.Join(dir, "target"), filepath.Join(tmp, "pause.pid")))
	if why, err := checkPause(filepath.Join(dir, "run"), dir, a); why != "not_regular" || err != nil {
		t.Errorf("symlinked pause.pid: %q, %v", why, err)
	}
	if _, err := os.Lstat(filepath.Join(tmp, "pause.pid")); err == nil {
		t.Error("the symlink is still there")
	}
	if _, err := os.Stat(filepath.Join(dir, "target")); err != nil {
		t.Error("its target was removed")
	}
	must(t, os.RemoveAll(filepath.Join(dir, "run", "70001", "libpod")), os.Symlink(dir, filepath.Join(dir, "run", "70001", "libpod")))
	if _, err := checkPause(filepath.Join(dir, "run"), dir, a); err == nil {
		t.Error("a symlinked libpod dir was followed")
	}
}

// ensurePodman runs before every launch: a stale pause.pid is audited, and the setup call runs unless the pause
// process is live (#149), then the image check; podman's "cannot set user namespace" is the typed reason podman_userns
// (#125), and an image.Refused carries its code.
func TestEnsurePodman(t *testing.T) {
	r := newRig(t)
	var steps []string
	why, imgErr := "", error(nil)
	r.t.cfg.Pause = func(Account) (string, error) { return why, nil }
	r.t.cfg.Setup = func(Account) error { steps = append(steps, "setup"); return nil }
	r.t.cfg.EnsureImage = func(Account) error { steps = append(steps, "image"); return imgErr }
	for _, w := range []string{PauseAbsent, "", "dead", ""} {
		why = w
		if rep := r.t.start(ids.New(ids.Task), "claude", "daemon"); rep["ok"] != true {
			t.Fatalf("pause %q: %v", w, rep)
		}
	}
	if want := []string{"setup", "image", "image", "setup", "image", "image"}; !slices.Equal(steps, want) {
		t.Errorf("steps %q, want %q", steps, want)
	}
	n := 0
	for _, m := range r.recs() {
		if m["type"] == "PAUSE_PID_STALE" {
			n++
			if m["agent"] != "claude" || m["reason"] != "dead" {
				t.Errorf("record %v", m)
			}
		}
	}
	if n != 1 {
		t.Errorf("%d PAUSE_PID_STALE records, want 1 (none for an absent file)", n)
	}
	why, imgErr = "dead", errors.New("exit status 125: Error: cannot set user namespace")
	if rep := r.t.start(ids.New(ids.Task), "claude", "daemon"); rep["reason"] != "podman_userns" || !strings.Contains(rep["error"].(string), "user namespace") {
		t.Errorf("userns failure: %v", rep)
	}
	why, imgErr = "", errors.New("exit status 1")
	if rep := r.t.start(ids.New(ids.Task), "claude", "daemon"); rep["reason"] != "launch_failed" {
		t.Errorf("other failure: %v", rep)
	}
	// a refused task image is a typed reply (#102, #109)
	imgErr = &image.Refused{Code: image.BlobMismatch, Detail: "x"}
	if rep := r.t.start(ids.New(ids.Task), "claude", "daemon"); rep["reason"] != "image_refused" || rep["code"] != image.BlobMismatch {
		t.Errorf("image refusal: %v", rep)
	}
}

// newAgent is an agent.add of a removed agent's name: its number, and so its uid, is another.
type newAgent struct{}

func (newAgent) Lookup(a string) (Account, error) { return Account{Name: a, UID: 70002}, nil }

// #851: while podman's state names a container that died with the agent's user manager, every podman call of the agent
// fails. The next start clears that state as a reboot would, and goes on: once, with agentMu and fenceMu held, and never
// while a unit of the agent runs in its user manager or the quota fence is up. A failure that stays comes back as podman
// first gave it.
func TestEnsurePodmanReset(t *testing.T) {
	run := userRun
	t.Cleanup(func() { userRun = run })
	const stuck, stop, start = "invalid internal status", "stop user@70001.service", "start user@70001.service"
	const all = "containers crun libpod systemd"
	for _, c := range []struct {
		name    string
		live    string        // app.slice's cgroup.events; "" is one that can't be read
		other   bool          // podman's failure isn't about its state
		fence   func(*server) // raises the quota fence, which freezes the user manager
		stopErr error         // the user manager's stop
		now     Accounts      // the agents once the reset got agentMu, if agent.remove retired this one before
		errs    []string      // in the refusal; none is a start
		calls   []string
		left    string // the agent's runtime dir
	}{
		{name: "a dead task's state", live: "populated 0\n", calls: []string{stop, start}, left: "systemd"},
		{name: "a unit runs", live: "populated 1\n", errs: []string{stuck}, left: all},
		{name: "a cgroup that can't be read", errs: []string{stuck}, left: all},
		{name: "another failure", live: "populated 0\n", other: true, errs: []string{"failure 1"}, calls: []string{stop, start}, left: "systemd"},
		{name: "the quota fence, in its rescan", live: "populated 0\n", fence: func(s *server) { s.fenceMu.Lock(); s.fenced.Store(true) },
			errs: []string{stuck, "the quota fence is up"}, left: all},
		{name: "a quota check that raises the fence", live: "populated 0\n", fence: func(s *server) {
			s.fenceMu.Lock()
			time.AfterFunc(200*time.Millisecond, func() { s.fenced.Store(true); s.fenceMu.Unlock() })
		}, errs: []string{stuck, "the quota fence is up"}, left: all},
		{name: "a user manager that won't stop", live: "populated 0\n", stopErr: errors.New("job timed out"), errs: []string{stuck, "job timed out"},
			calls: []string{stop}, left: all},
		{name: "an agent removed meanwhile", live: "populated 0\n", now: noAccounts{}, errs: []string{stuck, accounts.ErrNotFound.Error()}, calls: []string{stop}, left: "systemd"},
		{name: "a new agent with its name", live: "populated 0\n", now: newAgent{}, errs: []string{stuck, accounts.ErrNotFound.Error()}, calls: []string{stop}, left: "systemd"},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := newRig(t)
			userRun = filepath.Join(t.TempDir(), "user")
			home := filepath.Join(userRun, "70001")
			for _, d := range strings.Fields(all) {
				must(t, os.MkdirAll(filepath.Join(home, d, "tmp"), 0o700))
			}
			events := filepath.Join(r.t.cfg.Cgroup, "user.slice/user-70001.slice/user@70001.service/app.slice/cgroup.events")
			must(t, os.MkdirAll(filepath.Dir(events), 0o755))
			if c.live == "" {
				must(t, os.Mkdir(events, 0o755)) // a read of it is EISDIR, also as root
			} else {
				must(t, os.WriteFile(events, []byte(c.live), 0o644))
			}
			var calls []string
			s := &server{tasks: r.t}
			if c.fence != nil {
				c.fence(s)
			}
			r.t.podmanReset = s.agentReset
			s.cfg.Systemctl = func(args ...string) ([]byte, error) {
				// an account step's enable-linger would start the manager, and the quota fence would freeze its slice
				for name, mu := range map[string]*sync.Mutex{"agentMu": &s.agentMu, "fenceMu": &s.fenceMu} {
					if mu.TryLock() {
						mu.Unlock()
						t.Errorf("systemctl %q without %s", args, name)
					}
				}
				calls = append(calls, strings.Join(args, " "))
				if args[0] != "stop" {
					return nil, nil
				}
				if c.now != nil {
					r.t.cfg.Accounts = c.now
				}
				return nil, c.stopErr
			}
			n := 0
			r.t.cfg.Pause = func(Account) (string, error) { return PauseAbsent, nil }
			r.t.cfg.Setup = func(Account) error {
				n++
				if c.other {
					return fmt.Errorf("failure %d", n)
				}
				if _, err := os.Stat(filepath.Join(home, "libpod")); err == nil {
					return errors.New(stuck)
				}
				return nil
			}
			rep := r.t.start(ids.New(ids.Task), "claude", "daemon")
			if msg, _ := rep["error"].(string); rep["ok"] != (len(c.errs) == 0) || len(r.launch) != 1-min(len(c.errs), 1) ||
				slices.ContainsFunc(c.errs, func(e string) bool { return !strings.Contains(msg, e) }) || strings.Contains(msg, "failure 2") {
				t.Errorf("start %v, %d launches; want %q", rep, len(r.launch), c.errs)
			}
			var left []string
			es, _ := os.ReadDir(home)
			for _, e := range es {
				left = append(left, e.Name())
			}
			if !slices.Equal(calls, c.calls) || strings.Join(left, " ") != c.left || n > 2 {
				t.Errorf("systemctl %q, want %q; left %q, want %q; %d setup calls", calls, c.calls, left, c.left, n)
			}
		})
	}
}

// #851: a start's repair may stop the agent's user manager, so no other start of the agent is between its own pause
// check and its unit then: a second start and an attach check once the first one's unit runs.
func TestAgentStartsWait(t *testing.T) {
	r := newRig(t)
	var checks atomic.Int32
	in, out, reps, att := make(chan bool), make(chan bool), make(chan reply, 2), make(chan error)
	r.t.cfg.Pause = func(Account) (string, error) { checks.Add(1); return "", nil }
	r.t.cfg.Launch = func([]string) error { in <- true; <-out; return nil }
	start := func() { reps <- r.t.start(ids.New(ids.Task), "claude", "daemon") }
	go start()
	<-in
	go start()
	go func() { _, err := r.t.ensureAttach("claude"); att <- err }()
	time.Sleep(200 * time.Millisecond)
	if n := checks.Load(); n != 1 {
		t.Errorf("%d pause checks while the first launch runs, want its own", n)
	}
	out <- true
	<-in
	out <- true
	for range 2 {
		if rep := <-reps; rep["ok"] != true {
			t.Errorf("start: %v", rep)
		}
	}
	if err := <-att; err != nil {
		t.Errorf("attach: %v", err)
	}
}

// runFor doesn't wait for a child that keeps the output: past its time, as the unit of a systemd-run --pipe does
// (#851), and after an exit 0, which is no failure.
func TestRunForHeldOutput(t *testing.T) {
	for _, c := range []struct {
		name, sh string
		d        time.Duration
		ok       bool
	}{{"past its time", "echo words; sleep 20 & wait", 2 * time.Second, false}, {"after exit 0", "sleep 20 &", 15 * time.Second, true}} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			t0 := time.Now()
			err := runFor(c.d, "sh", "-c", c.sh)
			if (err == nil) != c.ok || err != nil && !strings.HasSuffix(err.Error(), ": words") || time.Since(t0) > 10*time.Second {
				t.Errorf("%v after %v", err, time.Since(t0))
			}
		})
	}
}

func must(t *testing.T, errs ...error) {
	t.Helper()
	for _, err := range errs {
		if err != nil {
			t.Fatal(err)
		}
	}
}
