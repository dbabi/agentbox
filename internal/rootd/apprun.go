package rootd

import (
	"bufio"
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"agentbox/internal/apprun"
	"agentbox/internal/fw"
	"agentbox/internal/onfailure"
	"agentbox/internal/ops"
	"agentbox/internal/rootd/accounts"
	"agentbox/internal/rootd/resolve"
	"agentbox/internal/rootd/rmtree"
	"agentbox/internal/task"
)

// The app runtime (ARCHITECTURE.md §1, §2.1, §4.2, §5.3): each app runs as a rootless pod with no network, in its own
// user manager, from three Quadlet files rootd writes from its row (apprun.Files). Its one way in is PID 1's
// 127.0.0.1:45000+M, agentbox-ingress@M and the shim's in.sock. app.start, app.stop and app.restart are Safe and
// unsigned on the caller's own app; a deploy stops the old pod and starts the new image; rootd watches each running
// pod, and one that goes down on its own is failed, stopped, alerted on and queued for its owner's triage (#755).

const appStopWait = 30 * time.Second // after a stop, the wait for the pod's cgroups to empty before the run dirs go

// appWait is how long an app op waits for its app's lock, then is BUSY: a build holds it for its run. fencePoll is how
// often appsUp looks whether the quota fence is down. Vars, so tests shorten them.
var appWait, fencePoll = 10 * time.Second, time.Second

// appRunExec is app.start's, app.stop's and app.restart's executor (§5.3): Safe, so a clean or a tainted task's runs
// unsigned, on the app the resolver found in its own namespace (a miss is NOT_FOUND_OR_NOT_OWNED). P binds the app's M,
// which no reply carries. The op holds its app's lock from before its run row through RESULT: during a build that is
// BUSY (appRunHold).
type appRunExec struct{}

func (appRunExec) Bind(_ *server, c *bindCtx, args map[string]any) (binding, reply) {
	return binding{args: args, bound: map[string]any{"appId": int64(c.res.app.M)}}, nil
}

// Recheck refuses an approved one BUSY while the quota fence is up, as the floor refuses a run one: the fence froze the
// app's user manager, so no systemctl call into it would answer. The effect checks that the app is the one P binds.
func (appRunExec) Recheck(s *server, id string, p pendingP, _ json.RawMessage) reply {
	if s.fenced.Load() {
		return s.refusal(id, floor(ops.Busy, "", p.Name), "the quota fence is up: the app's user manager is frozen until the rescan ends")
	}
	return nil
}

// Effect starts, stops or restarts the app. One with no image is EFFECT_FAILED: a deploy gives it one.
func (appRunExec) Effect(s *server, _ string, p pendingP, _ json.RawMessage) effectOut {
	a, err := s.boundApp(p)
	if err == nil {
		switch p.Name {
		case "app.start":
			err = s.appStart(a)
		case "app.stop":
			err = s.appStop(a)
		case "app.restart":
			if err = s.appStop(a); err == nil {
				a.State = "stopped"
				err = s.appStart(a)
			}
		}
	}
	if err != nil {
		log.Printf("%s %s: %v", p.Name, p.Agent, err)
	}
	return effectOf(p.Name, nil, err)
}

// Reconcile settles an app op whose INTENT has no RESULT, and never runs it again. A stop or restart moves the app's row
// first, so with that row older than the op, or than its approval, it never began, and failed. A stop that began is
// executed: its row says stopped, and appsUp stops what still runs. A start or restart is executed when the app
// container runs, the row then moved to running and the pod watched, else failed.
func (appRunExec) Reconcile(s *server, row pendingRow, p pendingP) reply {
	a, err := s.boundApp(p)
	var began bool
	if err == nil {
		err = s.db.QueryRow(`SELECT ? >= coalesce(approved_at, created_at) FROM pending WHERE id=?`, a.UpdatedAt, row.ID).Scan(&began)
	}
	switch {
	case err != nil:
	case !began && (p.Name == "app.restart" || p.Name == "app.stop" && a.State == "running"):
		err = errors.New("rootd stopped before it began")
	case p.Name != "app.stop" && !s.appLive(a):
		err = errors.New("the app's pod did not run when rootd started again")
	}
	if err != nil {
		return s.result(row.ID, p, "failed", floor(ops.EffectFailed, "", p.Name), nil, err.Error())
	}
	if p.Name != "app.stop" {
		if err := s.setRunning(a); err != nil {
			return reply{"ok": false, "id": row.ID, "state": "executing", "retry": true, "error": err.Error()}
		}
		s.watchApp(a, s.appGen(a.M, true))
	}
	return s.result(row.ID, p, "executed", ops.Denial{}, nil, "")
}

// boundApp is the live app P binds: by its M, which no other app ever gets, and P's agent's, with the name P has. A human's
// P has no task, so nothing here asks for one. An app that is gone is accounts.ErrNoApp.
func (s *server) boundApp(p pendingP) (accounts.App, error) {
	name := appOf(p.Name, p.args, p.bound)
	a, err := accounts.AppByM(s.db, int(num(p.bound, "appId")))
	if err == nil && (a.Owner != p.Agent || a.Name != name) {
		err = accounts.ErrNoApp
	}
	if err != nil {
		return a, fmt.Errorf("app %s: not the app P binds (%w)", name, err)
	}
	return a, nil
}

// appOf is the app that an op moves or writes to, by its name, or "" for any other op: the op holds that app's lock.
func appOf(op string, args, bound map[string]any) string {
	switch op {
	case "app.deploy", "app.start", "app.stop", "app.restart", "app.rollback", "app.remove":
		return str(args, "app")
	case "file.write":
		return str(bound, "app") // its path's app; a test box's test effect has none
	}
	return ""
}

// appLockKey is an app's lock (appLocks): its owner's name and its own, so a deploy has it before the app has an M.
//
// One lock per app (§5.2, #752): a deploy, rollback, removal, start, stop, restart or file.write of it holds the lock from
// before its re-check through its RESULT, so none sees another's half. It is taken in executeRow (appHold), for a run op
// (appRunHold), and where a sweep or a start of rootd's settles one (reconcileRow). No executor takes it: a Reconcile also
// runs for an effect that ended unknown, in the lock its op still holds. It comes before agentMu, so agent.remove,
// which holds that throughout, waits for no app.
func appLockKey(agent, app string) string { return agent + "/" + app }

// appHold is an approved app op's lock. It waits for as long as the op that has it runs.
func (s *server) appHold(p pendingP) (unlock func()) {
	app := appOf(p.Name, p.args, p.bound)
	if app == "" {
		return func() {}
	}
	unlock = s.appLocks.lock(appLockKey(p.Agent, app))
	s.testAppHold(p.Name)
	return unlock
}

// appRunHold is a run app op's lock, waited for up to appWait: past it the op is BUSY, with no row and no INTENT, and the
// task sends it again (§5.2). A deploy runs unsigned only while its context is the one that the app's row records: when
// what it waited for was a signed deploy or a rollback, it would build what no human signed since, and is BUSY too.
func (s *server) appRunHold(op string, c *bindCtx, b binding) (unlock func(), rep reply) {
	unlock = s.appLocks.lockWithin(appLockKey(c.row.agent, appOf(op, b.args, b.bound)), appWait)
	if unlock == nil {
		return nil, denyBecause(floor(ops.Busy, "", op), "floor.app_lock", "the app's build or another op on it runs")
	}
	s.testAppHold(op)
	if op == "app.deploy" {
		if row, err := s.deployedRow(c.res.app.M); err != nil || row.ctx != str(b.bound, "casDigest") {
			unlock()
			return nil, denyBecause(floor(ops.Busy, "", op), "floor.app_moved", fmt.Sprintf("the app's context is %s now (%v)", row.ctx, err))
		}
	}
	return unlock, nil
}

// testAppHold is AGENTBOX_TEST_APP_HOLD: while its file exists, an app op waits once it has its app's lock (test VMs only).
func (s *server) testAppHold(op string) {
	HoldWhile(s.cfg.AppHold, op+" holds its app's lock (AGENTBOX_TEST_APP_HOLD)")
}

// appGen counts each app's starts and stops in this rootd: a watch that sees its pod go down acts only if no start or
// stop came since its own start.
func (s *server) appGen(m int, bump bool) int64 {
	s.appGensMu.Lock()
	defer s.appGensMu.Unlock()
	if s.appGens == nil {
		s.appGens = map[int]int64{}
	}
	if bump {
		s.appGens[m]++
	}
	return s.appGens[m]
}

// appCtlWait bounds a systemctl call in an app's user manager: a first pod builds podman's infra image.
const appCtlWait = 3 * time.Minute

// appCtl runs systemctl in app a's user manager, for at most appCtlWait.
func (s *server) appCtl(a accounts.App, args ...string) ([]byte, error) {
	argv := append([]string{"--user", "-M", a.User() + "@"}, args...)
	if s.cfg.Systemctl != nil {
		return s.cfg.Systemctl(argv...)
	}
	ctx, cancel := context.WithTimeout(context.Background(), appCtlWait)
	defer cancel()
	out, err := exec.CommandContext(ctx, "systemctl", argv...).CombinedOutput()
	if err != nil {
		return out, fmt.Errorf("systemctl %s: %v: %s", strings.Join(argv, " "), err, bytes.TrimSpace(out))
	}
	return out, nil
}

// cgroupRoot is the cgroup2 root, /sys/fs/cgroup on the box.
func (s *server) cgroupRoot() string {
	if s.cfg.Tasks.Cgroup != "" {
		return s.cfg.Tasks.Cgroup
	}
	return "/sys/fs/cgroup"
}

// unitCgroup is the cgroup of unit in app a's user manager.
func (s *server) unitCgroup(a accounts.App, unit string) string {
	return filepath.Join(s.cgroupRoot(), task.UnitCgroup(strconv.Itoa(a.UID()), unit))
}

// appLive reports whether app a's app container has a process: app.status's live state, from the cgroups only.
func (s *server) appLive(a accounts.App) bool {
	p, _ := populated(s.unitCgroup(a, apprun.AppUnit(a)))
	return p
}

// appState is app.status's state (§5.3): the row's, but from the cgroups where they say otherwise. A running row
// whose app container has no process is failed (its watch settles the row), and a stopped or failed one whose app
// container runs is running.
func (s *server) appState(a accounts.App) string {
	live := s.appLive(a)
	switch {
	case a.State == "running" && !live:
		return "failed"
	case (a.State == "stopped" || a.State == "failed") && live:
		return "running"
	}
	return a.State
}

// appRun is the root of the apps' run dirs, apprun.RunDir on the box.
func (s *server) appRun() string {
	if s.cfg.AppRun != "" {
		return s.cfg.AppRun
	}
	return apprun.RunDir
}

// appUnits is app a's Quadlet dir (apprun.QuadletDir on the box).
func (s *server) appUnits(a accounts.App) string {
	if s.cfg.AppUnits != "" {
		return filepath.Join(s.cfg.AppUnits, a.User())
	}
	return apprun.QuadletDir(a)
}

// appExec is the command of an app's image, as its last start read it from podman (exec.json in its image store):
// what rootd's start rewrites the units with before any user manager runs.
type appExec struct {
	Image string `json:"image"`
	Argv  string `json:"argv"`
}

// readArgv is app a's image command: from podman, as the app, when podman is given (a start); else the one exec.json
// kept for the row's image, or "". podman's is kept in exec.json.
func (s *server) readArgv(a accounts.App, podman bool) (string, error) {
	p := filepath.Join(s.appImages(a), "exec.json")
	if !podman {
		var e appExec
		if b, err := os.ReadFile(p); err == nil && json.Unmarshal(b, &e) == nil && e.Image == a.Image {
			return e.Argv, nil
		}
		return "", nil
	}
	var out bytes.Buffer
	if err := s.podmanFn()(context.Background(), a, "", &capWriter{w: &out, left: 3 * apprun.MaxArgv}, "image", "inspect", "--format",
		"{{json .Config}}", a.Image); err != nil {
		return "", err
	}
	var c struct{ Entrypoint, Cmd []string }
	if err := json.Unmarshal(out.Bytes(), &c); err != nil {
		return "", fmt.Errorf("podman image inspect %s: %v", a.Image, err)
	}
	argv, err := apprun.Argv(c.Entrypoint, c.Cmd)
	if err != nil {
		return "", err
	}
	b, _ := json.Marshal(appExec{Image: a.Image, Argv: argv})
	return argv, replaceFile(p, b, 0o600)
}

// writeUnits writes app a's Quadlet files, root's 0644 in its root-owned Quadlet dir, 0755 for the app's generator,
// whatever rootd's umask (0077): all three with argv, or the pod alone with argv "" (a stop, or a start of rootd's that
// has no command kept for the image). running gives the pod its [Install], which the row's state decides.
func (s *server) writeUnits(a accounts.App, argv string, running bool) error {
	dir := s.appUnits(a)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	if err := os.Chmod(dir, 0o755); err != nil {
		return err
	}
	files := map[string]string{}
	if argv != "" {
		fs, err := apprun.Files(apprun.Spec{App: a, Image: a.Image, Port: a.Port, Argv: argv, Running: running})
		if err != nil {
			return err
		}
		files = fs
	} else {
		files[a.User()+".pod"] = apprun.Pod(a, running)
	}
	for name, text := range files {
		if err := replaceFile(filepath.Join(dir, name), []byte(text), 0o644); err != nil {
			return err
		}
	}
	return nil
}

// appDirs makes app a's run dirs before a start (§2.1): RunDir/<M>, root's 0711, and in/ in it, app-<M>'s with group
// agentbox-ingress, 2750, so the shim's 0660 socket gets that group. in/ is made in its parent's fd with no-follow
// calls (makeTaskDir), after anything at the path went. A dir already there as made stays: a pod that runs (at boot
// its [Install] started it before rootd's start of it) has its shim's bind mount on it.
func (s *server) appDirs(a accounts.App) error {
	gid, ok := lookupGID("agentbox-ingress")
	if !ok {
		return errors.New("no group agentbox-ingress")
	}
	d := filepath.Join(s.appRun(), strconv.Itoa(a.M))
	in := filepath.Join(d, "in")
	if dirAs(d, 0, 0o711) && dirAs(in, uint32(a.UID()), 0o750|fs.ModeSetgid) {
		return nil
	}
	if err := rmtree.Remove(d); err != nil { // it follows no link
		return err
	}
	if err := os.Mkdir(d, 0o711); err != nil {
		return err
	}
	if err := os.Chmod(d, 0o711); err != nil {
		return err
	}
	return s.makeDir(in, a.User(), gid)
}

// dirAs reports whether p is a dir, not a link, with mode and, as root, owner uid.
func dirAs(p string, uid uint32, mode fs.FileMode) bool {
	fi, err := os.Lstat(p)
	if err != nil || !fi.IsDir() || fi.Mode()&(fs.ModePerm|fs.ModeSetgid) != mode&(fs.ModePerm|fs.ModeSetgid) {
		return false
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	return ok && (os.Geteuid() != 0 || st.Uid == uid)
}

// makeDir is the task config's MakeDir (makeTaskDir on the box).
func (s *server) makeDir(p, owner string, gid uint32) error {
	if s.tasks != nil && s.tasks.cfg.MakeDir != nil {
		return s.tasks.cfg.MakeDir(p, owner, gid)
	}
	return makeTaskDir(p, owner, gid)
}

// appLog makes the app container's log, logs/app.log in its image store, the app's 0600, which conmon appends to as
// the app; logs/ stays root's, 0711, so the app can neither list it nor swap its file.
func (s *server) appLog(a accounts.App) error {
	logs := filepath.Join(s.appImages(a), "logs")
	if err := os.Mkdir(logs, 0o711); err != nil && !errors.Is(err, fs.ErrExist) {
		return err
	}
	if err := os.Chmod(logs, 0o711); err != nil {
		return err
	}
	f, err := os.OpenFile(filepath.Join(logs, "app.log"), os.O_WRONLY|os.O_CREATE|os.O_APPEND|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()
	if fi, err := f.Stat(); err != nil || !fi.Mode().IsRegular() {
		return fmt.Errorf("%s/app.log: not a regular file (%v)", logs, err)
	}
	if os.Geteuid() == 0 {
		if err := f.Chown(a.UID(), a.UID()); err != nil {
			return err
		}
	}
	return f.Chmod(0o600)
}

// appIngress is the ingress before an app's start (§2.1): agentbox-accounts.service writes each live app's socket
// drop-in and starts its socket, then the port tuples, rows first. It holds agentMu, as every account step does: an
// agent.add or agent.remove whose systemctl start joined this one's run would find its row unread and its account undone.
func (s *server) appIngress() error {
	s.agentMu.Lock()
	defer s.agentMu.Unlock()
	if s.applyOS != nil {
		if err := s.applyOS(); err != nil {
			return fmt.Errorf("%s: %v", accounts.Unit, err)
		}
	}
	if err := syncAppPorts(s.db, s.admins); err != nil {
		return fmt.Errorf("port_allow rows: %v", err)
	}
	return s.refillFW()
}

// refillFW makes the exact sets match rootd.db (fw.Refill): the tuples syncAppPorts wrote.
func (s *server) refillFW() error {
	if s.refillPorts != nil {
		return s.refillPorts()
	}
	return fw.Refill(s.db)
}

// appStart is app a's start (§4.2). A serve entry its row doesn't sign for goes first (§5.4): the app doesn't start while
// a deploy's dropped entry may still serve it where no human wants it now. Then appResume.
func (s *server) appStart(a accounts.App) error {
	if a.Image == "" {
		return fmt.Errorf("%s has no image: deploy it first", a.User())
	}
	if err := s.serveRemove(a.M); err != nil {
		return s.appNotUp(a, err)
	}
	return s.appResume(a)
}

// appResume starts app a with its serve entries as they are: the ingress (appIngress), then appUp. A deploy that failed
// starts the image the app keeps with it.
func (s *server) appResume(a accounts.App) error {
	if err := s.appIngress(); err != nil {
		return s.appNotUp(a, err)
	}
	return s.appUp(a)
}

// appNotUp is a start of app a that failed (cause) before it started the units. It is the app's failure, with a struct
// of its own, since the units still show an earlier stop's end. But an app whose pod runs keeps running, watched.
func (s *server) appNotUp(a accounts.App, cause error) error {
	if s.appLive(a) {
		s.watchApp(a, s.appGen(a.M, true))
		return cause
	}
	return s.appFailure(a, cause, onfailure.Struct{Result: "other"})
}

// appUp starts app a's pod: its user manager, the pause check (appPause, as before a build's podman calls), its image's
// command (podman image inspect, as the app), its three Quadlet files with [Install], its run dirs, its egress
// (egressOn) and its log, a stop of agentbox-ingress@M, then a reload and its three units, whose start ends only once
// app-exec and app-shim both passed the boundary check. Only then does the row say running, and the watch begins. A
// start that fails is the app's failure (appFailure, appNotUp): failed, stopped, alerted on and queued for triage. The
// ingress instance binds in/ when a connection starts it, and one started while the app was down (at boot before rootd,
// say) has none: after the stop the next connection starts one that binds this start's dir. A start of a running app
// drops its open connections.
func (s *server) appUp(a accounts.App) error {
	gen := s.appGen(a.M, true)
	argv, err := s.appArgv(a)
	if err == nil {
		err = s.writeUnits(a, argv, true)
	}
	if err == nil {
		err = s.appDirs(a)
	}
	if err == nil {
		err = s.egressOn(a)
	}
	if err == nil {
		err = s.appLog(a)
	}
	if err == nil {
		_, err = s.systemctl("stop", a.IngressService())
	}
	if err == nil {
		_, err = s.appCtl(a, "daemon-reload")
	}
	if err != nil {
		return s.appNotUp(a, err)
	}
	units := apprun.Units(a)
	// Quadlet gives the pod's unit Restart=on-failure, and systemd's limit of 5 starts in 10 s is what ends its restarts of a
	// pod that can't start. The limit must not refuse this start for the ones before it
	s.appCtl(a, append([]string{"reset-failed"}, units...)...)
	if err := s.inPart(a, func() error { _, err := s.appCtl(a, append([]string{"start"}, units...)...); return err }); err != nil {
		return s.appFailure(a, err, s.appStruct(a))
	}
	if err := s.setRunning(a); err != nil {
		return err
	}
	a.State = "running"
	log.Printf("%s's app %s (%s) runs image %s", a.Owner, a.Name, a.User(), a.Image)
	s.watchApp(a, gen)
	return nil
}

// appArgv is the command of app a's image as podman, which must have the image, reports it to the app: its user manager
// started and the pause check made first, as before any podman call of an app's.
func (s *server) appArgv(a accounts.App) (string, error) {
	err := s.appUserStart(a)
	if err == nil {
		err = s.appPause(a)
	}
	if err != nil {
		return "", err
	}
	return s.readArgv(a, true)
}

// setRunning moves app a's row to running. A row that says so already keeps its updated_at, when the app last moved:
// Reconcile tells by it whether a stop or restart began, and appsUp starts each running app before the sweep asks.
func (s *server) setRunning(a accounts.App) error {
	_, err := s.db.Exec(`UPDATE apps SET state='running', updated_at=? WHERE m=? AND state NOT IN ('running','retired')`, s.clock().UnixMilli(), a.M)
	return err
}

// appUserStart starts app a's user manager, which its linger starts at its own pace (stopBuildUnits'), but not for an app
// that agent.remove retired while the caller waited for agentMu: its user is gone, and its user@ would stay failed.
func (s *server) appUserStart(a accounts.App) error {
	if _, err := accounts.LookupApp(s.db, a.OwnerN, a.Name); err != nil {
		return err
	}
	_, err := s.systemctl("start", "user@"+strconv.Itoa(a.UID())+".service")
	return err
}

// appStop is app.stop's effect: its egress off (egressOff), then the row out of running, so no watch takes the stop for
// a failure, then appDown.
func (s *server) appStop(a accounts.App) error {
	s.egressOff(a)
	if _, err := s.db.Exec(`UPDATE apps SET state='stopped', updated_at=? WHERE m=? AND state IN ('running','failed')`, s.clock().UnixMilli(), a.M); err != nil {
		return err
	}
	return s.appDown(a)
}

// appDown stops app a's pod: its pod file without [Install], a reload, its three units and its ingress service, then,
// once the units' cgroups are empty, its run dirs (§2.1). A pod that isn't there stops as one that is: systemctl's
// refusal counts only while a unit still has a process. Its caller has had the app's egress off first (egressOff).
func (s *server) appDown(a accounts.App) error {
	s.appGen(a.M, true)
	if err := s.writeUnits(a, "", false); err != nil {
		return err
	}
	_, rerr := s.appCtl(a, "daemon-reload")
	units := apprun.Units(a)
	_, serr := s.appCtl(a, append([]string{"stop"}, units...)...)
	if _, err := s.systemctl("stop", a.IngressService()); err != nil {
		log.Printf("%s: its ingress service: %v", a.User(), err)
	}
	backstop := time.Now().Add(appStopWait)
	for _, u := range units {
		if waitEmpty(s.unitCgroup(a, u), backstop) != "" {
			return fmt.Errorf("%s: %s still has processes %v after its stop (%v, %v)", a.User(), u, appStopWait, rerr, serr)
		}
	}
	return rmtree.Remove(filepath.Join(s.appRun(), strconv.Itoa(a.M)))
}

// appFailure is app a's pod going down when no stop of rootd's made it: its start failed (cause), or its watch saw a
// unit end; st is the struct of the unit that ended (appStruct). Its egress goes off, the row moves to failed and the
// pod stops (appDown); then ALERT app_failed{app}, the owner's triage row with st (queueApp, #755), and an ntfy alert,
// at most one an hour for each app (taskAlert). It returns the start's error. An app that a removal retired meanwhile is
// no failure: its account step ends the pod, and only its run dirs are left to go.
func (s *server) appFailure(a accounts.App, cause error, st onfailure.Struct) error {
	if errors.Is(cause, errPartFull) {
		st.Result = "oom-kill" // systemd knows it only as a signal, or not at all when no unit had started
	}
	s.egressOff(a)
	res, err := s.db.Exec(`UPDATE apps SET state='failed', updated_at=? WHERE m=? AND state!='retired'`, s.clock().UnixMilli(), a.M)
	if err != nil {
		log.Printf("%s's row: %v", a.User(), err)
	} else if n, err := res.RowsAffected(); err == nil && n == 0 {
		s.dropRunDirs(a)
		return fmt.Errorf("%s did not start: a removal retired it: %v", a.User(), cause)
	}
	log.Printf("ALERT app_failed: %s's app %s (%s): %v (%s, exit %d, signal %d)", a.Owner, a.Name, a.User(), cause, st.Result, st.ExitCode, st.Signal)
	if err := s.appDown(a); err != nil {
		log.Printf("%s: its stop after the failure: %v", a.User(), err)
	}
	if err := s.audit(map[string]any{"type": "ALERT", "reason": "app_failed", "app": a.User()}); err != nil {
		log.Printf("ALERT app_failed of %s not audited: %v", a.User(), err)
	}
	queued, err := s.queueApp(int64(a.M), st)
	if err != nil {
		log.Printf("%s: triage: %v", a.User(), err)
	}
	msg := fmt.Sprintf("%s's app %s (%s) failed: %s, exit code %d, signal %d. rootd stopped it; it starts again with app.start or a deploy.",
		a.Owner, a.Name, a.User(), st.Result, st.ExitCode, st.Signal)
	if st.ExitCode == apprun.ExitBoundary {
		// the app's own exit status can be 78 too, once it runs
		msg += " Exit 78 is the network boundary check's (the pod had a way out, and none of the app's code ran), unless the app itself exits with 78: its log says which."
	}
	if queued {
		msg += " Its triage task is queued."
	}
	// its agent can start it again and again, unsigned and tainted, so its failures can't fill the outbox or the phone
	s.taskAlert(a.User(), "app_failed", "agentbox: app", msg+" More of this app's failures in the next hour send no alert.")
	return fmt.Errorf("%s did not start: %w", a.User(), cause)
}

// dropRunDirs removes app a's run dirs: the app is down, or a removal retired it.
func (s *server) dropRunDirs(a accounts.App) {
	if err := rmtree.Remove(filepath.Join(s.appRun(), strconv.Itoa(a.M))); err != nil {
		log.Printf("%s: its run dirs: %v", a.User(), err)
	}
}

// appStruct is the onfailure struct of the app's unit that ended (#755): its app container's, or its shim's when
// that one failed and the app's didn't. A unit systemd can't show is result other.
func (s *server) appStruct(a accounts.App) onfailure.Struct {
	out, err := s.appCtl(a, "show", "--timestamp=us+utc", "-p", onfailure.Props, apprun.AppUnit(a), apprun.ShimUnit(a))
	var us []onfailure.Unit
	if err == nil {
		us, err = onfailure.ParseShow(out)
	}
	if err != nil || len(us) == 0 {
		log.Printf("%s: its units' state: %v", a.User(), err)
		return onfailure.Struct{Result: "other"}
	}
	u := us[0]
	if i := slices.IndexFunc(us, func(u onfailure.Unit) bool { return u.ActiveState == "failed" }); i >= 0 {
		u = us[i]
	}
	result := "other"
	if slices.Contains(onfailure.Results, u.Result) && u.Result != "restart" {
		result = u.Result
	}
	return onfailure.StructOf(u, result)
}

// watchApp watches running app a's two containers from its start gen: once either one's cgroup is empty, and no start
// or stop came since, under the app's lock, a row that still says running is the app's failure, and an app that a
// removal retired loses its run dirs. It reads the cgroups each second: inotify would take two of root's 128 instances
// for as long as the app runs.
func (s *server) watchApp(a accounts.App, gen int64) {
	if s.noAppWatch {
		return
	}
	cgs := []string{s.unitCgroup(a, apprun.AppUnit(a)), s.unitCgroup(a, apprun.ShimUnit(a))}
	go func() {
		var manager onfailure.Unit
		for ; ; time.Sleep(time.Second) {
			if s.appGen(a.M, false) != gen {
				return
			}
			p0, _ := populated(cgs[0])
			p1, _ := populated(cgs[1])
			if p0 && p1 {
				continue
			}
			out, err := s.systemctl("show", "-p", "Id,ActiveState,Result", "user@"+strconv.Itoa(a.UID())+".service")
			if us, perr := onfailure.ParseShow(out); err == nil && perr == nil && len(us) == 1 {
				manager = us[0]
				break
			}
		}
		defer s.appLocks.lock(appLockKey(a.Owner, a.Name))()
		cur, err := accounts.LookupApp(s.db, a.OwnerN, a.Name)
		switch {
		case s.appGen(a.M, false) != gen:
			return
		case errors.Is(err, accounts.ErrNoApp), err == nil && cur.M != a.M: // retired: the removal ended its pod
			s.egressOff(a) // a start under way at the removal turned it on again
			s.dropRunDirs(a)
			return
		case err != nil || cur.State != "running":
			return
		}
		// A pod whose user manager was told to stop did not end on its own: a shutdown stops each user@ before rootd, and
		// rootd's own stop or restart stops the user@ units that Require it, while rootd still watches. systemd sets the
		// manager's state and Result before it ends the pod, so the first look tells: success, or timeout when the stop took
		// longer than Ubuntu gives a user manager, 5 s, and systemd killed it. Any other Result is a manager that was killed
		// or crashed, and took the pod with it
		switch {
		case manager.ActiveState == "active" || manager.ActiveState == "reloading":
			s.appFailure(cur, errors.New("a container of its pod ended"), s.appStruct(cur))
		case manager.Result != "success" && manager.Result != "timeout":
			s.appFailure(cur, errors.New("its user manager was killed"), onfailure.Struct{Result: "other"})
		default:
			log.Printf("%s's pod stopped with its user manager: its row stays running, and its pod starts with the manager", cur.User())
		}
	}()
}

// appsUp is rootd's app step after READY=1, in the background: the teardowns that a removal left in the queue (#752), then
// each live app in turn, under its lock, its pod started (appUp) when its row says running, and stopped (appDown) when it
// doesn't and its app container still runs. A serve entry that a crash in a deploy left goes first, as in appStart.
// At boot a running app's [Install] has started its pod as its user manager came up, and the start finds it running.
// While the quota fence is up it waits: the fence freezes the apps' user managers and lets none start, and a start with
// no answer from one would fail an app that runs.
func (s *server) appsUp() {
	for s.fenced.Load() {
		time.Sleep(fencePoll)
	}
	if err := s.teardownQueued(); err != nil {
		log.Printf("apps at start: a removed app's teardown: %s; rootd's next start runs it again", escaped(err.Error()))
	}
	apps, err := accounts.ListApps(s.db)
	if err != nil {
		log.Printf("apps at start: %v", err)
		return
	}
	ingress := false
	for _, a := range apps {
		if !a.Live() || a.State != "running" && !s.appLive(a) {
			continue
		}
		for s.fenced.Load() || s.appUserStart(a) != nil && s.fenced.Load() { // it may come up again before the start
			time.Sleep(fencePoll)
		}
		unlock := s.appLocks.lock(appLockKey(a.Owner, a.Name))
		cur, err := accounts.LookupApp(s.db, a.OwnerN, a.Name)
		switch {
		case err != nil || cur.M != a.M:
		case cur.State == "running":
			if !ingress {
				if err = s.appIngress(); err != nil {
					log.Printf("apps at start: ingress: %v", err)
				}
				ingress = true
			}
			if err = s.serveRemove(cur.M); err == nil {
				err = s.appUp(cur)
			} else {
				err = s.appNotUp(cur, err)
			}
		default:
			s.egressOff(cur)
			err = s.appDown(cur)
		}
		unlock()
		if err != nil {
			log.Printf("apps at start: %s: %v", a.User(), err)
		}
	}
}

// reconcileApps is rootd's app step before READY=1 (§4.2): every live app's Quadlet files rewritten from its row, with
// the command its last start kept, and the shim root. No user manager runs yet at boot, so nothing here calls
// systemctl; appsUp does, after READY=1. A running app's run dirs, egress list and log are made here, for its [Install]
// start and the proxy's, and any other app's go: an op, or a removal, that rootd's stop cut off can leave them. A
// running app with no command kept for the row's image (a deploy recorded it, and rootd stopped before its start) gets
// no [Install]: the boot would start the container files of the image before, and appsUp's start would find them
// running. appsUp writes all three and starts it.
func (s *server) reconcileApps() {
	if err := apprun.EnsureShimRoot(s.shimRoot()); err != nil {
		log.Printf("apps at start: %s: %v", s.shimRoot(), err)
	}
	apps, err := accounts.ListApps(s.db)
	if err != nil {
		log.Printf("apps at start: %v", err)
		return
	}
	if slices.ContainsFunc(apps, accounts.App.Live) {
		ownPodman()
	}
	for _, a := range apps {
		if a.State != "running" {
			if err := resolve.RemoveAppList(s.cfg.EgressDir, a.M); err != nil {
				log.Printf("apps at start: %s: its egress list: %v", a.User(), err)
			}
			if !s.appLive(a) {
				s.dropRunDirs(a)
			}
		}
		if !a.Live() || a.Image == "" {
			continue
		}
		argv, _ := s.readArgv(a, false)
		running := a.State == "running" && argv != ""
		err := s.writeUnits(a, argv, running)
		if err == nil && running {
			if err = s.appDirs(a); err == nil {
				err = s.egressReady(a)
			}
			if err == nil {
				err = s.appLog(a)
			}
		}
		if err != nil {
			log.Printf("apps at start: %s: %v", a.User(), err)
		}
	}
}

// shimRoot is apprun.ShimRoot on the box.
func (s *server) shimRoot() string {
	if s.cfg.AppUnits != "" {
		return filepath.Join(s.cfg.AppUnits, "shim-root")
	}
	return apprun.ShimRoot
}

// syncAppPorts makes port_allow's app rows match the live apps (§6.1): for each, 0 . <45000+M> and one tuple per
// agentbox-admin member, and no row for a port of an app that is gone. Rows first: rootd's refill then puts them in nft.
func syncAppPorts(db *sql.DB, admins func() ([]int, error)) error {
	if admins == nil {
		admins = adminUIDs
	}
	uids, err := admins()
	if err != nil {
		return err
	}
	apps, err := accounts.ListApps(db)
	if err != nil {
		return err
	}
	want := map[string]bool{}
	for _, a := range apps {
		if !a.Live() {
			continue
		}
		for _, u := range append([]int{0}, uids...) {
			want[fmt.Sprintf("%d . %d", u, a.IngressPort())] = true
		}
	}
	tx, err := db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	rows, err := tx.Query(`SELECT element FROM set_elements WHERE set_name='port_allow'`)
	if err != nil {
		return err
	}
	var drop []string
	have := map[string]bool{}
	for rows.Next() {
		var e string
		if err := rows.Scan(&e); err != nil {
			rows.Close()
			return err
		}
		have[e] = true
		if _, p, ok := strings.Cut(e, " . "); ok && appPort(p) && !want[e] {
			drop = append(drop, e)
		}
	}
	rows.Close()
	for _, e := range drop {
		if _, err := tx.Exec(`DELETE FROM set_elements WHERE set_name='port_allow' AND element=?`, e); err != nil {
			return err
		}
	}
	for e := range want {
		if !have[e] {
			if _, err := tx.Exec(`INSERT INTO set_elements VALUES ('port_allow', ?, NULL)`, e); err != nil {
				return err
			}
		}
	}
	return tx.Commit()
}

// appPort reports whether p is an app's ingress port, 45001 to 45999.
func appPort(p string) bool {
	n, err := strconv.Atoi(p)
	return err == nil && n > 45000 && n <= 45000+ops.MaxApp
}

// adminUIDs are the agentbox-admin members' uids on the box (adminUIDsFrom).
func adminUIDs() ([]int, error) { return adminUIDsFrom("/etc/group", "/etc/passwd") }

// adminUIDsFrom reads the agentbox-admin members' uids from the group and passwd files: the group's member list, and
// each user whose primary group it is, each once, sorted. No such group is no admin.
func adminUIDsFrom(group, passwd string) ([]int, error) {
	gid, names := "", map[string]bool{}
	if err := eachLine(group, func(f []string) {
		if len(f) == 4 && f[0] == "agentbox-admin" {
			gid = f[2]
			for _, n := range strings.Split(f[3], ",") {
				if n != "" {
					names[n] = true
				}
			}
		}
	}); err != nil || gid == "" {
		return nil, err
	}
	var uids []int
	err := eachLine(passwd, func(f []string) {
		if len(f) >= 4 && (names[f[0]] || f[3] == gid) {
			if u, err := strconv.Atoi(f[2]); err == nil && !slices.Contains(uids, u) {
				uids = append(uids, u)
			}
		}
	})
	slices.Sort(uids)
	return uids, err
}

// eachLine calls f with each line of the colon-separated file p, split.
func eachLine(p string, f func([]string)) error {
	fh, err := os.Open(p)
	if err != nil {
		return err
	}
	defer fh.Close()
	sc := bufio.NewScanner(fh)
	for sc.Scan() {
		f(strings.Split(sc.Text(), ":"))
	}
	return sc.Err()
}
