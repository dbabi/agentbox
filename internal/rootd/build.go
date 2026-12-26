package rootd

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"agentbox/internal/appspec"
	"agentbox/internal/image"
	"agentbox/internal/ops"
	"agentbox/internal/rootd/accounts"
	"agentbox/internal/rootd/cas"
	"agentbox/internal/seccomp"
	"agentbox/internal/task"
)

// app.deploy's build (ARCHITECTURE.md §4.2, §5.3, #748): once a deploy's INTENT is ACKed, rootd builds exactly the
// context P binds, cas/ctx/<casDigest>, offline and rootless as app-<M>, checks the image podman built as it checks
// every image it hands to podman, and only then records it on the app's row. The build never reads the workspace.

const (
	buildMax  = time.Hour        // a build unit's RuntimeMaxSec: a hung build ends, and frees its app
	podmanMax = 10 * time.Minute // RuntimeMaxSec of any other podman call: a load or save of an image up to 8 GiB, an inspect, an rmi
	// logMax is how much of a build's output logs/build.log keeps. shortcut: it keeps the first 16 MiB; keep the tail
	// if a build's error ever falls past it.
	logMax   = 16 << 20
	buildTag = "localhost/agentbox-build" // the name each build gives its image, so rootd can read podman's id back
)

var reHex64 = regexp.MustCompile(`^[0-9a-f]{64}$`)

// podmanRun runs podman with args as app a, through its user manager (podmanArgv), stdout and stderr to out (nil:
// discarded). unit names a build's unit; "" for the other calls.
type podmanRun func(ctx context.Context, a accounts.App, unit string, out io.Writer, args ...string) error

// podmanArgv is the systemd-run argv of a podman call as app a: in its user manager, so its pause process lands
// there (§4.2), with its output on systemd-run's own (--pipe), bounded by RuntimeMaxSec. A build's unit stops as a
// task's does (task.Argv), and holds every RUN container: podman runs in its subgroup build (Delegate=yes,
// DelegateSubgroup=build), and with --cgroup-manager=cgroupfs crun makes each RUN's cgroup next to its own, inside
// the unit. podman's default, a scope systemd makes in app.slice, would outlive the unit: so its stop, RuntimeMaxSec
// and an OOM kill (OOMPolicy=kill) end every process the build started. podman stages each image it loads, commits or
// saves in TMPDIR, by default the host's /var/tmp, outside every qgroup (§4.1): TMPDIR is the app's own store, so
// those copies count in its owner's 1/N.
//
// The call shares the app's part of RAM with the app's pod, and must never be why the kernel ends the pod (#926). left,
// what the part has left (appMem), is its MemoryMax=, 0 for none: a call that needs more is ended in its own cgroup, and
// waits for the disk before that, as the slice does (inPart). If the app grows meanwhile and the part fills up,
// OOMScoreAdjust= has the kernel end podman, however little it holds: 1000 counts as a whole part more, and the pod's
// units have 0 (apprun.Files). But not for ps: it makes the pause process (appPause), which keeps the value and would be
// the first to go whenever the part is full.
func podmanArgv(a accounts.App, unit string, left uint64, args ...string) []string {
	max := podmanMax
	if unit != "" {
		max = buildMax
	}
	argv := []string{"systemd-run", "--user", "-M", a.User() + "@", "--pipe", "--wait", "--collect", "--quiet",
		"-p", "RuntimeMaxSec=" + strconv.Itoa(int(max.Seconds())), "--setenv=TMPDIR=" + a.Storage()}
	if left > 0 {
		argv = append(argv, "-p", "MemoryMax="+strconv.FormatUint(left, 10), "-p", "MemoryHigh="+highUnder(left))
	}
	if args[0] != "ps" {
		argv = append(argv, "-p", "OOMScoreAdjust=1000")
	}
	if unit == "" {
		return append(append(argv, task.Podman), args...)
	}
	argv = append(argv, "--unit="+unit, "-p", "Delegate=yes", "-p", "DelegateSubgroup=build", "-p", "KillMode=mixed",
		"-p", "OOMPolicy=kill", "-p", "TimeoutStopSec="+strconv.Itoa(int(task.StopTimeout/time.Second)))
	return append(append(argv, task.Podman, "--cgroup-manager=cgroupfs"), args...)
}

// runPodman is podmanRun on the box. A build's stderr goes to its log with its stdout; any other call's stays out of
// its output, a saved archive's above all, and goes into the error.
func (s *server) runPodman(ctx context.Context, a accounts.App, unit string, out io.Writer, args ...string) error {
	max := podmanMax
	if unit != "" {
		max = buildMax
	}
	ctx, cancel := context.WithTimeout(ctx, max+time.Minute) // the unit's own bound, and the client's past it
	defer cancel()
	_, left := s.appMem(a)
	argv := podmanArgv(a, unit, left, args...)
	cmd := exec.CommandContext(ctx, argv[0], argv[1:]...)
	var errb strings.Builder
	cmd.Stdout, cmd.Stderr = out, &capWriter{w: &errb, left: 4096}
	if unit != "" {
		// one pipe for both, so one goroutine writes out: os/exec copies each pipe in a goroutine of its own, and the
		// build's log counts its cap with no lock
		w := &struct{ io.Writer }{out}
		cmd.Stdout, cmd.Stderr = w, w
	}
	if err := cmd.Run(); err != nil {
		if e := strings.TrimSpace(errb.String()); e != "" {
			err = fmt.Errorf("%v: %s", err, e)
		}
		return fmt.Errorf("podman %s as %s: %v", args[0], a.User(), err)
	}
	return nil
}

// stopBuildUnits stops every build unit app a's user manager runs: one an earlier rootd started and left (#748). With
// start, as before a build, it starts that user manager first: a new app's linger starts it at its own pace. A
// reconcile at rootd's start must not, as user@ waits for rootd.
func stopBuildUnits(a accounts.App, start bool) error {
	if start {
		if err := runFor(2*time.Minute, "systemctl", "start", "user@"+strconv.Itoa(a.UID())+".service"); err != nil {
			return err
		}
	}
	return runFor(2*time.Minute, "systemctl", "--user", "-M", a.User()+"@", "stop", "agentbox-build-*.service")
}

// podmanFn is how rootd runs podman as an app: each call in the app's part of RAM (inPart), if that has room for one
// (callRoom).
func (s *server) podmanFn() podmanRun {
	run := s.runPodman
	if s.podman != nil {
		run = s.podman
	}
	return func(ctx context.Context, a accounts.App, unit string, out io.Writer, args ...string) error {
		if err := s.callRoom(a); err != nil {
			return fmt.Errorf("podman %s as %s: %w", args[0], a.User(), err)
		}
		return s.inPart(a, func() error { return run(ctx, a, unit, out, args...) })
	}
}

// appSlice is app a's slice's cgroup, whose MemoryMax= is the app's part of RAM (§3.3): its pod and its podman calls run
// in it.
func (s *server) appSlice(a accounts.App) string {
	return filepath.Join(s.cgroupRoot(), "user.slice", fmt.Sprintf("user-%d.slice", a.UID()))
}

// appMem is app a's part of RAM in bytes and what is left of it: less what the slice holds now that the kernel can't
// take back, so not its page cache. Both are 0 while there is no slice, as before a new app's first start, or no limit.
func (s *server) appMem(a accounts.App) (part, left uint64) {
	b, _ := os.ReadFile(filepath.Join(s.appSlice(a), "memory.max"))
	part, err := strconv.ParseUint(strings.TrimSpace(string(b)), 10, 64)
	if err != nil {
		return 0, 0
	}
	m := cgroupKeys(s.appSlice(a), "memory.stat")
	held := m["anon"] + m["shmem"] + m["sock"] + m["kernel"] - m["slab_reclaimable"]
	if held+1<<20 > part { // a full part leaves a call 1 MiB, which ends it at once
		return part, 1 << 20
	}
	return part, part - held
}

// errPartFull is in the error of an app's step that the kernel ended for its part of RAM, or that rootd did not start for it
// (callRoom): EFFECT_FAILED{memory} (failWhat).
var errPartFull = errors.New("the app's part of RAM is full")

// minCall is the least that callRoom takes for room.
const minCall = 8 << 20

// callRoom is nil if app a's part has room for a call into its user manager. For each call, systemd-run -M and systemctl -M
// open a login session in the app's slice first: two processes that hold some 4 MiB, with the OOM score of the pod's own.
// With no room for them the kernel would end the biggest process of the slice, the app (#926). podman needs more than minCall
// anyway.
func (s *server) callRoom(a accounts.App) error {
	if part, left := s.appMem(a); part > 0 && left < minCall {
		return fmt.Errorf("not started, as %w (%d of %d MiB left)", errPartFull, left>>20, part>>20)
	}
	return nil
}

// inPart runs a step of app a that needs memory of the app's part: a podman call, or the start of its pod. The caller has
// the app's lock (appLockKey). When the step fails and the kernel ended a process of the slice meanwhile because the
// slice, or a call's own limit in it, was full, its error is errPartFull too. The slice's counts hold those of all below
// it, a unit's that is gone too; a kill because the whole box is out of RAM raises oom_kill alone.
//
// podman writes an image into the page cache faster than a slow disk takes it, and the kernel can free no such page before
// the disk has it. At memory.max it doesn't wait for the disk, it ends podman. So for the step the slice has a memory.high
// a little below the part (highUnder): past it the kernel takes back what it can from the whole slice, dentries and inodes
// too, which a write to btrfs can't free, and then has whoever takes memory wait. Outside a step a slice has no
// memory.high (accounts.AppSliceDropIn): it would slow an app down that ought to end. systemd doesn't know of this one, so
// its reload sets max again, for what is left of the step.
func (s *server) inPart(a accounts.App, step func() error) error {
	ownPodman()
	if part, _ := s.appMem(a); part > 0 {
		s.partHigh(a, highUnder(part))
		defer s.partHigh(a, "max")
	}
	before := cgroupKeys(s.appSlice(a), "memory.events")
	err := step()
	if err == nil {
		return nil
	}
	if now := cgroupKeys(s.appSlice(a), "memory.events"); now["oom"] > before["oom"] && now["oom_kill"] > before["oom_kill"] {
		part, _ := s.appMem(a)
		err = fmt.Errorf("%w: the kernel ended it, as %w (%d MiB)", err, errPartFull, part>>20)
	}
	return err
}

// ownPodman reads podman's program, so that its pages of the page cache count as rootd's: a page counts in the cgroup that
// read it from the disk. In an app's part these 40 MB would go whenever the part is short, and podman would wait for the
// disk to read them again. Those that are in the page cache stay whose they are, so rootd reads them at its start too,
// before the apps' own starts do (reconcileApps).
func ownPodman() {
	if f, err := os.Open(task.Podman); err == nil {
		io.Copy(io.Discard, f)
		f.Close()
	}
}

// highUnder is the memory.high below a limit of max bytes that has its processes wait for the disk (inPart): a sixteenth
// less, at most 64 MiB.
func highUnder(max uint64) string {
	return strconv.FormatUint(max-min(max/16, 64<<20), 10)
}

// partHigh sets the memory.high of app a's slice. O_NONBLOCK: without it the write takes pages back itself, for as long as
// the app takes them again, and rootd would hang in it.
func (s *server) partHigh(a accounts.App, v string) {
	f, err := os.OpenFile(filepath.Join(s.appSlice(a), "memory.high"), os.O_WRONLY|os.O_TRUNC|syscall.O_NONBLOCK, 0)
	if err == nil {
		_, err = f.WriteString(v)
		f.Close()
	}
	if err != nil && !errors.Is(err, os.ErrNotExist) { // no slice: no process
		log.Printf("%s: memory.high: %v", a.User(), err)
	}
}

// failWhat is the EFFECT_FAILED what of an effect that failed with err.
func failWhat(err error) string {
	if errors.Is(err, errPartFull) {
		return "memory"
	}
	return ""
}

func (s *server) stopBuildsFn() func(accounts.App, bool) error {
	if s.stopBuilds != nil {
		return s.stopBuilds
	}
	return stopBuildUnits
}

// appImages is app a's image store, data/images/app-<M>: root's 0711, but for the app's storage/.
func (s *server) appImages(a accounts.App) string {
	if s.cfg.AppImages != "" {
		return filepath.Join(s.cfg.AppImages, a.User())
	}
	return a.Images()
}

// Recheck is the deploy's re-check, before its INTENT (§5.2): cas/ctx/<casDigest> is there and re-hashes to its
// digest, else STALE{cas_changed}; its Containerfile, rendered with the bases system.info lists now, is the one P binds,
// with the same base digest, else STALE{stale_base} (a bound base left bases.list or lost its archive). While the quota
// fence is up, BUSY: the build writes inside 2/0, and the fence freezes the apps' user managers. A new app still has room
// (appLimit).
func (appDeploy) Recheck(s *server, id string, p pendingP, _ json.RawMessage) reply {
	stale := func(what, why string) reply {
		return s.refusal(id, ops.Deny(ops.Stale, what, ops.Slots{Op: p.Name, By: "floor"}), why)
	}
	if s.fenced.Load() {
		return s.refusal(id, floor(ops.Busy, "", p.Name), "the quota fence is up: no build writes inside 2/0 until the rescan ends")
	}
	if p.bound["new"] == true {
		if full := s.appLimit(s.db, p.Name); full != nil {
			return s.refusal(id, full.d, full.detail)
		}
	}
	digest := str(p.bound, "casDigest")
	if s.cas == nil {
		return stale("cas_changed", "rootd has no content store")
	}
	root, err := s.cas.Open(cas.Ctx, digest)
	if err == nil {
		var got string
		if got, _, err = cas.TreeDigest(root); err == nil && got != digest {
			err = fmt.Errorf("it re-hashes to %s", got)
		}
	}
	if err != nil {
		return stale("cas_changed", "cas/ctx/"+digest+": "+err.Error())
	}
	r, _, err := s.deployBases(root)
	if err == nil && (r.Text != str(p.bound, "containerfile") || r.BaseDigest() != str(p.bound, "baseDigest")) {
		err = errors.New("its render or base digest is not the one P binds")
	}
	if err != nil {
		return stale("stale_base", "the context's Containerfile with the bases listed now: "+err.Error())
	}
	return nil
}

// deployBases renders the Containerfile of the context at root with the bases system.info lists now, and maps each
// base it names, by config digest, to its archive.
func (s *server) deployBases(root string) (appspec.Rendered, map[string]string, error) {
	cf, err := readCopy(root, appspec.ContainerfileFile, appspec.MaxContainerfile)
	if err != nil {
		return appspec.Rendered{}, nil, err
	}
	list, dir, _ := s.basePaths()
	refs, _ := readBases(list)
	configs, archives := map[string]string{}, map[string]string{}
	for _, ref := range refs {
		if c := s.baseReady(ref); c != "" {
			configs[ref.String()] = c
			if archives[c] == "" {
				archives[c] = filepath.Join(dir, ref.Hex()+".tar")
			}
		}
	}
	r, err := appspec.Render(cf, configs)
	if err != nil {
		return r, nil, err
	}
	used := map[string]string{}
	for _, c := range r.Bases {
		used[c] = archives[c]
	}
	return r, used, nil
}

// taskOwner is the N of task's agent, from its registry row's uid: the owner a deploy bound, whatever agent has the
// name now.
func (s *server) taskOwner(task string) (int, error) {
	var uid int
	if err := s.db.QueryRow(`SELECT uid FROM task_registry WHERE task=?`, task).Scan(&uid); err != nil {
		return 0, fmt.Errorf("task %s: %v", task, err)
	}
	return uid - accounts.UIDBase, nil
}

// Effect is the deploy's build, once its INTENT is ACKed, in this order (§5.3): a new app gets its M (deployApp); a
// redeploy of the deployed casDigest builds nothing; the build (buildApp); then the old pod's stop, the serve write and
// the recording transaction (deployServe), and the start (appStart), which first removes the entry the deploy dropped. A
// failed build or serve write keeps the app's image, and a new app whose first build fails keeps its M, failed.
// Refusals of the image check are EFFECT_FAILED{image_*} to the agent, with the IMAGE_* code in the detail for the
// human; a deploy that finds the app's part of RAM full is EFFECT_FAILED{memory} (inPart, callRoom).
func (appDeploy) Effect(s *server, id string, p pendingP, _ json.RawMessage) effectOut {
	fail := func(d ops.Denial, err error) effectOut {
		log.Printf("pending %s: app.deploy: %v", id, err)
		return effectOut{d: d, detail: trunc(escaped(err.Error()), 1024), err: err}
	}
	n, err := s.taskOwner(p.Task)
	var a accounts.App
	if err == nil {
		a, err = s.deployApp(n, p)
	}
	if err == nil && a.Context == str(p.bound, "casDigest") && a.Image != "" {
		return effectOut{out: map[string]any{"digest": a.Image}} // the context it runs: nothing to build
	}
	var img, dropped string
	if err == nil {
		img, err = s.buildApp(id, a, p)
	}
	if err == nil {
		// the old pod stops before the serve write and the record (§5.3), its egress first
		s.egressOff(a)
		if err = s.appDown(a); err == nil {
			dropped, err = s.deployServe(a, p, img)
		}
		if err != nil {
			if a.State == "running" {
				if serr := s.appResume(a); serr != nil { // the app keeps its image, and runs it again
					log.Printf("pending %s: %v", id, serr)
				}
			}
			s.dropBuilt(id, a, img)
		}
	}
	if err != nil {
		s.buildFailed(id, a)
		var r *image.Refused
		var full *effectDenial
		switch {
		case errors.As(err, &r):
			return fail(floor(ops.EffectFailed, imageWhat(r.Code), p.Name), fmt.Errorf("%v; the app keeps its image", err))
		case errors.As(err, &full):
			return fail(full.d, err)
		}
		return fail(floor(ops.EffectFailed, failWhat(err), p.Name), err)
	}
	s.crash("app.deploy.recorded") // recorded, with no RESULT: the reconcile finds the row and settles executed
	// then the entry the deploy dropped goes, and the new image runs: a failed start is the app's failure (appFailure), not
	// the deploy's, which recorded it
	if cur, err := accounts.LookupApp(s.db, a.OwnerN, a.Name); err != nil || cur.M != a.M {
		log.Printf("pending %s: %s's row after the record: %v", id, a.User(), err)
	} else if err := s.appStart(cur); err != nil {
		log.Printf("pending %s: %v", id, err)
	}
	if dropped != "" { // no longer the image or the kept previous one: its disk goes back to the owner's 1/N
		if err := s.podmanFn()(context.Background(), a, "", nil, "rmi", dropped); err != nil {
			log.Printf("pending %s: %v", id, err)
		}
	}
	log.Printf("pending %s: %s's app %s (%s) has image %s", id, p.Agent, a.Name, a.User(), img)
	return effectOut{out: map[string]any{"digest": img}}
}

// dropBuilt removes the image a deploy built for app a and no row records, but never one the app keeps: it would fill the
// owner's 1/N.
func (s *server) dropBuilt(id string, a accounts.App, img string) {
	if img == a.Image || img == a.Previous {
		return
	}
	if err := s.podmanFn()(context.Background(), a, "", nil, "rmi", "-f", img); err != nil {
		log.Printf("pending %s: %v", id, err)
	}
}

// buildFailed is a failed deploy's end on app a's row: a new app's, still building, is failed and keeps its M; any
// other row keeps what it had.
func (s *server) buildFailed(id string, a accounts.App) {
	if a.M == 0 {
		return
	}
	if _, err := s.db.Exec(`UPDATE apps SET state='failed', updated_at=? WHERE m=? AND state='building'`, s.clock().UnixMilli(), a.M); err != nil {
		log.Printf("pending %s: %s's row: %v", id, a.User(), err)
	}
}

// imageWhat is the EFFECT_FAILED what of an image check refusal: what the agent's Containerfile or context made, or
// what its workbench's packages did (#758); "" for an archive podman wrote wrong, which no ask can fix.
func imageWhat(code string) string {
	return map[string]string{image.BadEnv: "image_env", image.AutoUpdate: "image_label", image.Label: "image_label",
		image.Workdir: "image_workdir", image.User: "image_user", image.Checkpoint: "image_checkpoint",
		image.LayerName: "image_layers", image.OwnPath: "image_layers", image.ConfigKey: "image_config"}[code]
}

// boxRAM is the box's RAM in bytes, as /proc/meminfo's MemTotal has it: what systemd takes a MemoryMax= percentage of.
func (s *server) boxRAM() (uint64, error) {
	b, err := os.ReadFile(cmp.Or(s.cfg.MemInfo, "/proc/meminfo"))
	var kib uint64
	if err == nil {
		_, err = fmt.Sscanf(string(b), "MemTotal: %d kB", &kib)
	}
	if err != nil {
		return 0, fmt.Errorf("the box's RAM: %v", err)
	}
	return kib << 10, nil
}

// appLimit refuses a new app's deploy (op) while as many apps are live as the box's RAM holds (accounts.MaxApps, #926):
// CAP_REACHED{live_apps} with that limit. nil: there is room. The bind asks first, before it reads or keeps anything,
// then the re-check, and last deployApp in q, its transaction, as two approved deploys can run at once.
func (s *server) appLimit(q cas.Querier, op string) *effectDenial {
	ram, err := s.boxRAM()
	var n int
	if err == nil {
		n, err = accounts.LiveApps(q)
	}
	if err != nil {
		return &effectDenial{floor(ops.EffectFailed, "", op), err.Error()}
	}
	max := int64(accounts.MaxApps(ram))
	if int64(n) < max {
		return nil
	}
	return &effectDenial{ops.Deny(ops.CapReached, "live_apps", ops.Slots{Op: op, By: "floor", Limit: &max}),
		fmt.Sprintf("%d apps are live, and with one more each would have less than %d MiB of the box's %d MiB of RAM", n, accounts.MinAppPart>>20, ram>>20)}
}

// deployApp is the deploy's app: for a new one (§4.1), its M, allocated only now, after the INTENT's ACK, so a denied,
// expired or refused first deploy makes none: Alloc, its row building, then the account step (#746), under agentMu as
// agent.add's are; else the owner's live app the deploy bound, by its M. Owner n is the deploy's task's.
func (s *server) deployApp(n int, p pendingP) (accounts.App, error) {
	name := str(p.bound, "app")
	if p.bound["new"] != true {
		a, err := accounts.LookupApp(s.db, n, name)
		if err == nil && int64(a.M) != num(p.bound, "appId") {
			err = errors.New("another app has its name now")
		}
		if err != nil {
			return a, fmt.Errorf("app %s: not the app the deploy bound (%v)", name, err)
		}
		return a, nil
	}
	s.agentMu.Lock()
	defer s.agentMu.Unlock()
	tx, err := s.db.Begin()
	if err != nil {
		return accounts.App{}, err
	}
	defer tx.Rollback()
	if full := s.appLimit(tx, p.Name); full != nil {
		return accounts.App{}, full
	}
	a, err := accounts.Alloc(tx, n, p.Agent, name)
	if err == nil {
		err = tx.Commit()
	}
	if err != nil {
		return a, fmt.Errorf("a new app %s: %v", name, err)
	}
	log.Printf("app.deploy: %s's new app %s is %s", p.Agent, name, a.User())
	return a, s.appStep(a, true)
}

// buildApp builds app a's image from the deploy's context and returns its digest, the config digest podman runs it by
// (64 hex), once it passed the image check. In data/images/app-<M>, root's: build/, which only app-<M> and root can
// enter, gets each base the Containerfile names, copied, checked (ArchiveCheck) and loaded through the app's user
// manager, after the pause check; then the context, copied from cas/ctx/<casDigest> with its canonical modes,
// root-owned, and re-hashed; then the rendered Containerfile. Byte copies, not reflinks: the bases and cas/ are
// outside the owner's qgroup 1/N, and a file in data/images/app-<M> sharing their extents makes the owner's next
// snapshot into 1/N, a task start, mark qgroups inconsistent, which fences every agent until a rescan (§4.1, #205).
// Unit agentbox-build-<id> builds it, offline, with no cache and the task seccomp profile, its output in
// logs/build.log. podman saves the image through systemd-run --pipe into a root-owned file, and ArchiveCheck reads a
// reflink of that, which no fd the app's uid still holds can change: its config digest must be podman's image id. An
// image that fails is removed. build/ goes in any case.
func (s *server) buildApp(id string, a accounts.App, p pendingP) (string, error) {
	digest := str(p.bound, "casDigest")
	root, err := s.cas.Open(cas.Ctx, digest)
	if err != nil {
		return "", fmt.Errorf("cas/ctx/%s: %v", digest, err)
	}
	r, archives, err := s.deployBases(root)
	if err == nil && r.Text != str(p.bound, "containerfile") {
		err = errors.New("the rendered Containerfile is not the one P binds")
	}
	if err != nil {
		return "", err
	}
	podman, dir := s.podmanFn(), s.appImages(a)
	if err := s.callRoom(a); err != nil {
		return "", err
	}
	if err := s.stopBuildsFn()(a, true); err != nil {
		return "", fmt.Errorf("stopping %s's leftover builds: %v", a.User(), err)
	}
	build := filepath.Join(dir, "build")
	if err := buildDir(build, a.UID()); err != nil {
		return "", err
	}
	defer removeTree(build)
	logw, err := buildLog(filepath.Join(dir, "logs"))
	if err != nil {
		return "", err
	}
	defer logw.Close()
	if err := s.appPause(a); err != nil {
		return "", err
	}
	ctx := context.Background()
	for _, c := range slices.Sorted(maps.Keys(archives)) {
		dst := filepath.Join(build, "base-"+strings.TrimPrefix(c, "sha256:")+".tar")
		if err := copyFile(dst, archives[c], 0o444); err != nil {
			return "", fmt.Errorf("base %s: %v", c, err)
		}
		if got, err := image.ArchiveCheck(dst); err != nil || got != c { // a base's own, not the deploy's: no image_* what
			return "", fmt.Errorf("base %s's archive: config %s (%v)", c, got, err)
		}
		if err := podman(ctx, a, "", nil, "load", "-q", "-i", dst); err != nil {
			return "", err
		}
	}
	tree := filepath.Join(build, digest)
	if err := copyTree(root, tree); err != nil {
		return "", fmt.Errorf("the context's copy: %v", err)
	}
	if got, _, err := cas.TreeDigest(tree); err != nil || got != digest {
		return "", fmt.Errorf("the context's copy re-hashes to %s (%v), not %s", got, err, digest)
	}
	cf := filepath.Join(build, "Containerfile")
	if err := os.WriteFile(cf, []byte(r.Text), 0o444); err != nil {
		return "", err
	}
	if err := os.Chmod(cf, 0o444); err != nil { // rootd's UMask=0077 took the app's read off
		return "", err
	}
	unit := "agentbox-build-" + id
	log.Printf("pending %s: %s builds cas/ctx/%s in unit %s", id, a.User(), digest, unit) // the gates count builds by this line
	if err := s.runBuild(ctx, a, unit, logw, "build", "--network=none", "--pull=never", "--no-cache", "--layers=false", "--format", "oci",
		"--security-opt=seccomp="+s.seccompPath(), "-f", cf, "-t", buildTag, tree); err != nil {
		return "", fmt.Errorf("unit %s: %w (logs/build.log)", unit, err)
	}
	var idb strings.Builder
	if err := podman(ctx, a, "", &capWriter{w: &idb, left: 256}, "image", "inspect", "--format", "{{.Id}}", buildTag); err != nil {
		return "", err
	}
	img := strings.TrimSpace(idb.String())
	if !reHex64.MatchString(img) {
		return "", fmt.Errorf("podman names the built image %q", trunc(img, 80))
	}
	if err = s.saveCheck(ctx, a, dir, img); err != nil {
		s.dropBuilt(id, a, img)
	}
	return img, err
}

// runBuild runs the build unit, its output to w. It fires the crash point app.deploy.building once the unit has
// written, so a crash gate kills rootd while the unit runs.
func (s *server) runBuild(ctx context.Context, a accounts.App, unit string, w io.Writer, args ...string) error {
	wrote := make(chan struct{})
	done := make(chan error, 1)
	var once sync.Once
	go func() {
		done <- s.podmanFn()(ctx, a, unit, writeFunc(func(b []byte) (int, error) {
			once.Do(func() { close(wrote) })
			return w.Write(b)
		}), args...)
	}()
	select {
	case <-wrote:
		s.crash("app.deploy.building") // a build unit runs, nothing is recorded: the reconcile stops it and settles failed
	case err := <-done:
		return err
	}
	return <-done
}

// saveCheck saves image img of app a into a root-owned file in dir through systemd-run --pipe, then checks a reflink
// of it: its config digest must be img. The layers stay uncompressed: podman's gzip holds some MiB for each CPU, more
// than any other step of a deploy (#926), and the file system compresses the file.
func (s *server) saveCheck(ctx context.Context, a accounts.App, dir, img string) error {
	saved, check := filepath.Join(dir, "image.tar"), filepath.Join(dir, "image.check")
	for _, p := range []string{saved, check} {
		if err := os.Remove(p); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
		defer os.Remove(p)
	}
	f, err := os.OpenFile(saved, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return err
	}
	err = s.podmanFn()(ctx, a, "", f, "save", "--uncompressed", "--format", "oci-archive", img)
	if err = errors.Join(err, f.Close()); err != nil {
		return err
	}
	if err := reflink(check, saved, 0o400); err != nil {
		return err
	}
	cfg, err := image.ArchiveCheck(check)
	if err == nil && cfg != "sha256:"+img {
		err = &image.Refused{Code: image.BlobMismatch, Detail: fmt.Sprintf("the saved image's config is %s, podman's image id %s", cfg, img)}
	}
	return err
}

// seccompPath is the task seccomp profile, which tasks, attach sessions, app pods and builds run with (§4.2).
func (s *server) seccompPath() string {
	if s.tasks != nil && s.tasks.cfg.Seccomp != "" {
		return s.tasks.cfg.Seccomp
	}
	return seccomp.Path
}

// appPause is the pause check before an app's podman calls (§4.2), its build's and its start's, as before a task's
// launch: a stale pause.pid is removed and sent to auditd as PAUSE_PID_STALE naming app-<M>. With no live pause process,
// one podman call through the user manager makes a new one there, before the build unit or the pod (podmanSetup).
func (s *server) appPause(a accounts.App) error {
	if s.tasks == nil || s.tasks.cfg.Pause == nil {
		return nil
	}
	why, err := s.tasks.cfg.Pause(Account{Name: a.User(), UID: uint32(a.UID()), GID: uint32(a.UID()), SubID: uint32(a.SubID())})
	if err != nil {
		return fmt.Errorf("%s's pause check: %v", a.User(), err)
	}
	if why != "" && why != PauseAbsent {
		log.Printf("%s: stale pause.pid (%s) removed", a.User(), why)
		if err := s.audit(map[string]any{"type": "PAUSE_PID_STALE", "app": a.User(), "reason": why}); err != nil {
			log.Printf("%s: PAUSE_PID_STALE not audited: %v", a.User(), err)
		}
	}
	if why == "" {
		return nil
	}
	return podmanSetup(a.User(), func() error { return s.podmanFn()(context.Background(), a, "", nil, "ps", "-q") },
		func() bool { return s.appLive(a) },
		func() error { return s.podmanReset(a.UID(), func() error { return s.appUserStart(a) }) })
}

// recordDeploy is the one transaction that records the build on app a's row: the image, context, manifest,
// Containerfile and base digests, each with its previous value, the port, exposure, egress and deployed_at; and the
// CAS holders: app:<M> keeps the new context, app:<M>:prev the one it replaces. A retired row doesn't change. A row
// building, or failed, is stopped: it has an image, which the effect then starts. dropped is the previous image the
// row no longer keeps, if any.
func (s *server) recordDeploy(a accounts.App, p pendingP, img string) (dropped string, err error) {
	digest := str(p.bound, "casDigest")
	root, err := s.cas.Open(cas.Ctx, digest)
	if err != nil {
		return "", err
	}
	mb, err := readCopy(root, appspec.ManifestFile, appspec.MaxManifest)
	if err != nil {
		return "", err
	}
	m, hash, err := appspec.ParseManifest(mb)
	if err == nil && hash != str(p.bound, "manifestHash") {
		err = errors.New("the stored manifest is not the one P binds")
	}
	if err != nil {
		return "", err
	}
	egress, _ := json.Marshal(m.Egress)
	tx, err := s.db.Begin()
	if err != nil {
		return "", err
	}
	defer tx.Rollback()
	var old, prev, image, prevImage string
	if err := tx.QueryRow(`SELECT coalesce(ctx_digest, ''), coalesce(prev_ctx_digest, ''), coalesce(image_digest, ''), coalesce(prev_image_digest, '')
		FROM apps WHERE m=? AND state!='retired'`, a.M).Scan(&old, &prev, &image, &prevImage); err != nil {
		return "", fmt.Errorf("%s's row: %v", a.User(), err)
	}
	now := s.clock().UnixMilli()
	if _, err := tx.Exec(`UPDATE apps SET prev_ctx_digest=ctx_digest, ctx_digest=?, prev_image_digest=image_digest, image_digest=?,
		prev_manifest_hash=manifest_hash, manifest_hash=?, prev_containerfile_digest=containerfile_digest, containerfile_digest=?,
		prev_base_digest=base_digest, base_digest=?, port=?, exposure=?, egress=?, deployed_at=?, updated_at=?,
		state=CASE WHEN state IN ('building','failed') THEN 'stopped' ELSE state END WHERE m=?`,
		digest, img, hash, str(p.bound, "containerfileDigest"), str(p.bound, "baseDigest"), m.Port, m.Exposure, string(egress), now, now, a.M); err != nil {
		return "", err
	}
	holder := "app:" + strconv.Itoa(a.M)
	if prev != "" {
		err = cas.Unref(tx, cas.Ctx, prev, holder+":prev")
	}
	if err == nil && old != "" {
		if err = cas.Unref(tx, cas.Ctx, old, holder); err == nil {
			err = cas.Ref(tx, cas.Ctx, old, holder+":prev")
		}
	}
	if err == nil {
		err = cas.Ref(tx, cas.Ctx, digest, holder)
	}
	if err == nil {
		err = tx.Commit()
	}
	if err == nil && prevImage != "" && prevImage != img && prevImage != image {
		dropped = prevImage
	}
	return dropped, err
}

// Reconcile settles a deploy whose INTENT has no RESULT, and never builds again: it stops any build unit the app's user
// manager still runs and removes its build dir and any saved archive, then the row decides. The deploy's context
// recorded on the app's row is executed, with its image; anything else failed, and a new app's row still building is
// failed, keeping its M.
func (appDeploy) Reconcile(s *server, row pendingRow, p pendingP) reply {
	digest := str(p.bound, "casDigest")
	var a accounts.App
	n, err := s.taskOwner(p.Task)
	if err == nil {
		a, err = accounts.LookupApp(s.db, n, str(p.bound, "app"))
	}
	if err == nil && p.bound["new"] != true && int64(a.M) != num(p.bound, "appId") {
		err = errors.New("another app has its name now")
	}
	if err == nil {
		if err := s.stopBuildsFn()(a, false); err != nil {
			log.Printf("pending %s: %v", row.ID, err) // the next build stops it first
		}
		dir := s.appImages(a)
		removeTree(filepath.Join(dir, "build"))
		os.Remove(filepath.Join(dir, "image.tar"))
		os.Remove(filepath.Join(dir, "image.check"))
		if a.Context == digest && a.Image != "" {
			return s.result(row.ID, p, "executed", ops.Denial{}, map[string]any{"digest": a.Image}, "")
		}
		if _, err := s.db.Exec(`UPDATE apps SET state='failed', updated_at=? WHERE m=? AND state='building'`, s.clock().UnixMilli(), a.M); err != nil {
			log.Printf("pending %s: %s's row: %v", row.ID, a.User(), err)
		}
	}
	return s.result(row.ID, p, "failed", floor(ops.EffectFailed, "", p.Name), nil,
		"the deploy's build did not finish before rootd stopped: nothing was recorded, and it never builds again")
}

// buildDir makes build/ empty: root-owned 0750 with app gid gid, so only the app and root can enter it.
func buildDir(p string, gid int) error {
	if err := removeTree(p); err != nil {
		return err
	}
	if err := os.Mkdir(p, 0o700); err != nil {
		return err
	}
	if os.Geteuid() == 0 {
		if err := os.Lchown(p, 0, gid); err != nil {
			return err
		}
	}
	return os.Chmod(p, 0o750)
}

// buildLog is logs/build.log under logs, root's, emptied for this build, at most logMax bytes.
func buildLog(logs string) (io.WriteCloser, error) {
	if err := os.Mkdir(logs, 0o700); err != nil && !errors.Is(err, fs.ErrExist) {
		return nil, err
	}
	if fi, err := os.Lstat(logs); err != nil || !fi.IsDir() {
		return nil, fmt.Errorf("%s: not a dir (%v)", logs, err)
	}
	f, err := os.OpenFile(filepath.Join(logs, "build.log"), os.O_WRONLY|os.O_CREATE|os.O_TRUNC|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return nil, err
	}
	return struct {
		io.Writer
		io.Closer
	}{&capWriter{w: f, left: logMax}, f}, nil
}

// copyTree copies the stored tree at src to dst, file by file (copyFile), with src's modes, and dirs 0555 once filled.
// src is a CAS object: root's, of regular files and dirs only.
func copyTree(src, dst string) error {
	var dirs []string
	err := filepath.WalkDir(src, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(src, p)
		if err != nil {
			return err
		}
		t := filepath.Join(dst, rel)
		switch {
		case d.IsDir():
			dirs = append(dirs, t)
			return os.Mkdir(t, 0o700)
		case !d.Type().IsRegular():
			return fmt.Errorf("%w: %s", cas.ErrNotRegular, rel)
		}
		fi, err := d.Info()
		if err != nil {
			return err
		}
		return copyFile(t, p, fi.Mode().Perm())
	})
	for i := len(dirs) - 1; i >= 0 && err == nil; i-- {
		err = os.Chmod(dirs[i], 0o555)
	}
	return err
}

// removeTree removes p and all below it, its read-only dirs too.
func removeTree(p string) error {
	filepath.WalkDir(p, func(q string, d fs.DirEntry, err error) error {
		if err == nil && d.IsDir() {
			os.Chmod(q, 0o700)
		}
		return nil
	})
	return os.RemoveAll(p)
}

// reflink makes dst, a new file, a reflink of regular file src (a copy where the file system has none), with mode.
// Both must be in one qgroup 1/N (copyFile).
func reflink(dst, src string, mode os.FileMode) error {
	return newFile(dst, src, mode, clone)
}

// copyFile makes dst, a new file, a copy of regular file src's bytes, with mode, through a buffer: never a reflink,
// nor copy_file_range, which is one within a btrfs (io.Copy's file-to-file path), so dst shares no extent with src.
func copyFile(dst, src string, mode os.FileMode) error {
	return newFile(dst, src, mode, func(out, in *os.File) error {
		_, err := io.CopyBuffer(struct{ io.Writer }{out}, struct{ io.Reader }{in}, make([]byte, 1<<20))
		return err
	})
}

// newFile makes dst, a new file with mode, from regular file src through fill.
func newFile(dst, src string, mode os.FileMode, fill func(out, in *os.File) error) error {
	in, err := os.OpenFile(src, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return err
	}
	defer in.Close()
	if fi, err := in.Stat(); err != nil || !fi.Mode().IsRegular() {
		return fmt.Errorf("%s: not a regular file (%v)", src, err)
	}
	out, err := os.OpenFile(dst, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return err
	}
	err = fill(out, in)
	if err == nil {
		err = out.Chmod(mode)
	}
	return errors.Join(err, out.Close())
}

// capWriter writes to w until left bytes are written, then drops the rest.
type capWriter struct {
	w    io.Writer
	left int64
}

func (c *capWriter) Write(b []byte) (int, error) {
	n := int64(len(b))
	if n > c.left {
		b = b[:c.left]
	}
	if len(b) > 0 {
		if _, err := c.w.Write(b); err != nil {
			return 0, err
		}
		c.left -= int64(len(b))
	}
	return int(n), nil
}

type writeFunc func([]byte) (int, error)

func (f writeFunc) Write(b []byte) (int, error) { return f(b) }
