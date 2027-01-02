package rootd

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io/fs"
	"log"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"syscall"
	"time"

	"agentbox/internal/image"
	"agentbox/internal/image/build"
	"agentbox/internal/rootd/accounts"
	"agentbox/internal/rootd/attach"
	"agentbox/internal/rootd/quota"
	"agentbox/internal/rootd/rmtree"
	"agentbox/internal/task"
)

// The task image the box builds itself (#757, §2, §4.2, §13). The release ships the image's build context, image/task.
// rootd fetches the inputs its pins name, builds offline in an osbuild-image@ unit, checks the archive and records it in
// task_images (build.Maker). Then it loads the archive into each agent's podman, one agent at a time, and tasks and
// attach sessions run the image by the recorded config digest. Until the first image is recorded, task.start and
// agent.attach refuse with task_image_pending.

// TaskImageDir holds the recorded image's archive, <id>.tar, and in <id>/ the inputs of one that isn't built yet.
var TaskImageDir = quota.Data + "/images/task"

// imageSchema is every image this box built. id names its build context (build.Context.ID), which a box can build more
// than once, and release the rootd that built it.
const imageSchema = `CREATE TABLE IF NOT EXISTS task_images(id TEXT NOT NULL, archive_sha256 TEXT NOT NULL, config_digest TEXT PRIMARY KEY,
  release TEXT NOT NULL, built_at INTEGER NOT NULL) STRICT;`

const (
	imageEvery  = 24 * time.Hour  // the recorded archive is hashed again, and each agent's podman asked for the image
	imageRetry  = 5 * time.Minute // after a failed build; each next retry waits twice as long, at most imageEvery
	imageRoom   = 12 << 30        // what 2/0 must have free for a build: it took 9.9 GiB at its peak on a test VM
	loadMax     = 10 * time.Minute
	imageFailed = "task_image_failed"        // the ALERT
	taskRepo    = "localhost/agentbox-task:" // an agent's podman has the image by this name and its id's first 12 digits
)

// imageWait is how long a start or an attach waits for the load of its agent's image, below the 60 s that agentboxd and
// agentbox attach wait for rootd's reply. A var for tests.
var imageWait = 30 * time.Second

// errHeld is a build or a load that the quota fence puts off: no failure.
var errHeld = errors.New("the quota fence is up: no task image is built or loaded until the rescan ends")

// imagePending is why an agent has no image to run yet: task_image_pending.
type imagePending struct{ why string }

func (p *imagePending) Error() string { return p.why }

// errNoImage is a box that has recorded no task image.
var errNoImage = &imagePending{"this box has not built its first task image yet: agentbox status shows the state of the build"}

// errImagesOff is a test box that builds none (TaskConfig.NoImage).
var errImagesOff = &imagePending{"this box builds no task image: AGENTBOX_TEST_NO_IMAGE_BUILD=1 is set for its rootd"}

// builtImage is a row of task_images. Its archive is <ID>.tar.
type builtImage struct {
	ID, SHA256, Config, Release string
	Built                       int64
}

// taskImages keeps the release's task image built, recorded and in the agents' podmans, and there each agent's workbench
// image beside it (workbench.go). nil in tasks: this box builds none (TaskConfig.NoImage).
type taskImages struct {
	t       *tasks
	dir     string                 // TaskImageDir
	benches string                 // accounts.WorkbenchDir
	version string                 // this rootd's release
	release func() (string, error) // its dir
	build   func(ctx context.Context, rel string, c *build.Context) (build.Image, error)
	podman  func(max time.Duration, a Account, args ...string) error
	sync    func()                   // writes what the file systems hold in memory
	agents  func() ([]string, error) // the active ones
	recheck chan struct{}            // cap 1: usable found an archive that isn't the recorded one

	// one lock per agent's workbench: a build's, from its Recheck through its RESULT, a rollback's, and that of a load,
	// which only tries for it. It is taken before loadMu, which a load takes before the agent's starts lock
	benchLocks keyLocks
	loadMu     sync.Mutex            // one load at a time, and no archive goes while one reads it
	mu         sync.Mutex            // the fields below
	loaded     map[uint32]string     // by an agent's uid: the config digest of the task image its podman has
	bench      map[uint32]string     // and of its workbench image
	failed     map[uint32]error      // why its last load failed
	loads      map[uint32]*imageLoad // its load, waiting or running
	state      string                // checking (at rootd's start), building, held, failed or ready
	why        string                // held's or failed's
	next       time.Time             // the next try
}

// imageLoad is one agent's load. running, which taskImages.mu guards, is its turn: it holds the agent's starts lock, or is
// about to. err is set once done is closed.
type imageLoad struct {
	running bool
	done    chan struct{}
	err     error
}

// newTaskImages is the box's: the release current names, built by systemd units.
func (s *server) newTaskImages() *taskImages {
	return &taskImages{t: s.tasks, dir: TaskImageDir, benches: accounts.WorkbenchDir, version: s.cfg.Version,
		release: func() (string, error) { return releaseNow(task.Release) },
		build:   s.buildTaskImage, podman: userPodman, sync: func() { syscall.Sync() },
		agents: func() ([]string, error) {
			all, err := accounts.List(s.db)
			var out []string
			for _, a := range all {
				if a.Active {
					out = append(out, a.Name)
				}
			}
			return out, err
		},
		recheck: make(chan struct{}, 1), loaded: map[uint32]string{}, bench: map[uint32]string{}, failed: map[uint32]error{},
		loads: map[uint32]*imageLoad{}, state: "checking"}
}

// releaseNow is the folder that link, the box's current, names now. A build reads all its files there, so an upgrade that
// moves the link meanwhile gives it no file of another release (#217).
func releaseNow(link string) (string, error) { return filepath.EvalSymlinks(link) }

// buildTaskImage builds the image of context c, the release's at rel, in TaskImageDir: root's, and traverse-only, as
// each agent's podman opens the archive by its path.
func (s *server) buildTaskImage(ctx context.Context, rel string, c *build.Context) (build.Image, error) {
	// at a boot the network comes up beside rootd, and a build that fails alerts. The target is reached within 2 minutes,
	// online or not: a box with no network fails at its first fetch
	s.systemctl("start", "network-online.target")
	exe, err := os.Executable()
	if err != nil {
		return build.Image{}, err
	}
	if s.qparent != nil {
		kept, err := build.Clear(filepath.Join(TaskImageDir, c.ID))
		if err != nil {
			return build.Image{}, err
		}
		need := imageRoom - min(imageRoom, kept) // else a retry on a box with just the room would never start
		syscall.Sync()                           // btrfs counts what went just now as free from its next commit on
		if rfer, limit, err := s.qparent(); err != nil {
			return build.Image{}, fmt.Errorf("2/0's use: %v", err)
		} else if limit > 0 && rfer+need > limit {
			return build.Image{}, fmt.Errorf("the shared stores (qgroup 2/0) hold %d of their %d bytes, and a build needs %d more", rfer, limit, need)
		}
	}
	// never data/images: reconcile makes that subvolume inside 2/0, and a plain dir in its place would be outside it
	if err := os.Mkdir(TaskImageDir, 0o711); err != nil && !errors.Is(err, fs.ErrExist) {
		return build.Image{}, err
	}
	if err := os.Chmod(TaskImageDir, 0o711); err != nil { // rootd's umask is 0077
		return build.Image{}, err
	}
	return build.Maker{Release: rel, Dir: TaskImageDir, Exe: exe, Arch: runtime.GOARCH, Seccomp: s.cfg.Tasks.Seccomp, Base: s.releaseBase,
		Hold: func() error {
			if s.fenced.Load() {
				return errHeld
			}
			return nil
		},
		Logf: func(f string, a ...any) { log.Printf("task image: "+f, a...) }}.Make(ctx, c)
}

// imageBackoff is the wait after the n-th failure in a row, n from 1.
func imageBackoff(n int) time.Duration {
	return min(imageRetry<<min(n-1, 10), imageEvery)
}

// run keeps the image until ctx ends: at once, every imageEvery, when usable finds a broken archive, and after a failure
// with imageBackoff. Only this loop builds the task image.
func (m *taskImages) run(ctx context.Context) {
	for fails := 0; ; {
		err := m.ensure(ctx)
		if ctx.Err() != nil {
			return
		}
		wait, recheck := imageEvery, m.recheck
		switch {
		case err == nil:
			fails = 0
			m.set("ready", "", wait)
		case errors.Is(err, errHeld), m.t.fenced != nil && m.t.fenced(): // a step the fence froze or cut
			wait, recheck = imageRetry, nil
			m.set("held", errHeld.Error(), wait)
		case m.t.cfg.GoingDown != nil && m.t.cfg.GoingDown(): // the shutdown stopped its unit
			return
		default:
			fails++
			wait, recheck = imageBackoff(fails), nil // a build that failed waits, whatever usable finds
			m.set("failed", err.Error(), wait)
			m.alert(err, wait)
		}
		t := time.NewTimer(wait)
		select {
		case <-ctx.Done(): // no last pass: it would hash the archive and start a load that nothing waits for
			return
		case <-recheck:
		case <-t.C:
		}
		t.Stop()
	}
}

func (m *taskImages) set(state, why string, wait time.Duration) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.state, m.why, m.next = state, why, time.Now().Add(wait)
}

// ensure is one pass: the release's context checked against its SHA256SUMS before anything is written, its image built
// and recorded unless the recorded one is it, byte for byte, and that image in each agent's podman. It is errHeld when the
// quota fence kept the image out of one of them.
func (m *taskImages) ensure(ctx context.Context) error {
	rel, err := m.release()
	if err != nil {
		return err
	}
	c, err := build.ReadContext(rel)
	if err != nil {
		return err
	}
	r, err := m.recorded()
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	if r.ID == c.ID {
		if err = m.intact(r); err != nil {
			log.Printf("task image: %v: it is built again", err)
		}
	}
	if r.ID != c.ID || err != nil {
		m.prune(r.ID+".tar", c.ID)
		m.set("building", "", 0)
		t0 := time.Now()
		im, err := m.build(ctx, rel, c)
		if err != nil {
			return err
		}
		if err := m.record(im); err != nil {
			return err
		}
		log.Printf("task image: %s built and recorded in %d s: %s", im.ID, int(time.Since(t0).Seconds()), im.Config)
	} else {
		m.prune(r.ID + ".tar") // the inputs of a build that a restart or a rollback ended
	}
	names, err := m.agents()
	if err != nil {
		log.Printf("task image: the agents: %v", err) // no failed build: each agent's next start loads it
	}
	var held error
	for _, n := range names {
		a, err := m.t.cfg.Accounts.Lookup(n)
		if err != nil {
			continue // removed meanwhile
		}
		l := m.load(a)
		select {
		case <-l.done: // it logs its own failure, and the agent's next start tries again
			if errors.Is(l.err, errHeld) {
				held = errHeld
			}
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	return held
}

// recorded is the image tasks run: the last one built. So the image of the release before serves until this one's is
// built, after an upgrade as after a rollback. sql.ErrNoRows: this box has built none.
func (m *taskImages) recorded() (builtImage, error) {
	var r builtImage
	err := m.t.db.QueryRow(`SELECT id, archive_sha256, config_digest, release, built_at FROM task_images ORDER BY built_at DESC LIMIT 1`).
		Scan(&r.ID, &r.SHA256, &r.Config, &r.Release, &r.Built)
	return r, err
}

func (m *taskImages) archive(r builtImage) string { return filepath.Join(m.dir, r.ID+".tar") }

// intact checks r's archive against its record.
func (m *taskImages) intact(r builtImage) error {
	sum, err := build.HashFile(m.archive(r))
	if err == nil && sum != r.SHA256 {
		err = &image.Refused{Code: image.RecordSha256, Detail: fmt.Sprintf("%s.tar is sha256 %s, its record in rootd.db says %s", r.ID, sum, r.SHA256)}
	}
	return err
}

// usable is intact for one that needs the archive, a load or a workbench's bind: run builds a broken one again at once.
func (m *taskImages) usable(r builtImage) error {
	err := m.intact(r)
	if err != nil {
		select {
		case m.recheck <- struct{}{}:
		default:
		}
	}
	return err
}

// record makes im the image tasks run, and then drops the archive of the one before.
func (m *taskImages) record(im build.Image) error {
	tx, err := m.t.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	// later than every other image, whatever the clock says: recorded takes the last one
	if _, err := tx.Exec(`INSERT OR REPLACE INTO task_images VALUES(?1, ?2, ?3, ?4, max(?5, (SELECT coalesce(max(built_at), 0) + 1 FROM task_images)))`,
		im.ID, im.SHA256, im.Config, m.version, m.t.now()); err != nil {
		return err
	}
	if _, err := tx.Exec(`DELETE FROM task_alerts WHERE reason=?`, imageFailed); err != nil { // a later failure alerts again
		return err
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	m.loadMu.Lock()
	defer m.loadMu.Unlock()
	m.prune(im.ID + ".tar")
	return nil
}

// prune removes everything in the image dir but keep.
func (m *taskImages) prune(keep ...string) {
	es, err := os.ReadDir(m.dir)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		log.Printf("task image: %v", err)
	}
	for _, e := range es {
		if slices.Contains(keep, e.Name()) {
			continue
		}
		if err := rmtree.Remove(filepath.Join(m.dir, e.Name())); err != nil {
			log.Printf("task image: %v", err)
		}
	}
}

// alert is a failed build's: ALERT task_image_failed to auditd and an ntfy alert, once for a release, whatever restarts
// meanwhile. The row that says so goes once an image is recorded.
func (m *taskImages) alert(cause error, wait time.Duration) {
	log.Printf("task image: %v; the next try is in %v", cause, wait)
	then := "no task starts until the box has built its first one"
	if r, err := m.recorded(); err == nil {
		then = "tasks run the one that release " + r.Release + " built"
	}
	msg := fmt.Sprintf("The task image of release %s was not built: %s. rootd tries again by itself; agentbox status shows the error and the next try.",
		m.version, then)
	m.t.alertOnce("release "+m.version, "agentbox: task image", msg, map[string]any{"type": "ALERT", "reason": imageFailed, "release": m.version})
}

// load starts agent a's load, unless one waits or runs: the caller waits for its end.
func (m *taskImages) load(a Account) *imageLoad {
	m.mu.Lock()
	defer m.mu.Unlock()
	if l := m.loads[a.UID]; l != nil {
		return l
	}
	return m.begin(a, nil)
}

// loadThen is a load of agent a, after any that waits or runs, with then, a change of its workbench, in place of its
// workbench image's load: so a change works too when that image doesn't load. The caller holds the workbench's lock.
func (m *taskImages) loadThen(a Account, then func() error) error {
	for {
		m.mu.Lock()
		l := m.loads[a.UID]
		mine := l == nil
		if mine {
			l = m.begin(a, then)
		}
		m.mu.Unlock()
		if <-l.done; mine {
			return l.err
		}
	}
}

// begin starts a load of agent a, with mu held.
func (m *taskImages) begin(a Account, then func() error) *imageLoad {
	l := &imageLoad{done: make(chan struct{})}
	m.loads[a.UID] = l
	go func() {
		err := m.loadNow(a, l, then)
		var p *imagePending
		failed := err != nil && then == nil && !errors.As(err, &p) // then's error is its caller's
		m.mu.Lock()
		if then == nil {
			delete(m.failed, a.UID)
		}
		if failed {
			m.failed[a.UID] = err
		}
		l.err = err
		delete(m.loads, a.UID)
		m.mu.Unlock()
		close(l.done)
		if failed {
			log.Printf("task image: agent %s: %v", a.Name, err)
		}
	}()
	return l
}

// loadNow gives a's podman the recorded image, and then its workbench image (loadBench) or then, once no other load runs.
// The agent's starts lock is held, so no start of the agent runs meanwhile, and podman works before the first call
// (ensurePodman). podman reads the archive only once its bytes are the recorded ones: IMAGE_RECORD_SHA256 has the box
// build it again.
func (m *taskImages) loadNow(a Account, l *imageLoad, then func() error) error {
	m.loadMu.Lock()
	defer m.loadMu.Unlock()
	m.mu.Lock()
	l.running = true
	m.mu.Unlock()
	defer m.t.starts.lock(a.Name)()
	if m.t.fenced != nil && m.t.fenced() { // the agent's user manager is frozen
		return errHeld
	}
	r, err := m.recorded()
	if errors.Is(err, sql.ErrNoRows) {
		return errNoImage
	} else if err != nil {
		return err
	}
	if err := m.t.ensurePodman(a); err != nil {
		return err
	}
	held := false
	if then == nil {
		if unlock := m.benchLocks.lockWithin(a.Name, 100*time.Millisecond); unlock != nil { // else a build or a rollback runs, which prunes
			defer unlock()
			held = true
			m.pruneBench(a) // first: what goes may be the room for a new task image
		}
	}
	had, err := m.give(a, taskRepo, r.Config, m.archive(r), func() error { return m.usable(r) })
	if err != nil {
		return err
	}
	m.mu.Lock()
	m.loaded[a.UID] = r.Config
	m.mu.Unlock()
	if had {
		m.dropOld(a, r)
	}
	if then != nil {
		return then()
	}
	return m.loadBench(a, held)
}

// rmi removes images from a's podman by their ids. With -f the containers that use them go too: the one that a load ended in, and what a
// task or a session left when it ended while a's disk was full, since podman can't remove a container then (#1001). Never while something
// of a's runs, or a session is about to: -f ends the container of that one as well. loadNow's locks are held.
func (m *taskImages) rmi(a Account, ids ...string) error {
	args := []string{"rmi", "-f", "-i"}
	if _, open, err := attach.Blocked(m.t.db, a.Name); open || err != nil || m.t.agentLive(a.UID) {
		args = []string{"rmi", "-i"}
	}
	return m.podman(5*time.Minute, a, append(args, ids...)...)
}

// give puts image cfg from its archive in a's podman, by the name repo and its id's first 12 digits, unless a's podman
// has it, as had says. check passes before podman reads the archive; nil: it has. The image gets its name last, once its
// files are on the disk: podman takes an image that lost files to a power cut for whole. loadNow's locks are held.
func (m *taskImages) give(a Account, repo, cfg, archive string, check func() error) (had bool, err error) {
	id := strings.TrimPrefix(cfg, "sha256:")
	name := repo + id[:12]
	had = m.podman(30*time.Second, a, "image", "exists", name) == nil
	if !had {
		if check != nil {
			if err := check(); err != nil {
				return false, err
			}
		}
		// what a load left that ended before the name. A call that ran out of time or memory looks like no image too, while a's tasks run on it
		if err := m.rmi(a, id); err != nil {
			return false, err
		}
		t0 := time.Now()
		if err := m.podman(loadMax, a, "load", "-q", "-i", archive); err != nil {
			return false, err
		}
		if err := m.podman(30*time.Second, a, "image", "exists", id); err != nil {
			return false, fmt.Errorf("podman load gave no image %s: %v", id, err)
		}
		log.Printf("%s: agent %s has %s, loaded in %d s", name, a.Name, cfg, int(time.Since(t0).Seconds()))
	}
	// the first container under keep-id has podman copy the image's files to the ids it maps, seconds that no task
	// should wait for; later ones take that copy
	if err := m.podman(loadMax, a, "run", "--rm", "--pull=never", "--network=none", "--userns=keep-id", "--read-only", "--cap-drop=all",
		"--security-opt=no-new-privileges", "--security-opt=seccomp="+m.t.cfg.Seccomp, "--log-driver=none", cfg, "/usr/bin/true"); err != nil {
		return had, err
	}
	if had {
		return true, nil
	}
	m.sync()
	for _, args := range [][]string{{"untag", id}, {"tag", id, name}} { // no name of podman's own beside it: rmi by id takes one at most (dropOld)
		if err := m.podman(30*time.Second, a, args...); err != nil {
			return false, err
		}
	}
	return false, nil
}

// dropOld removes the images recorded before r from a's podman. Only a pass that found r there does it, a day after the
// load or at rootd's next start: a session that chose the older one just before the load still gets it.
func (m *taskImages) dropOld(a Account, r builtImage) {
	rows, err := m.t.db.Query(`SELECT config_digest FROM task_images WHERE config_digest != ?`, r.Config)
	if err != nil {
		log.Printf("task image: %v", err)
		return
	}
	var old []string
	for rows.Next() {
		var d string
		if rows.Scan(&d) == nil {
			old = append(old, strings.TrimPrefix(d, "sha256:"))
		}
	}
	rows.Close()
	if len(old) == 0 {
		return
	}
	if err := m.rmi(a, old...); err != nil {
		log.Printf("task image: agent %s keeps an older image until the next check: %v", a.Name, err)
	}
}

// ready returns once agent a's podman has an image to run, or why it has none: *imagePending past imageWait. It waits for
// no build, and for no load but a's own that runs: until then a runs the image it has. An agent with a workbench image
// waits for that one, as its tasks need what it adds. A start calls it before it registers anything.
func (m *taskImages) ready(a Account) error {
	_, w, err := m.current(a)
	if err != nil {
		return err
	}
	m.mu.Lock()
	l := m.loads[a.UID]
	ok := m.loaded[a.UID] != "" && (w.Config == "" || m.bench[a.UID] == w.Config) &&
		(l == nil || !l.running) // a load that runs holds the starts lock, which a launch takes
	m.mu.Unlock()
	if ok {
		return nil
	}
	l = m.load(a)
	t := time.NewTimer(imageWait)
	defer t.Stop()
	select {
	case <-l.done:
		return l.err
	case <-t.C:
		why := "the task image is being loaded for agent " + a.Name + ": try again in a minute"
		m.mu.Lock()
		defer m.mu.Unlock()
		if err := m.failed[a.UID]; err != nil { // no other start may hear it: each load of an agent whose disk limit is too small fails
			why += ". The last load failed: " + trunc(err.Error(), 1024)
		}
		return &imagePending{why}
	}
}

// of is the image a start of agent a runs, with the agent's starts lock held: its workbench image, or else the task image
// its podman has.
func (m *taskImages) of(a Account) (string, error) {
	_, w, err := m.current(a)
	if err != nil {
		return "", err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	d := m.loaded[a.UID]
	if w.Config != "" {
		if d = w.Config; m.bench[a.UID] != d {
			d = ""
		}
	}
	if d != "" {
		return d, nil
	}
	return "", &imagePending{"agent " + a.Name + "'s podman has no task image yet: try again in a minute"}
}

// imageLoops stops what an earlier rootd left running for the images, its pulls and its build, then keeps the listed
// bases' archives and the task image.
func (s *server) imageLoops(ctx context.Context) {
	if !s.untilKept(ctx) { // a build would delete the older release's archive
		return
	}
	s.sweepPulls() // the task image's archives come through one of them
	if s.tasks.images != nil {
		if _, err := s.systemctl("stop", "osbuild-image@task-*.service", "osbuild-fetch@task-*.service"); err != nil { // a workbench's is its row's (Reconcile)
			log.Printf("task image: stopping an earlier rootd's build: %v", err)
		}
		go s.tasks.images.run(ctx)
	}
	s.baseLoop(ctx)
}

// status is agentbox status's image section (#757): the state, the recorded image and the agents whose podman has it.
func (m *taskImages) status() map[string]any {
	names, _ := m.agents()
	uids := map[string]uint32{}
	for _, n := range names {
		if a, err := m.t.cfg.Accounts.Lookup(n); err == nil {
			uids[n] = a.UID
		}
	}
	r, err := m.recorded()
	m.mu.Lock()
	defer m.mu.Unlock()
	st := map[string]any{"state": m.state}
	if m.why != "" {
		st["error"], st["nextTry"] = trunc(escaped(m.why), 1024), m.next.UTC().Format(time.RFC3339)
	}
	if err == nil {
		has := []string{}
		for n, u := range uids {
			if m.loaded[u] == r.Config {
				has = append(has, n)
			}
		}
		slices.Sort(has)
		st["image"], st["id"], st["release"], st["builtAt"], st["agents"] = r.Config, r.ID, r.Release, time.UnixMilli(r.Built).UTC().Format(time.RFC3339), has
	}
	return st
}

// imageStatus is the image section on any box: off on a test box that builds none.
func (s *server) imageStatus() map[string]any {
	if s.tasks == nil || s.tasks.images == nil {
		return map[string]any{"state": "off"}
	}
	return s.tasks.images.status()
}

// releaseBase is the checked archive of the release's own base, task.Base, and its config digest, for the task image's
// build: pulled when there is none. It lists the base too: after an upgrade that changed the Containerfile's FROM,
// bases.list still holds the ref of the release before alone, as ensureBases writes only a missing file.
func (s *server) releaseBase(ctx context.Context) (archive, cfg string, err error) {
	r, err := image.ParseRef(task.Base)
	if err != nil {
		return "", "", err
	}
	s.baseMu.Lock()
	defer s.baseMu.Unlock()
	list, dir, _ := s.basePaths()
	if cfg = s.baseReady(r); cfg == "" {
		if cfg, err = s.pullBase(ctx, r); err != nil {
			return "", "", err
		}
	}
	refs, err := readBases(list)
	switch {
	case err != nil:
	case slices.Contains(refs, r):
	case len(refs) >= maxBases:
		err = fmt.Errorf("it holds %d bases already, the most it may", len(refs))
	default:
		err = writeBases(list, append(refs, r))
	}
	if err != nil { // no app builds from the base then, but the task image does
		log.Printf("bases: %s does not list the release's own base, %s: %v", list, task.Base, err)
	}
	return filepath.Join(dir, r.Hex()+".tar"), cfg, nil
}
