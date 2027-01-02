package rootd

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"agentbox/internal/budgets"
	"agentbox/internal/ops"
	"agentbox/internal/rootd/cas"
	"agentbox/internal/rootd/gens"
	"agentbox/internal/rootd/osplan"
	"agentbox/internal/rootd/quota"
)

// The OS executor (ARCHITECTURE.md §3.3 steps 3 to 7, §5.2, #29): os_lock and the generation counter, an os row's
// re-check, build and one reboot step, and how the row settles, across the trial's reboot, from the lock, the unit
// states and the records on disk. Only osbuild-apply@ units write a generation, /bootpart or a trial's records. A unit's
// change and a rollback (osunit.go, #743) take the same steps as the packages here.

// osSchema: os_lock is the row that holds the OS from its re-check to its end (§3.3), whatever reboots come between. A
// lock needs its row in executing, moves only build, built, armed, and goes with its row's final move, never before it.
// An indeterminate row keeps it, as it keeps its CAS holds: only op.resolve moves that row on. gen_counter is the last
// generation number any build took, and only grows, so no number comes back, not even a discarded build's.
const osSchema = `
CREATE TABLE IF NOT EXISTS os_lock(id INTEGER PRIMARY KEY CHECK(id = 1), op TEXT NOT NULL, plan TEXT NOT NULL,
                     gen INTEGER NOT NULL CHECK(gen >= 1), state TEXT NOT NULL CHECK(state IN ('build','built','armed')),
                     taken_at INTEGER NOT NULL) STRICT;
CREATE TABLE IF NOT EXISTS gen_counter(id INTEGER PRIMARY KEY CHECK(id = 1), last INTEGER NOT NULL CHECK(last >= 0)) STRICT;
INSERT OR IGNORE INTO gen_counter(id, last) VALUES(1, 0);
CREATE TRIGGER IF NOT EXISTS os_lock_take BEFORE INSERT ON os_lock WHEN NEW.state != 'build' OR
                     NOT EXISTS (SELECT 1 FROM pending WHERE id = NEW.op AND state = 'executing')
                     BEGIN SELECT RAISE(ABORT, 'the OS lock is taken by a row that executes'); END;
CREATE TRIGGER IF NOT EXISTS os_lock_move BEFORE UPDATE ON os_lock WHEN NEW.id IS NOT OLD.id OR NEW.op IS NOT OLD.op OR NEW.plan IS NOT OLD.plan OR
                     NEW.gen IS NOT OLD.gen OR NEW.taken_at IS NOT OLD.taken_at OR OLD.state || '>' || NEW.state NOT IN ('build>built', 'built>armed')
                     BEGIN SELECT RAISE(ABORT, 'the OS lock has no such move'); END;
CREATE TRIGGER IF NOT EXISTS os_lock_free BEFORE DELETE ON os_lock WHEN EXISTS (SELECT 1 FROM pending WHERE id = OLD.op AND state IN ('executing','indeterminate'))
                     BEGIN SELECT RAISE(ABORT, 'the OS lock goes with the final move of its row'); END;
CREATE TRIGGER IF NOT EXISTS pending_os AFTER UPDATE OF state ON pending
                     WHEN NEW.state IS NOT OLD.state AND NEW.state IN ('executed','failed','refused','denied','expired')
                     BEGIN DELETE FROM os_lock WHERE op = NEW.id; END;
CREATE TRIGGER IF NOT EXISTS gen_counter_grows BEFORE UPDATE ON gen_counter WHEN NEW.id IS NOT OLD.id OR NEW.last <= OLD.last
                     BEGIN SELECT RAISE(ABORT, 'the generation counter only grows'); END;
CREATE TRIGGER IF NOT EXISTS gen_counter_kept BEFORE DELETE ON gen_counter BEGIN SELECT RAISE(ABORT, 'the generation counter is kept'); END;
`

// osHeld is os_lock's row: the pending id that holds it, the plan it builds, gen-M's number, and how far it is. A zero
// op is a free lock.
type osHeld struct {
	op, plan string
	gen      int
	state    string
	at       int64
}

func readOSLock(q rowQuerier) (osHeld, error) {
	var l osHeld
	err := q.QueryRow(`SELECT op, plan, gen, state, taken_at FROM os_lock WHERE id = 1`).Scan(&l.op, &l.plan, &l.gen, &l.state, &l.at)
	if errors.Is(err, sql.ErrNoRows) {
		err = nil
	}
	return l, err
}

// nextGen takes gen-M's number in tx: one above the counter and last, the highest on disk.
func nextGen(tx *sql.Tx, last int) (int, error) {
	var m int
	err := tx.QueryRow(`UPDATE gen_counter SET last = max(last, ?) + 1 WHERE id = 1 RETURNING last`, last).Scan(&m)
	return m, err
}

func (l osHeld) why() string {
	return fmt.Sprintf("%s holds the OS lock for %s (%s)", l.op, gens.Gen(l.gen), l.state)
}

// osBox is what the executor reads and runs on the box, each under its state dir. Tests stand in for it.
type osBox struct {
	dir     string
	pending func() (*gens.Pending, error)
	failed  func(gen string) (*gens.Failed, error)
	bootID  func() (string, error)
	saved   func() (string, error)                       // grubenv's saved_entry
	stale   func() (string, error)                       // gens.StaleGrub
	loader  func() (bool, error)                         // gens.LoaderWaits
	last    func() (int, error)                          // the highest generation number on disk
	doomed  func(all []int) ([]int, error)               // gens.Doomed
	target  func(gen string) (k, why string, e error)    // gens.Target, of the generations on disk
	flock   func(wait bool) (func(), error)              // gens.Lock
	free    func() (uint64, error)                       // the pool's free bytes, every write counted
	boot    func(gen string) (dir, free uint64, e error) // the bytes of gen's boot dir, and /bootpart's free ones
	net     func() gens.Net                              // ReadNet
	zone    func() (*time.Location, error)               // boxZone
	apply   func(gens.ApplyUnit) error
	// how long a row waits for gens' flock, and an armed one for the reboot rootd asked for
	flockWait, rebootWait time.Duration
}

var hostOS = osBox{gens.StateDir, gens.ReadPending, gens.ReadFailed, gens.BootID, savedEntry, gens.StaleGrub, gens.LoaderWaits, lastGen, gens.Doomed, rollbackTarget,
	gens.Lock, poolFree, bootRoom, ReadNet, boxZone, gens.RunApply, time.Minute, 10 * time.Minute}

func (s *server) box() *osBox {
	if s.osb != nil {
		return s.osb
	}
	return &hostOS
}

func savedEntry() (string, error) {
	env, err := gens.ReadGrubEnv()
	return env["saved_entry"], err
}

// diskGens are the generations on disk: each that has a boot dir, or a subvolume, which rootd sees only in btrfs's list, as
// its sandbox mounts nothing.
func diskGens() ([]int, error) {
	es, err := os.ReadDir(gensDir)
	if err != nil {
		return nil, err
	}
	out, err := quota.Run("btrfs", "subvolume", "list", "/")
	if err != nil {
		return nil, err
	}
	return append(genNums(es), subvolGens(string(out))...), nil
}

// lastGen is the highest generation number on disk, also of a trial's failed/ record.
func lastGen() (int, error) {
	all, err := diskGens()
	if err != nil {
		return 0, err
	}
	failed, _ := filepath.Glob(filepath.Join(failedDir, "gen-*.json"))
	return gens.LastGen(all, failed), nil
}

func rollbackTarget(gen string) (k, why string, err error) {
	all, err := diskGens()
	if err != nil {
		return "", "", err
	}
	return gens.Target(gen, all)
}

func genNums(es []os.DirEntry) (all []int) {
	for _, e := range es {
		if n, ok := gens.GenNum(e.Name()); ok {
			all = append(all, n)
		}
	}
	return all
}

// subvolGens are the generations of a `btrfs subvolume list`: the subvolumes @gen-N of the pool's top level.
func subvolGens(list string) (all []int) {
	for _, l := range strings.Split(list, "\n") {
		_, p, _ := strings.Cut(l, " path ")
		if g, ok := strings.CutPrefix(p, "@"); ok {
			if n, ok := gens.GenNum(g); ok {
				all = append(all, n)
			}
		}
	}
	return all
}

func poolFree() (uint64, error) {
	dir, err := quota.AllocationDir()
	if err != nil {
		return 0, err
	}
	return quota.Free(dir)
}

// bootRoom reads gen's boot dir: the files right in it, as the booted one also shows the ESP and /bootpart/grub below it.
func bootRoom(gen string) (dir, free uint64, err error) {
	es, err := os.ReadDir(filepath.Join(gensDir, gen))
	if err != nil {
		return 0, 0, err
	}
	for _, e := range es {
		fi, err := e.Info()
		if err != nil {
			return 0, 0, err
		}
		if fi.Mode().IsRegular() {
			dir += uint64(fi.Size())
		}
	}
	var st syscall.Statfs_t
	err = syscall.Statfs(gensDir, &st)
	return dir, uint64(st.Bavail) * uint64(st.Bsize), err
}

// osBusy says why no OS change may start now, "" if one may: a row holds os_lock, or a trial is pending, also one with no
// row. Every os binder and maint ask it first, so a refused one writes nothing. What can't be read is busy.
func (s *server) osBusy() string {
	l, err := readOSLock(s.reader())
	if err == nil && l.op != "" {
		return l.why()
	}
	var p *gens.Pending
	if err == nil {
		p, err = s.box().pending()
	}
	switch {
	case err != nil:
		return "whether an OS change runs is unknown: " + err.Error()
	case p != nil:
		return "the trial of " + p.Entry + " is pending"
	}
	return ""
}

// takeOS takes os_lock for row id and its plan, or says why not: for the kept generation gen, which a rollback goes back
// to, or with gen 0 for the one it builds, gen-M, whose number it takes in the same transaction. It holds gens' flock
// meanwhile, as each osbuild-apply@ unit does for its whole run, and waits up to flockWait for it: one that restores
// saved_entry holds it for seconds.
func (s *server) takeOS(id, plan string, gen int) (busy string, err error) {
	b := s.box()
	var unlock func()
	for end := time.Now().Add(b.flockWait); ; time.Sleep(200 * time.Millisecond) {
		if unlock, err = b.flock(false); !errors.Is(err, gens.ErrLocked) {
			break
		}
		if s.stopping.Load() || time.Now().After(end) {
			return err.Error(), nil
		}
	}
	if err != nil {
		return "", err
	}
	defer unlock()
	if why := s.osBusy(); why != "" { // it may have changed while this waited
		return why, nil
	}
	last := 0
	if gen == 0 {
		if last, err = b.last(); err != nil {
			return "", err
		}
	}
	for _, f := range []string{gens.ResultFile(id), gens.JobFile(id)} { // earlier rows': each has ended; and an earlier release's root plans
		os.RemoveAll(filepath.Dir(filepath.Join(b.dir, f)))
	}
	tx, err := s.db.Begin()
	if err != nil {
		return "", err
	}
	defer tx.Rollback()
	does := "goes back to"
	if gen == 0 {
		does = "builds"
		gen, err = nextGen(tx, last)
	}
	if err == nil {
		_, err = tx.Exec(`INSERT INTO os_lock(id, op, plan, gen, state, taken_at) VALUES(1, ?, ?, ?, 'build', ?)`, id, plan, gen, s.clock().UnixMilli())
	}
	if err == nil {
		err = tx.Commit()
	}
	if err == nil {
		log.Printf("pending %s: holds the OS lock and %s %s", id, does, gens.Gen(gen))
	}
	return "", err
}

// moveOS moves row id's lock to state.
func (s *server) moveOS(id, state string) error {
	res, err := s.db.Exec(`UPDATE os_lock SET state = ? WHERE op = ?`, state, id)
	if err == nil {
		if n, _ := res.RowsAffected(); n != 1 {
			err = errors.New("the row holds no OS lock")
		}
	}
	return err
}

// osRecheck is an os row's re-check before its INTENT (§5.2), in this order: the quota fence and any other OS change, BUSY;
// then each of checks, whose reason "" passes; then it takes os_lock for plan and gen (takeOS), or BUSY. A refusal takes
// nothing.
func (s *server) osRecheck(id string, p pendingP, plan string, gen int, checks ...func() (ops.Denial, string)) reply {
	busy := floor(ops.Busy, "", p.Name)
	if s.fenced.Load() {
		return s.refusal(id, busy, "the quota fence is up: nothing is built until the rescan ends")
	}
	if why := s.osBusy(); why != "" {
		return s.refusal(id, busy, why)
	}
	for _, check := range checks {
		if d, why := check(); why != "" {
			return s.refusal(id, d, why)
		}
	}
	why, err := s.takeOS(id, plan, gen)
	switch {
	case err != nil:
		return s.refusal(id, floor(ops.EffectFailed, "", p.Name), "the OS lock: "+err.Error())
	case why != "":
		return s.refusal(id, busy, why)
	}
	return nil
}

// staleBase is the denial of a row whose base is no longer the box's.
func staleBase(op string) ops.Denial {
	return ops.Deny(ops.Stale, "stale_base", ops.Slots{Op: op, By: "floor"})
}

// Recheck is an os.pkg row's: the room for its closure, BUSY, then the base it was planned on, STALE{stale_base}.
func (k osPkg) Recheck(s *server, id string, p pendingP, raw json.RawMessage) reply {
	b, err := osplan.ParseBound(raw)
	if err != nil {
		return s.refusal(id, floor(ops.EffectFailed, "", p.Name), err.Error())
	}
	return s.osRecheck(id, p, b.ClosureHash, 0,
		func() (ops.Denial, string) {
			why, err := s.osRoom(b)
			return noRoom(p.Name, why, err)
		},
		func() (ops.Denial, string) { return staleBase(p.Name), s.osStale(b.BaseGen, b.BaseDpkg) })
}

// noRoom is the denial of a row whose build has no room, as why says, or whose room can't be told, as err does.
func noRoom(op, why string, err error) (ops.Denial, string) {
	if err != nil {
		return floor(ops.EffectFailed, "", op), "the room for the build: " + err.Error()
	}
	return floor(ops.Busy, "", op), why
}

// osRoom says what room closure b lacks, "" if none: for its .debs and what they take installed, as the clone shares its
// base's files and keeps each one the closure replaces, and for two boot dirs, gen-M's and the initrds dracut remakes
// beside the ones they replace.
func (s *server) osRoom(b osplan.Bound) (string, error) {
	if s.osp == nil {
		return "", errors.New("no planner")
	}
	_, x, err := s.osp.open(b.Snapshot)
	if err != nil {
		return "", err
	}
	need, err := b.InstalledBytes(x)
	if err != nil {
		return "", err
	}
	return s.roomFor("the closure", need+b.DebBytes(), b.BaseGen, 2)
}

// roomFor says what room what, a build on base, lacks, "" if none: pool free space less disk.reserve_bytes must hold need,
// and /bootpart dirs more copies of base's boot dir.
func (s *server) roomFor(what string, need, base int64, dirs uint64) (string, error) {
	bud, err := budgets.Read(s.budgetsPath())
	if err != nil {
		return "budgets.toml does not parse: " + trunc(err.Error(), 900), nil
	}
	free, err := s.box().free()
	if err != nil {
		return "", err
	}
	if res := bud.Get("disk.reserve_bytes"); int64(free)-res < need {
		return fmt.Sprintf("%s takes %d bytes, and the pool has %d free with %d in reserve", what, need, free, res), nil
	}
	dir, free, err := s.box().boot(gens.Gen(int(base)))
	if errors.Is(err, fs.ErrNotExist) {
		return "", nil // the base is gone: the base check says so
	}
	if err == nil && free < dirs*dir {
		return fmt.Sprintf("%s takes %d bytes of /bootpart, which has %d free", what, dirs*dir, free), nil
	}
	return "", err
}

// osStale says how the box differs from the base a row binds, "" if it doesn't: the running generation is the committed one
// and gen-<base>, and its dpkg status hashes to dpkg, "" for a rollback, which changes no package (§3.3 step 3).
func (s *server) osStale(base int64, dpkg string) string {
	gen, k, err := booted()
	if err != nil {
		return "the booted generation: " + err.Error()
	}
	c, err := committedEntry()
	if err != nil || c != gens.Entry(gen, k) {
		return fmt.Sprintf("booted %s is not the committed %q (%v)", gens.Entry(gen, k), c, err)
	}
	if want := gens.Gen(int(base)); gen != want {
		return fmt.Sprintf("the box runs %s, and the change is for %s", gen, want)
	}
	if dpkg == "" {
		return ""
	}
	h, err := s.dpkgHash()
	if err != nil {
		return "the dpkg status: " + err.Error()
	}
	if h != dpkg {
		return fmt.Sprintf("the dpkg status hashes to %.12s, and the change is for %.12s", h, dpkg)
	}
	return ""
}

// dpkgHash is the hash of the running generation's dpkg status, a row's baseDpkg.
func (s *server) dpkgHash() (string, error) {
	p := dpkgStatus
	if s.osp != nil {
		p = s.osp.status
	}
	b, err := os.ReadFile(p)
	return gens.Hash(b), err
}

// errOSLeft: rootd stops, so the row stays executing, and the next start settles it from the records (osReconcile). A build
// keeps no stop of rootd waiting.
var errOSLeft = errors.New("rootd stops: the row stays executing for its next start to settle")

// osStep runs f, one step of row id's build, and waits for it only while rootd doesn't stop: then no step starts, and one
// that runs has a tick more to end. AGENTBOX_TEST_OS_HOLD's file point holds it first (test VMs only).
func (s *server) osStep(id, point string, f func() error) error {
	if s.stopping.Load() {
		return errOSLeft
	}
	done := make(chan error, 1)
	go func() {
		if s.cfg.OSHold != "" {
			HoldWhile(filepath.Join(s.cfg.OSHold, point), "pending "+id+": holds before "+point+" (AGENTBOX_TEST_OS_HOLD)")
		}
		if s.stopping.Load() {
			done <- errOSLeft
			return
		}
		done <- f()
	}()
	t := time.NewTicker(100 * time.Millisecond)
	defer t.Stop()
	for left := false; ; {
		select {
		case err := <-done:
			return err
		case <-t.C:
			if left {
				return errOSLeft
			}
			left = s.stopping.Load()
		}
	}
}

// Effect builds an os.pkg row's closure as gen-M, arms its trial and reboots the box into it (osEffect). The unit checks
// each .deb against its bound hash and the entries against the closure hash again (gens.Build).
func (k osPkg) Effect(s *server, id string, p pendingP, raw json.RawMessage) effectOut {
	b, err := osplan.ParseBound(raw)
	if err != nil {
		return effectOut{d: floor(ops.EffectFailed, "", p.Name), detail: err.Error(), err: err}
	}
	return s.osEffect(id, p, func(gen string) error {
		var debs string
		if err := s.osStep(id, "fetch", func() error { // in osbuild-fetch@ (debs)
			digest, err := s.debs(id, p)
			if err == nil {
				debs, err = s.cas.Open(cas.Debs, digest)
			}
			return err
		}); err != nil {
			return err
		}
		bud, err := budgets.Read(s.budgetsPath())
		if err != nil {
			return err
		}
		r, err := s.osBuild(id, gens.ApplyUnit{Gen: gen, Closure: b.ClosureHash, Debs: debs, Reserve: bud.Get("disk.reserve_bytes")}, raw)
		if err != nil {
			return err
		}
		stale := func() error { return staleErr(s.osStale(b.BaseGen, b.BaseDpkg)) }
		if p.night != nil {
			defer s.rebooting.Store(false) // no reboot came
			if err := s.nightWait(id, p, b); err != nil {
				return err
			}
			stale = func() error { return s.nightStale(p, b) }
		}
		return s.osReboot(id, p, gens.ApplyUnit{Mode: gens.ApplyArm, Gen: gen, Closure: b.ClosureHash, Entry: r.Entry, ServiceState: r.ServiceState, BootMarks: r.BootMarks}, stale)
	})
}

// osEffect runs an os row once its INTENT is ACKed (§3.3 steps 3 to 5): run builds the lock's generation, or a rollback's
// goes back to it, arms its trial and reboots the box into it. The row ends after the reboot, in osReconcile. A failure
// before that disarms and discards the generation (osDiscard) and fails the row; it reboots nothing.
func (s *server) osEffect(id string, p pendingP, run func(gen string) error) effectOut {
	l, err := readOSLock(s.db)
	if err == nil && l.op != id {
		err = errors.New("the row holds no OS lock")
	}
	if err != nil {
		return effectOut{d: floor(ops.EffectFailed, "", p.Name), detail: err.Error(), err: err}
	}
	gen := gens.Gen(l.gen)
	err = run(gen)
	if err == nil || errors.Is(err, errOSLeft) { // armed for root's own reboot, or rootd stops
		return effectOut{unknown: true, err: err}
	}
	log.Printf("pending %s: %s: %s", id, gen, escaped(err.Error())) // one line: a package's file names can be in it
	s.startServices()                                               // before the discard, whose deletes and qgroup check can take minutes
	if derr := s.osDiscard(id, gen); derr != nil {
		return effectOut{unknown: true, err: errors.Join(err, derr)} // it may still be armed: the row can't end yet
	}
	out := effectOf(p.Name, nil, err)
	if out.detail == "" {
		out.detail = err.Error()
	}
	out.detail = trunc(escaped(out.detail), 1024)
	return out
}

// staleErr is why, how the box left a row's base (osStale), as the error of its reboot step, nil for "".
func staleErr(why string) error {
	if why == "" {
		return nil
	}
	return errors.New("stale_base: " + why)
}

// osBuild builds u's generation for row id in osbuild-apply@, from raw, what the row binds. It returns the result the unit
// wrote, with the generation's boot entry, and leaves the lock built: nothing boots it yet.
func (s *server) osBuild(id string, u gens.ApplyUnit, raw json.RawMessage) (r gens.Result, err error) {
	u.Mode, u.Op = gens.ApplyBuild, id
	job := filepath.Join(s.box().dir, gens.JobFile(id))
	if err := os.MkdirAll(filepath.Dir(job), 0o700); err != nil {
		return r, err
	}
	if err := gens.WriteAtomic(job, raw, 0o600); err != nil {
		return r, err
	}
	defer os.Remove(job)
	err = s.osStep(id, "build", func() error {
		log.Printf("pending %s: unit %s builds %s", id, gens.UnitName(u.Gen), u.Gen) // the gates count builds by this line
		if s.cfg.SealCrash != nil {
			go s.crashOnce(filepath.Join(gensDir, u.Gen))
		}
		return s.applyNow(u)
	})
	if errors.Is(err, errOSLeft) {
		return r, err
	}
	rb, rerr := os.ReadFile(filepath.Join(s.box().dir, gens.ResultFile(id)))
	if rerr == nil {
		rerr = json.Unmarshal(rb, &r)
	}
	g, _, ok := gens.ParseEntry(r.Entry)
	switch {
	case rerr != nil:
		return r, errors.Join(err, rerr)
	case !r.OK:
		return r, errors.New(r.Error)
	case err != nil:
		return r, err
	case !ok || g != u.Gen:
		return r, fmt.Errorf("the build names %q as %s's entry", r.Entry, u.Gen)
	}
	return r, s.moveOS(id, "built")
}

// crashOnce fires the crash point os.build once dir, gen-M's boot dir, is there: rootd dies while its unit builds.
func (s *server) crashOnce(dir string) {
	for {
		if _, err := os.Stat(dir); err == nil {
			s.crash("os.build")
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
}

// osReboot is an os row's one reboot step (§3.3 step 5), which nothing follows but the reboot: an armed trial boots at
// the next reboot of any cause and commits once healthy, so nothing may end the row after the arm but its trial. Under
// the lock it reads what the network gives the base, saves the state of ntfy and Tailscale if the plan that was built moves
// either (osSaveServices), checks the base once more with stale, arms the generation in osbuild-apply@ as u says, and
// reboots; root's noReboot (#740) leaves that reboot to root, whose trial saves that state itself, and is the one nil. An
// error means the box still runs the base, with the generation armed or not: startServices and osDiscard take it back.
func (s *server) osReboot(id string, p pendingP, u gens.ApplyUnit, stale func() error) error {
	u.Op, u.NoReboot = id, p.noReboot
	u.Signed = p.signed && u.Mode == gens.ApplyArm // a rollback's packages are older: it writes no boot loader (#742)
	// first, and before anything stops for the reboot: a service that is down reads as one the base never had, and
	// health then lets a trial commit without it (#741)
	if err := s.osStep(id, "base", func() error { base := s.box().net(); u.Base = &base; return nil }); err != nil {
		return err
	}
	if u.ServiceState && !u.NoReboot {
		if err := s.osSaveServices(id, u.Gen); err != nil {
			return err
		}
	}
	if err := s.osStep(id, "arm", func() error {
		if err := stale(); err != nil {
			return err
		}
		return s.applyNow(u)
	}); err != nil {
		return err
	}
	if err := s.moveOS(id, "armed"); err != nil {
		return err
	}
	if u.NoReboot {
		log.Printf("pending %s: %s is armed: the next reboot tries it", id, u.Entry)
		return nil
	}
	return s.osStep(id, "reboot", func() error {
		log.Printf("pending %s: %s is armed: the box reboots into it", id, u.Entry)
		if _, err := s.systemctl("reboot"); err != nil {
			return err
		}
		wait := s.box().rebootWait
		time.Sleep(wait)
		return fmt.Errorf("no reboot came within %v", wait)
	})
}

// osDiscard ends row id's gen with no reboot into it: what still fetches or builds it stops, and osbuild-apply@ --disarm
// takes back its one-time boot and deletes it, unless retention keeps it, as a rollback's. An error means it may still be
// armed, and then the row may not end. A generation that is only left over goes with the next build's prune.
func (s *server) osDiscard(id, gen string) error {
	if err := s.osStop(id, gen); err != nil {
		return err
	}
	err := s.applyNow(gens.ApplyUnit{Mode: gens.ApplyDisarm, Gen: gen, Op: id})
	if err == nil {
		return nil
	}
	if p, perr := s.box().pending(); perr != nil || p != nil && p.Op == id {
		return errors.Join(err, perr)
	}
	log.Printf("pending %s: %s is not armed, but not all of it went: %v; the next build deletes the rest", id, gen, err)
	return nil
}

// debsUnit is the osbuild-fetch@ instance that downloads row id's .debs.
func debsUnit(id string) string { return "osbuild-fetch@debs-" + id }

// osStop stops what still fetches, builds or arms row id's gen. A commit and a settle of gen have the same unit name, so
// the caller knows that no reboot has tried gen, or holds osUnits' leave.
func (s *server) osStop(id, gen string) error {
	return s.stopUnits(id, debsUnit(id)+".service", gens.UnitName(gen))
}

// stopUnits stops each of units that still works for row id.
func (s *server) stopUnits(id string, units ...string) error {
	for _, u := range units {
		st, err := s.unitRuns(u)
		if err != nil {
			return err
		}
		if st != "" {
			log.Printf("pending %s: %s is %s: stopped", id, u, st)
			if _, err := s.systemctl("stop", u); err != nil {
				return err
			}
		}
	}
	return nil
}

// unitRuns is unit's ActiveState while it runs, starts, stops or waits for its next restart, and "" else.
func (s *server) unitRuns(unit string) (string, error) {
	m, err := s.unitProps(unit, "ActiveState")
	if st := m["ActiveState"]; st != "inactive" && st != "failed" {
		return st, err
	}
	return "", err
}

// Reconcile settles an os.pkg row (osReconcile).
func (k osPkg) Reconcile(s *server, row pendingRow, p pendingP) reply { return s.osReconcile(row, p) }

// osReconcile settles an executing os row (§5.2 recovery) from os_lock, the unit states and the records on disk that name
// its id. It never builds, arms or reboots. First it tends what the last boot left (tendOS, #740), which marks a trial the
// box fell back from failed. A trial that waits for health, or for the reboot root's noReboot left to root, stays
// executing. A committed gen-M is executed, also while its commit's unit still prunes; a failed trial is pruned, and
// anything that never got its reboot is disarmed and discarded (osDiscard), after what an earlier rootd left at work on it
// stops: both are EFFECT_FAILED, and wait for any other unit to end.
func (s *server) osReconcile(row pendingRow, p pendingP) reply {
	id, b := row.ID, s.box()
	wait := func(why string) reply {
		return reply{"ok": false, "id": id, "state": "executing", "retry": true, "error": why}
	}
	failed := func(why string) reply {
		return s.ended(id, p, effectOut{d: floor(ops.EffectFailed, "", p.Name), detail: trunc(escaped(why), 1024)})
	}
	if s.stopping.Load() {
		return wait(errOSLeft.Error())
	}
	l, err := readOSLock(s.db)
	if err != nil {
		return wait("the OS lock: " + err.Error())
	}
	if l.op != id {
		return failed("it holds no OS lock, so nothing of it can be found") // its Recheck takes one before any INTENT
	}
	gen := gens.Gen(l.gen)
	release, held := s.osUnits()
	if held == nil {
		defer release()
		if err := s.tendOS(); err != nil {
			return wait(err.Error())
		}
	}
	trial, terr := b.pending()
	rec, ferr := b.failed(gen)
	bid, ierr := b.bootID()
	bg, bk, gerr := booted()
	c, cerr := committedEntry()
	if err := errors.Join(terr, ferr, ierr, gerr, cerr); err != nil {
		return wait(err.Error())
	}
	cg, _, _ := gens.ParseEntry(c)
	why, tried := gen+" was never armed: rootd or the box stopped before its trial", false
	if trial != nil && trial.Op == id && (trial.BootID != bid || trial.NoReboot) && l.state == "built" {
		if err := s.moveOS(id, "armed"); err != nil { // rootd or the box went down between the arm and the lock's move
			return wait(err.Error())
		}
	}
	switch {
	case trial != nil && trial.Op != id:
		return wait("another trial is pending: " + trial.Entry)
	case trial != nil && trial.BootID != bid && trial.Entry == gens.Entry(bg, bk):
		return wait("the trial of " + trial.Entry + " runs: it commits once healthy, or the boot deadline falls back")
	case trial != nil && trial.BootID != bid:
		return wait(fmt.Sprintf("the box fell back from %s, which no unit marked failed yet: %v", trial.Entry, held))
	case trial != nil && trial.NoReboot: // no retry, so no sweep logs it: armedAlert says it once a day
		return reply{"ok": false, "id": id, "state": "executing", "error": trial.Entry + " waits for root's reboot"}
	case trial != nil:
		why = gen + " was armed, and no reboot came"
	case cg == gen:
		if p.Name == "os.rollback" { // before the row ends, and again if rootd dies in between: no nightly undoes it (#744)
			if err := s.endUpdatePolicy(); err != nil {
				return wait("the update policy: " + err.Error())
			}
		}
		log.Printf("pending %s: %s is committed: RESULT executed", id, gen)
		return s.result(id, p, "executed", ops.Denial{}, map[string]any{"gen": int64(l.gen)}, "")
	case rec != nil && rec.Op == id:
		why, tried = "the trial of "+rec.Entry+" failed: the box ran "+rec.Booted+" instead", true
	}
	if held != nil && !tried { // the unit an earlier rootd started for gen holds gens' flock while it runs
		if err := s.osStop(id, gen); err != nil {
			return wait(err.Error())
		}
		if release, held = s.osUnits(); held == nil {
			defer release()
		}
	}
	if held != nil {
		return wait(held.Error())
	}
	log.Printf("pending %s: %s: taken back", id, why)
	if tried {
		if err := s.nightFell(row); err != nil {
			return wait("the nightly's fallbacks: " + err.Error())
		}
	}
	if err := s.osDiscard(id, gen); err != nil {
		return wait(err.Error())
	}
	return failed(why)
}

// settleOS runs osReconcile for the row that holds os_lock now, not at the next sweep, or with no such row tends what the
// last boot left (tendOS): at rootd's start, once it listens, as a discard's qgroup check asks it, for os.settled, and
// after a commit.
func (s *server) settleOS() {
	l, err := readOSLock(s.reader())
	if err != nil {
		log.Printf("the OS lock: %v", err)
		return
	}
	if l.op == "" {
		if release, err := s.osUnits(); err == nil {
			defer release()
			if err := s.tendOS(); err != nil {
				log.Printf("os: %v", err)
			}
		}
		return
	}
	if _, busy := s.inflight.Load(l.op); busy { // it runs or settles now, and health asks every 50 s
		return
	}
	if rep := s.reconcileRow(l.op); rep["retry"] == true {
		log.Printf("pending %s: left executing: %v", l.op, rep["error"])
	}
}

// osSettled is os.settled{gen} on rootd-admin.sock from uid 0: a commit's unit sends it once the trial is the default, and
// each health run of the committed generation. It only says when to look: the lock and the state on disk decide, and gen
// is not read.
func (s *server) osSettled(p peer) reply {
	if p.uid != 0 {
		return fail("bad_request")
	}
	go s.settleOS()
	return reply{"ok": true}
}

// armedEvery is how often an armed trial with no row alerts.
const armedEvery = 24 * time.Hour

// armedAlert is the sweep's look at a trial that root's apply --no-reboot armed and no reboot has tried yet, also an
// earlier release's, which has no row: it holds every OS change, and the next reboot of any cause boots it, so it alerts
// once a day. The time of the last alert is in memory: a rootd restart may send one more.
func (s *server) armedAlert() {
	b := s.box()
	p, err := b.pending()
	if err != nil || p == nil || p.Op != "" && !p.NoReboot {
		return
	}
	if bid, err := b.bootID(); err != nil || bid != p.BootID {
		return
	}
	fi, err := os.Stat(filepath.Join(b.dir, "pending.json"))
	if err != nil {
		return
	}
	last := fi.ModTime()
	if s.armedAt.After(last) {
		last = s.armedAt
	}
	now := s.clock()
	if now.Sub(last) < armedEvery {
		return
	}
	s.armedAt = now
	s.alertOS("the one-time boot of " + p.Gen + " waits for a reboot: until then every OS change is refused busy, and any reboot tries it")
}

// osNote is what a human on the box should know of an OS change under way (§3.2): what holds the OS, and that what they
// change by hand on the running generation doesn't outlive it. warning is "" while none is.
type osNote struct{ lock, warning string }

func noteOf(q rowQuerier, b *osBox) (osNote, error) {
	l, err := readOSLock(q)
	if err != nil {
		return osNote{}, err
	}
	gen, n := gens.Gen(l.gen), osNote{lock: "free"}
	if l.op != "" {
		n.lock = fmt.Sprintf("%s (%s) holds it for %s: %s, since %s", l.op, opName(q, l.op), gen, l.state, time.UnixMilli(l.at).UTC().Format(time.RFC3339))
	} else {
		p, err := b.pending()
		if err != nil {
			return n, err
		}
		if p == nil {
			return n, nil
		}
		gen = p.Gen
		n.lock = "free, but the trial of " + p.Entry + " is pending"
	}
	n.warning = "edits in /etc and manual apt runs made now are lost when " + gen + " commits"
	if bg, _, err := booted(); err == nil && bg == gen {
		n.warning = "edits in /etc and manual apt runs made now are lost if " + gen + " falls back"
	}
	if rel, err := b.trialRelease(); err == nil && rel != "" {
		n.warning = "agentbox " + rel + " is on trial after the update, and takes nothing new until it is kept; " + n.warning
	}
	return n, nil
}

// osStatus is agentbox status's os section.
func (s *server) osStatus() map[string]any {
	n, err := noteOf(s.reader(), s.box())
	if err != nil {
		return map[string]any{"lock": "unknown: " + err.Error()}
	}
	m := map[string]any{"lock": n.lock}
	if n.warning != "" {
		m["warning"] = n.warning
	}
	if f := s.box().failedUpdate(); f != "" {
		m["update"] = f
	}
	return m
}

// OSBanner is the login banner's note while an OS change is under way, else "". It reads rootd.db itself, as no login
// waits for a daemon, and says nothing when it can't.
func OSBanner(path string) string {
	db, err := sql.Open("sqlite", "file:"+path+"?mode=ro&_pragma=busy_timeout(1000)")
	if err != nil {
		return ""
	}
	defer db.Close()
	n, err := noteOf(db, &hostOS)
	if err != nil || n.warning == "" {
		return ""
	}
	return "OS lock\n  " + n.lock + "\n  " + n.warning + "\n"
}
