package rootd

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"maps"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"agentbox/internal/ops"
	"agentbox/internal/rootd/cas"
	"agentbox/internal/rootd/gens"
	"agentbox/internal/rootd/osfloor"
	"agentbox/internal/rootd/osplan"
	"agentbox/internal/task"
)

// The OS planner's rootd half (ARCHITECTURE.md §3.3 step 1, §5.2, #739): the verified apt lists snapshot and its
// refresh, the os.pkg.* binders, which plan in osbuild-fetch@ and never download, os.generations and pkg.search, and
// maint.run.

// SnapshotRecord is os/lists/current.json: the snapshot rootd plans from, when it last verified it, and each suite's
// InRelease Date, the floor below which no later snapshot's may fall.
var SnapshotRecord = filepath.Join(gens.StateDir, "lists", "current.json")

const (
	listsStale   = 7 * 24 * time.Hour // a snapshot older than this plans nothing: BUSY, and a refresh
	refreshEvery = 5 * time.Minute    // the most often a binder's BUSY starts a refresh
	planUnits    = 2                  // plan units at once, box-wide
	dpkgStatus   = "/var/lib/dpkg/status"
)

// osPlanner is rootd's planner state. dir holds the snapshots (os/lists/<id>/{lists,etc,snapshot.json} and
// current.json), work the plan units' work dirs (os/fetch/).
type osPlanner struct {
	dir, work, aptDir, exe, arch string
	tests                        []osplan.TestOrigin
	run                          func(osplan.Unit) error
	now                          func() time.Time
	status                       string             // the base's dpkg status file
	kernelIndex                  *osplan.TestOrigin // AGENTBOX_TEST_KERNEL_INDEX (#116); nil: the snapshot's

	mu      sync.Mutex
	snap    *osplan.Snapshot
	prev    string // the snapshot the last refresh replaced: a binding that read it before may still plan from it
	idx     *osplan.Index
	fetched time.Time
	dates   map[string]time.Time
	tried   time.Time

	refreshMu sync.Mutex    // one refresh at a time, and maint.run's prune after it
	slots     chan struct{} // planUnits
}

func newPlanner(dir, work, aptDir, exe, arch string, tests []osplan.TestOrigin) *osPlanner {
	return &osPlanner{dir: dir, work: work, aptDir: aptDir, exe: exe, arch: arch, tests: tests, run: osplan.RunUnit, now: time.Now,
		status: dpkgStatus, slots: make(chan struct{}, planUnits)}
}

type snapRecord struct {
	ID        string               `json:"id"`
	FetchedAt time.Time            `json:"fetchedAt"`
	Dates     map[string]time.Time `json:"dates"`
}

// sources are the box's sources, their keyrings under the snapshot's own apt config dir etc.
func (p *osPlanner) sources(etc string) ([]osplan.Source, error) {
	return osplan.Sources(etc, p.arch, p.tests)
}

// load reads the current snapshot at rootd's start, its Packages files checked against their sums again. A missing or
// broken one leaves none: the first binding or maint.run refreshes.
func (p *osPlanner) load() {
	var rec snapRecord
	b, err := os.ReadFile(filepath.Join(p.dir, "current.json"))
	if err == nil {
		err = json.Unmarshal(b, &rec)
	}
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			log.Printf("os plan: %s: %v; no snapshot until a refresh", filepath.Join(p.dir, "current.json"), err)
		}
		return
	}
	s, x, err := p.read(rec.ID)
	p.mu.Lock()
	defer p.mu.Unlock()
	p.dates = rec.Dates // the floor holds whether or not the snapshot loads
	if err != nil {
		log.Printf("os plan: snapshot %s: %v; no snapshot until a refresh", rec.ID, err)
		return
	}
	p.snap, p.idx, p.fetched = s, x, rec.FetchedAt
	log.Printf("os plan: snapshot %s, verified %s, %d origins", s.ID, rec.FetchedAt.Format(time.RFC3339), len(s.Origins))
}

// read is snapshot id from its dir, with its index.
func (p *osPlanner) read(id string) (*osplan.Snapshot, *osplan.Index, error) {
	d := filepath.Join(p.dir, filepath.Base(id))
	var s osplan.Snapshot
	b, err := os.ReadFile(filepath.Join(d, "snapshot.json"))
	if err == nil {
		err = json.Unmarshal(b, &s)
	}
	if err == nil && s.ID != id {
		err = fmt.Errorf("it holds snapshot %s", s.ID)
	}
	if err != nil {
		return nil, nil, err
	}
	srcs, err := p.sources(filepath.Join(d, "etc"))
	if err != nil {
		return nil, nil, err
	}
	x, err := osplan.LoadIndex(filepath.Join(d, "lists"), &s, srcs, p.arch)
	return &s, x, err
}

// open is snapshot id, which an open row binds: the current one, or read again from its dir, where prune keeps it.
func (p *osPlanner) open(id string) (*osplan.Snapshot, *osplan.Index, error) {
	p.mu.Lock()
	s, x := p.snap, p.idx
	p.mu.Unlock()
	if s != nil && s.ID == id {
		return s, x, nil
	}
	s, x, err := p.read(id)
	if err != nil {
		err = fmt.Errorf("snapshot %s: %v", id, err)
	}
	return s, x, err
}

// current is the snapshot to plan from, its index and its dir, unless there is none or it is over 7 days old.
func (p *osPlanner) current() (*osplan.Snapshot, *osplan.Index, string, bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.snap == nil || p.now().Sub(p.fetched) > listsStale {
		return nil, nil, "", false
	}
	return p.snap, p.idx, filepath.Join(p.dir, p.snap.ID), true
}

// kick starts a refresh in the background, at most once in 5 min, unless one runs.
func (p *osPlanner) kick() {
	p.mu.Lock()
	if now := p.now(); !p.tried.IsZero() && now.Sub(p.tried) < refreshEvery {
		p.mu.Unlock()
		return
	}
	p.tried = p.now()
	p.mu.Unlock()
	go func() {
		if !p.refreshMu.TryLock() {
			return
		}
		defer p.refreshMu.Unlock()
		if err := p.refreshLocked(); err != nil {
			log.Printf("os plan: lists refresh: %v", err)
		}
	}()
}

// refreshLocked runs a lists unit and verifies what it wrote (§3.3, #739). The caller holds refreshMu.
func (p *osPlanner) refreshLocked() error {
	if err := os.MkdirAll(p.dir, 0o700); err != nil {
		return err
	}
	w, err := os.MkdirTemp(p.dir, ".new-")
	if err != nil {
		return err
	}
	defer removeWork("os plan", w)
	etc := filepath.Join(w, "etc")
	if err := osplan.Etc(p.aptDir, etc, p.tests); err != nil {
		return err
	}
	srcs, err := p.sources(etc)
	if err != nil {
		return err
	}
	p.mu.Lock()
	prev := maps.Clone(p.dates)
	p.mu.Unlock()
	s, lists, err := p.fetch(w, etc, srcs, prev)
	if err != nil {
		return err
	}
	dst := filepath.Join(p.dir, s.ID)
	if _, err := os.Stat(filepath.Join(dst, "snapshot.json")); err != nil { // a new snapshot, not the same lists again
		snap := filepath.Join(w, "snap")
		b, _ := json.Marshal(s)
		for _, step := range []func() error{
			func() error { return os.Mkdir(snap, 0o755) },
			func() error { return os.Rename(lists, filepath.Join(snap, "lists")) },
			func() error { return os.Rename(etc, filepath.Join(snap, "etc")) },
			func() error { return os.WriteFile(filepath.Join(snap, "snapshot.json"), b, 0o644) },
			func() error { syscall.Sync(); return nil }, // the dir shows under its id only once its files are on disk
			func() error { return os.RemoveAll(dst) },
			func() error { return os.Rename(snap, dst) },
		} {
			if err := step(); err != nil {
				return err
			}
		}
	}
	srcs, err = p.sources(filepath.Join(dst, "etc"))
	if err != nil {
		return err
	}
	x, err := osplan.LoadIndex(filepath.Join(dst, "lists"), s, srcs, p.arch)
	if err != nil {
		return err
	}
	rec := snapRecord{ID: s.ID, FetchedAt: p.now().UTC(), Dates: s.Dates()}
	b, _ := json.Marshal(rec)
	if err := gens.WriteAtomic(filepath.Join(p.dir, "current.json"), append(b, '\n'), 0o644); err != nil {
		return err
	}
	p.mu.Lock()
	if p.snap != nil && p.snap.ID != s.ID {
		p.prev = p.snap.ID
	}
	p.snap, p.idx, p.fetched, p.dates = s, x, rec.FetchedAt, rec.Dates
	p.mu.Unlock()
	log.Printf("os plan: lists refreshed: snapshot %s, %d origins, %d stanzas left out", s.ID, len(s.Origins), x.Skipped())
	return nil
}

// fetch runs a lists unit in w with apt config dir etc, and is what it wrote once verified against srcs and prev, each
// suite's Date floor: the snapshot, and its lists dir, which holds nothing else.
func (p *osPlanner) fetch(w, etc string, srcs []osplan.Source, prev map[string]time.Time) (*osplan.Snapshot, string, error) {
	// the unit's one writable dir: the apt config it reads lies outside it, so root in the unit can't change the
	// snapshot's, which every later unit reads
	work := filepath.Join(w, "w")
	status, err := os.ReadFile(p.status)
	if err == nil {
		err = p.writeBase(work, status, true)
	}
	if err != nil {
		return nil, "", err
	}
	u := osplan.Unit{Mode: osplan.ModeLists, ID: unitID("lists"), Work: work, Etc: etc, Exe: p.exe, Arch: p.arch}
	if err := p.run(u); err != nil {
		return nil, "", err
	}
	if err := osplan.Dirs(work, "state/lists"); err != nil {
		return nil, "", err
	}
	lists := filepath.Join(work, "state", "lists")
	s, err := osplan.Verify(lists, srcs, p.arch, prev)
	if err == nil {
		err = osplan.Keep(lists, s)
	}
	return s, lists, err
}

// prune removes every snapshot but the current one, the one it replaced, and those keep names: the ones an open os row
// binds. A binding that read the replaced one before maint.run's refresh is still planning from it, and its row isn't
// in keep until the binding ends. No refresh runs meanwhile: prune would take its work dir, or the snapshot it is about
// to make current.
func (p *osPlanner) prune(keep []string) {
	p.mu.Lock()
	cur, prev := "", p.prev
	if p.snap != nil {
		cur = p.snap.ID
	}
	p.mu.Unlock()
	es, err := os.ReadDir(p.dir)
	if err != nil {
		return
	}
	for _, e := range es {
		if n := e.Name(); e.IsDir() && n != cur && n != prev && !slices.Contains(keep, n) {
			if err := os.RemoveAll(filepath.Join(p.dir, n)); err != nil {
				log.Printf("os plan: %s: %s", n, trunc(escaped(err.Error()), 1024)) // n may be a lists unit's work dir
			}
		}
	}
}

// writeBase makes work dir w's state/, 0755 under rootd's 0077 umask as _apt passes it, with the base as each unit's apt
// reads it: its dpkg status and, of the host and where it has them, apt's extended_states, which say what was installed
// only as a dependency. A workbench's base is an image (#758), so the host's would say nothing of it.
func (p *osPlanner) writeBase(w string, status []byte, host bool) error {
	if err := osplan.Mkdirs(w, "state/lists"); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(w, "state", "status"), status, 0o644); err != nil || !host {
		return err
	}
	if b, err := os.ReadFile(filepath.Join(filepath.Dir(p.status), "../apt/extended_states")); err == nil {
		return os.WriteFile(filepath.Join(w, "state", "extended_states"), b, 0o644)
	}
	return nil
}

// temp makes a work dir for a unit of kind.
func (p *osPlanner) temp(kind string) (string, error) {
	if err := os.MkdirAll(p.work, 0o700); err != nil {
		return "", err
	}
	return os.MkdirTemp(p.work, kind+"-")
}

// removeWork deletes a unit's work dir. The journal names what can't go: it takes disk space until an admin deletes it.
func removeWork(what, dir string) (gone bool) {
	err := os.RemoveAll(dir)
	if err != nil {
		log.Printf("%s: can't delete a work dir: %s", what, trunc(escaped(err.Error()), 1024)) // the unit chose the names in it
	}
	return err == nil
}

// unitID is a fresh osbuild-fetch@ instance name of kind.
func unitID(kind string) string {
	b := make([]byte, 8)
	rand.Read(b)
	return kind + "-" + hex.EncodeToString(b)
}

// boundSnapshots are the snapshots open os rows bind: they stay until those rows end.
func (s *server) boundSnapshots() []string {
	rows, err := s.db.Query(`SELECT DISTINCT json_extract(bound, '$.snapshot') FROM pending WHERE json_valid(bound) AND
		json_type(bound, '$.snapshot') = 'text' AND state IN ('pending','approved','executing','indeterminate')`)
	if err != nil {
		log.Printf("os plan: the snapshots open rows bind: %v; none pruned", err)
		return nil
	}
	defer rows.Close()
	var ids []string
	for rows.Next() {
		var id string
		if rows.Scan(&id) == nil {
			ids = append(ids, id)
		}
	}
	if rows.Err() != nil {
		return nil
	}
	return append(ids, "") // a non-nil list: an empty one prunes all but the current
}

// startPlanner makes the planner at rootd's start: the snapshot on disk, the leftover work dirs of units an earlier
// rootd started gone, and the snapshots no open row binds pruned. A box with no release apt/ (an older release's
// files) plans nothing: every os.pkg binding is EFFECT_FAILED.
func (s *server) startPlanner() {
	apt := s.cfg.AptDir
	if apt == "" {
		rel, err := filepath.EvalSymlinks(task.Release)
		if err != nil {
			log.Printf("os plan: %v; no planner", err)
			return
		}
		apt = filepath.Join(rel, "apt")
	}
	if _, err := os.Stat(filepath.Join(apt, "apt.conf")); err != nil {
		log.Printf("os plan: the release's apt config: %v; no planner", err)
		return
	}
	exe, err := os.Executable()
	if err != nil {
		log.Printf("os plan: %v; no planner", err)
		return
	}
	s.osp = newPlanner(filepath.Dir(SnapshotRecord), filepath.Join(gens.StateDir, "fetch"), apt, exe, runtime.GOARCH, s.cfg.TestOrigins)
	s.osp.kernelIndex = s.cfg.TestKernelIndex
	removeWork("os plan", s.osp.work)
	s.osp.load()
	if keep := s.boundSnapshots(); keep != nil {
		s.osp.prune(keep)
	}
}

// refreshLists is maint.run's first step: a refresh, after any that runs, and then the snapshots no open row binds go,
// before a binder may start the next refresh.
func (s *server) refreshLists() error {
	p := s.osp
	p.refreshMu.Lock()
	defer p.refreshMu.Unlock()
	p.mu.Lock()
	p.tried = p.now()
	p.mu.Unlock()
	err := p.refreshLocked()
	if keep := s.boundSnapshots(); keep != nil {
		p.prune(keep)
	}
	return err
}

// osPkg is the executor of os.pkg.install and os.pkg.remove: its binder plans the closure (#739), and osexec.go runs it
// (#29).
type osPkg struct{ name string }

// Bind is the os.pkg binder (§3.3 step 1, §5.2): with the current snapshot, each request word must name a package the
// index lists (or, to remove, one the base has installed), else INVALID_ARGS at /packages/<i>; then cas.Admit holds the
// agent's slot before any unit, a plan unit runs apt-get -s and --print-uris with no network, at most two box-wide, and
// the closure takes its origins and .deb hashes from rootd's index. Its .debs' size goes to Ticket.Add; over 1024
// entries is closure_too_large. No snapshot, or one over 7 days old, is BUSY and starts a refresh, at most once in 5
// min. A bind that ends past receipt + 50 s is BUSY too, as a deploy's is (#747): agentboxd stops waiting at 60 s,
// and no ask may wait for a human that its task never heard of. A quote reads and writes nothing and starts no unit:
// each check it skips can only refuse. Nothing downloads.
//
// While another OS change runs (osBusy, #29) it is BUSY before anything else. The protected floor (§3.3, #126) judges the
// packages the request names before the slot and any unit (osfloor.Request), and every entry of the closure before P
// (osfloor.Check): a refusal leaves no row, object or reservation.
//
// os.plan binds a human's request here too (#740), with no agent, slot or receipt; its reinstall has apt plan --reinstall.
func (k osPkg) Bind(s *server, c *bindCtx, args map[string]any) (binding, reply) {
	b := binding{args: maps.Clone(args)}
	if c.skipped("refuse") {
		return b, nil
	}
	var pkgs []string
	if l, ok := args["packages"].([]any); ok {
		for _, v := range l {
			p, _ := v.(string)
			pkgs = append(pkgs, p)
		}
	}
	if why := s.osBusy(); why != "" {
		return b, denyBecause(floor(ops.Busy, "", k.name), "floor.os_busy", why)
	}
	p := s.osp
	if p == nil {
		return b, deny(floor(ops.EffectFailed, "", k.name), "floor.osplan_none")
	}
	snap, x, dir, ok := p.current()
	if !ok {
		p.kick()
		return b, denyBecause(floor(ops.Busy, "", k.name), "floor.lists_stale", "no apt lists snapshot, or one over 7 days old: a refresh started")
	}
	gen, _, err := booted()
	n, _ := gens.GenNum(gen)
	if err == nil && n < 1 {
		err = fmt.Errorf("the box runs generation %q", gen)
	}
	in := planIn{op: k.name, kind: osfloor.Pkg, remove: k.name == "os.pkg.remove", reinstall: c.reinstall, pkgs: pkgs, x: x, dir: dir}
	if err == nil {
		in.status, err = os.ReadFile(p.status)
	}
	if err != nil {
		log.Printf("%s: the base: %v", k.name, err)
		return b, deny(floor(ops.EffectFailed, "", k.name), "floor.osplan_base")
	}
	if c.protected {
		in.kind = osfloor.PkgTest
	}
	if in.tests, err = p.sources(filepath.Join(dir, "etc")); err != nil {
		return b, refusedClosure(k.name, nil, err)
	}
	pl, acts, rep := s.planClosure(c, in)
	if rep != nil {
		return b, rep
	}
	pl.Kind, pl.BaseGen, pl.Lists, pl.Snapshot = osplan.KindHost, int64(n), snap.Lists(), snap.ID
	inst, err := gens.Installed(in.status)
	if err == nil {
		pl.EndState, err = gens.EndState(inst, acts, p.arch)
	}
	if err == nil {
		b.bound, err = pl.Bound()
	}
	if err != nil {
		log.Printf("%s: bind: %v", k.name, err)
		return b, deny(floor(ops.EffectFailed, "", k.name), "floor.osplan")
	}
	return b, nil
}

// planIn is what planClosure plans: op's packages on a base with dpkg status status, from the lists and apt config of
// the snapshot at dir, whose index is x.
type planIn struct {
	op                string
	kind              osfloor.Kind
	remove, reinstall bool
	pkgs              []string
	status            []byte
	x                 *osplan.Index
	dir               string
	tests             []osplan.Source // a test box's own origins, which the floor lets give their packages
}

// planClosure is the part of a closure's binding that a base gives (§3.3 step 1): the host's (osPkg), or a workbench's
// image (#758). It admits the closure in the content store and returns it with apt's actions, or the refusal.
func (s *server) planClosure(c *bindCtx, in planIn) (*osplan.Plan, []gens.Action, reply) {
	p := s.osp
	invalid := func(i int, rule, why string) reply {
		ptr := "/packages"
		if i >= 0 && in.kind != osfloor.Workbench {
			ptr += "/" + strconv.Itoa(i)
		}
		return denyBecause(ops.Deny(ops.InvalidArgs, "", ops.Slots{Op: in.op, By: "floor", Subject: ops.Subject{Pointer: ptr}, Expect: "valid"}), rule, why)
	}
	var base *osfloor.Base
	inst, err := gens.Installed(in.status)
	if err == nil {
		base, err = osfloor.ParseStatus(in.status)
	}
	if err != nil {
		log.Printf("%s: the base's dpkg status: %v", in.op, err)
		return nil, nil, deny(floor(ops.EffectFailed, "", in.op), "floor.osplan_base")
	}
	words, bad := osplan.Words(in.remove, in.pkgs, in.x, inst, p.arch)
	if bad >= 0 {
		why := in.pkgs[bad] + ": the apt lists have no such package or version"
		if in.remove {
			why = in.pkgs[bad] + ": no such package is installed"
		}
		return nil, nil, invalid(bad, "floor.os_words", why)
	}
	if no, err := osfloor.Request(in.kind, in.remove, in.pkgs, base); err != nil || len(no) > 0 {
		return nil, nil, refusedClosure(in.op, no, err)
	}
	t, rep := s.admitCAS(c, in.op, cas.Debs, 0) // the slot, before any unit
	if rep != nil {
		return nil, nil, rep
	}
	select {
	case p.slots <- struct{}{}:
		defer func() { <-p.slots }()
	default:
		return nil, nil, denyBecause(floor(ops.Busy, "", in.op), "floor.plan_units", "two plan units run")
	}
	es, debs, acts, err := p.plan(words, in, inst)
	switch {
	case errors.Is(err, errNothing):
		return nil, nil, invalid(-1, "floor.os_nothing", err.Error())
	case err != nil:
		log.Printf("%s: plan: %v", in.op, err)
		return nil, nil, denyBecause(floor(ops.EffectFailed, "", in.op), "floor.osplan", trunc(err.Error(), 900))
	}
	pl := &osplan.Plan{BaseDpkg: gens.Hash(in.status), Entries: es, Debs: debs}
	if err := t.Add(pl.Bytes()); err != nil {
		return nil, nil, casRefusal(in.op, err)
	}
	if len(es) > ops.MaxBoundItems {
		lim := int64(ops.MaxBoundItems)
		return nil, nil, denyBecause(ops.Deny(ops.AdmissionRejected, "closure_too_large", ops.Slots{Op: in.op, By: "floor", Limit: &lim}),
			"floor.cas_admission", fmt.Sprintf("%d entries, over the %d a closure binds", len(es), ops.MaxBoundItems))
	}
	if no, err := osfloor.Check(in.kind, pl, base, in.tests...); err != nil || len(no) > 0 {
		return nil, nil, refusedClosure(in.op, no, err)
	}
	if !c.receipt.IsZero() && s.clock().After(c.receipt.Add(bindDeadline)) { // last: Check asks dpkg about each upgrade
		return nil, nil, denyBecause(floor(ops.Busy, "", in.op), "floor.osplan_deadline", errLate.Error())
	}
	return pl, acts, nil
}

// refusedClosure is the denial of a closure the protected floor refuses, or can't judge (§3.3, §5.6): the agent gets the
// code alone. Each refused entry goes in the DENY record's detail, and in the journal, since a task's repeats within a
// minute share the first one's record (§9).
func refusedClosure(op string, no osfloor.Refusals, err error) reply {
	if err != nil {
		log.Printf("%s: %v", op, err)
		return denyBecause(floor(ops.EffectFailed, "", op), "floor.osfloor", trunc(err.Error(), 900))
	}
	log.Printf("%s: the protected floor refuses %s", op, no.Text(900))
	return denyBecause(floor(ops.FloorNever, "protected_package", op), "floor.protected_package", no.Text(900))
}

// errNothing is a request whose closure changes nothing: every package is already as asked.
var errNothing = errors.New("nothing to install or remove")

// plan runs one plan unit, twice if an unsigned kernel needs its signed image (osplan.Unsigned), in a work dir of its
// own with the base's dpkg status and the snapshot's lists and apt config bound read-only, and makes the closure.
func (p *osPlanner) plan(words []string, in planIn, inst map[string]string) ([]osplan.Entry, []osplan.Deb, []gens.Action, error) {
	w, err := p.temp("plan")
	if err != nil {
		return nil, nil, nil, err
	}
	defer removeWork("os plan", w)
	if err := p.writeBase(w, in.status, in.kind != osfloor.Workbench); err != nil {
		return nil, nil, nil, err
	}
	u := osplan.Unit{Mode: osplan.ModePlan, ID: unitID("plan"), Work: w, Etc: filepath.Join(in.dir, "etc"), Lists: filepath.Join(in.dir, "lists"),
		Exe: p.exe, Arch: p.arch, Reinstall: in.reinstall}
	acts, uris, err := osplan.PlanUnit(p.run, u, words, in.x)
	if err != nil {
		return nil, nil, nil, err
	}
	if len(acts) == 0 {
		return nil, nil, nil, errNothing
	}
	es, debs, err := osplan.Closure(acts, uris, in.x, inst)
	return es, debs, acts, err
}

// debs is the download of an os.pkg row's closure (fetchDebs), once the base is still the one it was planned on.
func (s *server) debs(id string, p pendingP) (string, error) {
	pl := s.osp
	if pl == nil || s.cas == nil {
		return "", errors.New("os plan: no planner or content store")
	}
	raw, err := json.Marshal(p.bound)
	var b osplan.Bound
	if err == nil {
		b, err = osplan.ParseBound(raw)
	}
	if err != nil {
		return "", fmt.Errorf("os plan: %s: %v", id, err)
	}
	status, err := os.ReadFile(pl.status)
	if err != nil {
		return "", err
	}
	if gens.Hash(status) != b.BaseDpkg {
		return "", fmt.Errorf("os plan: %s: the base's dpkg status is not the one its plan bound", id)
	}
	return s.fetchDebs(id, b, filepath.Join(pl.dir, b.Snapshot), status, true)
}

// fetchDebs is the download after approval (§5.2), which the effect runs after the INTENT: a debs unit fetches row id's
// closure b (osplan.DebsWords) against its bound snapshot, at snap, and its base, with dpkg status status, into the row's
// pin's staging dir, cas/.stage/<id>.p; each .deb must have its bound size and hash, with nothing else there; and the
// tree goes into CAS as the row's debs object, its bytes off the row's reservation. A removal downloads nothing: its tree
// is empty. host is writeBase's.
func (s *server) fetchDebs(id string, b osplan.Bound, snap string, status []byte, host bool) (string, error) {
	pl := s.osp
	pin, err := s.cas.Pin(id)
	if err != nil {
		return "", err
	}
	defer pin.Close()
	stage, err := pin.Stage()
	if err != nil {
		return "", err
	}
	w := filepath.Join(stage, "w") // the pin's staging dir stays 0700; w and its dirs are 0755, as _apt passes them
	if err := pl.writeBase(w, status, host); err != nil {
		return "", err
	}
	if err := osplan.Mkdirs(w, "debs"); err != nil {
		return "", err
	}
	if len(b.Debs) > 0 {
		_, unit, _ := strings.Cut(debsUnit(id), "@")                                      // a reconcile stops it by its row's id
		same := func(e osplan.Entry) bool { return e.Op == "Inst" && e.Old == e.Version } // apt downloads one only with --reinstall
		u := osplan.Unit{Mode: osplan.ModeDebs, ID: unit, Work: w, Etc: filepath.Join(snap, "etc"), Lists: filepath.Join(snap, "lists"),
			Exe: pl.exe, Arch: pl.arch, Words: osplan.DebsWords(b.Entries), Reinstall: slices.ContainsFunc(b.Entries, same)}
		if err := pl.run(u); err != nil {
			return "", err
		}
	}
	if err := osplan.CheckDebs(filepath.Join(w, "debs"), b.Debs); err != nil {
		return "", err
	}
	return pin.Put(cas.Debs, filepath.Join(w, "debs"))
}

// osRead is rootd's own answer to os.generations and pkg.search (§5.3, #739): from the generations on disk and from
// the snapshot's index, with no INTENT, as ask.status: every field is agentbox's, and each row passes its output kind.
// Cedar's Deny and another policy set refuse it first, as any op.
func (s *server) osRead(o ops.Op, args map[string]any, cedar cedarOutcome, digest string) reply {
	switch set := s.policy.Load(); {
	case cedar.v == verdictDeny:
		return deny(cedar.d, "cedar")
	case set == nil || digest != set.Digest():
		return deny(floor(ops.Busy, "", o.Name), "floor.policy_digest")
	case cedar.v == verdictAsk:
		return deny(floor(ops.FloorNever, "never_available", o.Name), "floor.cedar_read_ask") // Cedar never asks about a read
	}
	if o.Name == "os.generations" {
		rows, err := s.generations()
		if err != nil {
			log.Printf("os.generations: %v", err)
			return deny(floor(ops.EffectFailed, "", o.Name), "floor.os_generations")
		}
		return reply{"ok": true, "result": map[string]any{"generations": rows}}
	}
	if s.osp == nil {
		return deny(floor(ops.EffectFailed, "", o.Name), "floor.osplan_none")
	}
	_, x, _, ok := s.osp.current()
	if !ok {
		s.osp.kick()
		return denyBecause(floor(ops.Busy, "", o.Name), "floor.lists_stale", "no apt lists snapshot, or one over 7 days old: a refresh started")
	}
	q, _ := args["query"].(string)
	rows := []map[string]any{}
	for _, r := range x.Search(q, 50) {
		row := map[string]any{"name": r.Name, "version": r.Version, "arch": r.Arch, "suite": r.Suite}
		if ops.KindPkgRows.Valid([]any{row}) {
			rows = append(rows, row)
		}
	}
	return reply{"ok": true, "result": map[string]any{"packages": rows}}
}

// gensDir, committedEntry, failedDir and booted are where os.generations reads the generations; vars, so the tests can
// stand in for the box.
var (
	gensDir        = gens.GensDir
	committedEntry = gens.CommittedEntry
	failedDir      = filepath.Join(gens.StateDir, "failed")
	booted         = gens.Booted
)

// generations is os.generations' rows (ops.KindGenerations), from the records on disk: each generation's boot dir on
// /bootpart with the kernel it boots, whether it is the committed one, and whether it runs, oldest first, at most the
// newest 64. That is its newest kernel, but the committed entry's own for the committed one: apt, run by hand, may have
// put a newer one there since (#116). One that the next build prunes, as a failed trial, and a dir with no kernel are left
// out: a rollback can't go to them (#743).
func (s *server) generations() ([]map[string]any, error) {
	es, err := os.ReadDir(gensDir)
	if err != nil {
		return nil, err
	}
	c, _ := committedEntry()
	cg, ck, _ := gens.ParseEntry(c)
	bg, bk, _ := booted()
	type gen struct {
		n int
		k string
	}
	doomed, err := s.box().doomed(genNums(es))
	if err != nil {
		log.Printf("os.generations: which ones the next build prunes: %v", err) // it lists them too
	}
	var all []gen
	for _, e := range es {
		n, ok := gens.GenNum(e.Name())
		if !ok || !e.IsDir() || slices.Contains(doomed, n) {
			continue
		}
		ns, err := os.ReadDir(filepath.Join(gensDir, e.Name()))
		if err != nil {
			continue
		}
		var names []string
		for _, f := range ns {
			names = append(names, f.Name())
		}
		if ks := gens.Kernels(names); len(ks) > 0 {
			if gens.Gen(n) == cg {
				ks[0] = ck
			}
			all = append(all, gen{n, ks[0]})
		}
	}
	slices.SortFunc(all, func(a, b gen) int { return a.n - b.n })
	if len(all) > 64 {
		all = all[len(all)-64:]
	}
	rows := []map[string]any{}
	for _, g := range all {
		name := gens.Gen(g.n)
		row := map[string]any{"gen": int64(g.n), "kernel": g.k, "committed": cg == name, "booted": bg == name && bk == g.k}
		if !ops.KindGenerations.Valid([]any{row}) {
			return nil, fmt.Errorf("generation %s: kernel %q", name, g.k)
		}
		rows = append(rows, row)
	}
	return rows, nil
}

// maintRun is maint.run from uid 0 (#739): agentbox-maint.timer's root oneshot at 03:00. Its first step refreshes the
// lists snapshot; an unreachable mirror fails no unit, it is logged, and the kernel step after it (watchKernel, #116)
// alerts once the lists are too old. That step changes nothing in the OS, so it runs whatever else does. While another OS
// change runs (osBusy, #29) the rest changes nothing, and says busy: the next night's run tries again.
func (s *server) maintRun(p peer) reply {
	if p.uid != 0 {
		return fail("bad_request")
	}
	rep := reply{"ok": true, "lists": "refreshed", "kernel": "checked"}
	if s.osp == nil {
		rep["lists"] = "none"
	} else if err := s.refreshLists(); err != nil {
		log.Printf("maint.run: lists refresh: %v", err)
		rep["lists"] = "failed"
	}
	if s.watchKernel() != nil {
		rep["kernel"] = "failed"
	}
	if why := s.osBusy(); why != "" {
		log.Printf("maint.run: busy: %s", why)
		rep["os"] = "busy"
	}
	return rep
}
