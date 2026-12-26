package rootd

import (
	"cmp"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"syscall"
	"time"

	"agentbox/internal/ids"
	"agentbox/internal/image"
	"agentbox/internal/image/build"
	"agentbox/internal/ops"
	"agentbox/internal/rootd/accounts"
	"agentbox/internal/rootd/attach"
	"agentbox/internal/rootd/cas"
	"agentbox/internal/rootd/gens"
	"agentbox/internal/rootd/osfloor"
	"agentbox/internal/rootd/osplan"
	"agentbox/internal/rootd/rmtree"
)

// An agent's workbench (ARCHITECTURE.md §3.3, §4.2, #758): the image its tasks and attach sessions run once a human signed
// packages for it. workbench.add_package plans a closure on the agent's current image, which is its workbench image or else
// the task image, from the Ubuntu snapshot that the task image itself is made of. Once signed, rootd downloads the bound
// .debs, builds the new image in an osbuild-image@ unit with no network, checks it, and gives it to that agent's podman
// alone. A new task image resets every workbench: one made of the old image would carry its packages forward.

const (
	benchOp   = "workbench.add_package"
	benchRepo = "localhost/agentbox-workbench:" // an agent's podman has its workbench image by this name, as taskRepo
	// what a bind reads of its base's image: what is installed there, and the apt snapshot it was made of
	benchStatus  = "var/lib/dpkg/status"
	benchSources = "etc/apt/sources.list.d/ubuntu.sources"
	benchReadMax = 16 << 20
)

// benchReadWait is how long a bind waits for its base's archive to be read, which takes 10 s or more: the read goes on
// after it, for the next ask. A var for tests.
var benchReadWait = 20 * time.Second

// benchSchema is each agent's workbench images, by its N: the current one and the one before it. prev_digest is the image
// a build started from, and task_image the task image under both: a row with another one than the box's is stale.
const benchSchema = `CREATE TABLE IF NOT EXISTS workbench_images(agent_n INTEGER NOT NULL, config_digest TEXT NOT NULL, prev_digest TEXT NOT NULL,
  task_image TEXT NOT NULL, created_at INTEGER NOT NULL, PRIMARY KEY(agent_n, config_digest)) STRICT;`

// benchImage is a row of workbench_images, each field a config digest, sha256:<hex>. The zero one is no workbench image.
type benchImage struct{ Config, Prev, Task string }

func benchN(a Account) int { return int(a.UID) - accounts.UIDBase }

// current is the recorded task image and agent a's workbench image, each zero if there is none.
func (m *taskImages) current(a Account) (r builtImage, w benchImage, err error) {
	if r, err = m.recorded(); err == nil {
		err = m.t.db.QueryRow(`SELECT config_digest, prev_digest, task_image FROM workbench_images WHERE agent_n=? AND task_image=?
			ORDER BY created_at DESC LIMIT 1`, benchN(a), r.Config).Scan(&w.Config, &w.Prev, &w.Task)
	}
	if errors.Is(err, sql.ErrNoRows) {
		err = nil
	}
	return r, w, err
}

// benchDir has the archives of agent a's workbench images, each by its config digest (benchFile), and a build's work dir, by
// its row's id.
func (m *taskImages) benchDir(a Account) string { return filepath.Join(m.benches, a.Name) }

func (m *taskImages) benchFile(a Account, cfg string) string {
	return filepath.Join(m.benchDir(a), strings.TrimPrefix(cfg, "sha256:")+".tar")
}

// benchIntact checks a's archive of image cfg: its config digest names all it holds.
func (m *taskImages) benchIntact(a Account, cfg string) error {
	got, err := image.ArchiveCheck(m.benchFile(a, cfg))
	if err == nil && got != cfg {
		err = &image.Refused{Code: image.RecordSha256, Detail: fmt.Sprintf("the archive of %s holds image %s", cfg, got)}
	}
	return err
}

// setBench notes that a's podman has workbench image cfg, "" for none.
func (m *taskImages) setBench(a Account, cfg string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.bench[a.UID] = cfg
}

// loadBench gives a's podman its workbench image, if it has one. held is that the workbench's lock is held. Then an image
// whose archive is gone or broken loses its row, and a gets the one before it, down to the task image: else none of its
// tasks would start again. loadNow's locks are held.
func (m *taskImages) loadBench(a Account, held bool) error {
	for {
		_, w, err := m.current(a)
		if err != nil || w.Config == "" {
			return err
		}
		var bad error
		_, err = m.give(a, benchRepo, w.Config, m.benchFile(a, w.Config), func() error {
			bad = m.benchIntact(a, w.Config)
			return bad
		})
		var r *image.Refused
		switch {
		case err == nil:
			m.setBench(a, w.Config)
			return nil
		case !held || !errors.Is(bad, fs.ErrNotExist) && !errors.As(bad, &r):
			return err
		}
		log.Printf("workbench: agent %s loses image %s: %v", a.Name, w.Config, bad)
		if _, err := m.t.db.Exec(`DELETE FROM workbench_images WHERE agent_n=? AND config_digest=?`, benchN(a), w.Config); err != nil {
			return err
		}
	}
}

// pruneBench removes all of a's workbench but its current image and the archive and row of the one before it: rows, archives,
// images in a's podman, and what a build left. An archive goes only after its image, so the files say what podman may hold.
// podman keeps an image that a container uses, and none goes while a session is open or a task left something behind, as a
// session may have chosen it: the next load tries again. The workbench's lock and loadNow's are held.
func (m *taskImages) pruneBench(a Account) {
	_, w, err := m.current(a)
	if err == nil {
		_, err = m.t.db.Exec(`DELETE FROM workbench_images WHERE agent_n=? AND config_digest NOT IN (?, ?)`, benchN(a), w.Config, w.Prev)
	}
	es, derr := os.ReadDir(m.benchDir(a))
	if errors.Is(derr, fs.ErrNotExist) {
		derr = nil
	}
	_, open, berr := attach.Blocked(m.t.db, a.Name)
	if err := errors.Join(err, derr, berr); err != nil {
		log.Printf("workbench: agent %s: %v", a.Name, err)
		return
	}
	for _, e := range es {
		if hex, tar := strings.CutSuffix(e.Name(), ".tar"); tar && reHex64.MatchString(hex) {
			cfg := "sha256:" + hex
			if cfg == w.Config || open {
				continue
			}
			if err := m.podman(5*time.Minute, a, "rmi", "-i", hex); err != nil {
				log.Printf("workbench: agent %s keeps image %s until its next load: %v", a.Name, cfg, err)
				continue
			}
			if cfg == w.Prev {
				continue
			}
		}
		if err := rmtree.Remove(filepath.Join(m.benchDir(a), e.Name())); err != nil {
			log.Printf("workbench: agent %s: %v", a.Name, err)
		}
	}
}

// benchBase is the image that a build starts from. config and task are config digests, sha256:<hex>: its own, and the one of
// the task image under it.
type benchBase struct {
	config, task, archive string
	check                 func() error // the archive is whole
}

// base is agent a's current image.
func (m *taskImages) base(a Account) (benchBase, error) {
	r, w, err := m.current(a)
	switch {
	case err != nil:
		return benchBase{}, err
	case r.Config == "":
		return benchBase{}, errNoImage
	case w.Config != "":
		return benchBase{w.Config, w.Task, m.benchFile(a, w.Config), func() error { return m.benchIntact(a, w.Config) }}, nil
	}
	return benchBase{r.Config, r.Config, m.archive(r), func() error { return m.usable(r) }}, nil
}

// benchState is the server's part of the workbenches: the lists they are planned from, what the last binds read, and what a
// test stands in for.
type benchState struct {
	dir   string                                  // each snapshot's lists and apt config, by its time: <dir>/20261201T000000Z/{etc,lists,snapshot.json}
	build func(context.Context, build.Unit) error // build.RunUnit
	room  func(n int) (uint64, error)             // quota.AgentRoom
	parse func(file []byte) ([]byte, error)       // devcontainerUnit

	mu       sync.Mutex             // the fields below
	facts    map[string]*benchFacts // by the config digest of a base
	fetching bool
	tried    time.Time // when the last fetch of the lists began, and how it ended
	fetched  error
	reading  sync.Mutex // one archive is read at a time
}

// benchFacts is what the read of a base's archive found, once done is closed.
type benchFacts struct {
	done            chan struct{}
	status, sources []byte
	err             error
}

// read starts to read b's archive, unless a bind before did. A read that fails is forgotten, so the next ask tries again.
func (w *benchState) read(b benchBase) *benchFacts {
	w.mu.Lock()
	defer w.mu.Unlock()
	if f := w.facts[b.config]; f != nil {
		return f
	}
	if len(w.facts) == 0 || len(w.facts) >= 8 { // a few MB each
		w.facts = map[string]*benchFacts{}
	}
	f := &benchFacts{done: make(chan struct{})}
	w.facts[b.config] = f
	go func() {
		defer close(f.done)
		w.reading.Lock()
		defer w.reading.Unlock()
		var files map[string][]byte
		if f.err = b.check(); f.err == nil {
			files, f.err = image.ReadFiles(b.archive, benchReadMax, benchStatus, benchSources)
		}
		if f.status, f.sources = files[benchStatus], files[benchSources]; f.err != nil {
			w.mu.Lock()
			delete(w.facts, b.config)
			w.mu.Unlock()
		}
	}()
	return f
}

// benchLists is a snapshot.json: the snapshot, and the release that fetched it, whose apt config lies beside it.
type benchLists struct {
	Release  string           `json:"release"`
	Snapshot *osplan.Snapshot `json:"snapshot"`
}

// benchIndex reads the lists of snapshot id, the time of the one that release context c's image is made of, each file checked
// against its sum again.
func (s *server) benchIndex(c *build.Context, id string) (dir string, x *osplan.Index, err error) {
	dir = filepath.Join(s.bench.dir, id)
	b, err := os.ReadFile(filepath.Join(dir, "snapshot.json"))
	if err != nil {
		return "", nil, err
	}
	var l benchLists
	if err := json.Unmarshal(b, &l); err != nil {
		return "", nil, err
	}
	srcs, pins, err := c.Sources(filepath.Join(dir, "etc", build.Keyring))
	if err != nil {
		return "", nil, err
	}
	if l.Release != s.cfg.Version || l.Snapshot == nil || !maps.Equal(l.Snapshot.Lists(), pins) {
		return "", nil, fmt.Errorf("the lists of %s are release %s's", id, l.Release)
	}
	x, err = osplan.LoadIndex(filepath.Join(dir, "lists"), l.Snapshot, srcs, s.osp.arch)
	return dir, x, err
}

// fetchBench fetches the lists of c's snapshot id in the background, at most once in 5 min, and says so. err is why the
// ones here can't be read.
func (s *server) fetchBench(c *build.Context, id string, status []byte, err error) string {
	w := &s.bench
	w.mu.Lock()
	defer w.mu.Unlock()
	now := s.clock()
	if !w.fetching && !w.tried.IsZero() && now.Sub(w.tried) < refreshEvery {
		return fmt.Sprintf("the apt lists of %s are not here, and the next try is in %v: %v", id, w.tried.Add(refreshEvery).Sub(now).Round(time.Second), cmp.Or(w.fetched, err))
	}
	if !w.fetching {
		w.fetching, w.tried = true, now
		go func() {
			err := s.putBenchLists(c, id, status)
			if err != nil {
				err = errors.New(trunc(escaped(err.Error()), 900)) // the unit chose the names in it
				log.Printf("workbench: the apt lists of %s: %v", id, err)
			}
			w.mu.Lock()
			defer w.mu.Unlock()
			w.fetching, w.fetched = false, err
		}()
	}
	return "the apt lists of " + id + " are being fetched: try again in a minute"
}

// putBenchLists fetches those lists into <dir>/<id> (build.Context.Lists), whole or not at all. The ones of an earlier
// release go first, unless an open row binds them.
func (s *server) putBenchLists(c *build.Context, id string, status []byte) error {
	dir, p := s.bench.dir, s.osp
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	if keep := s.boundSnapshots(); keep != nil {
		es, err := os.ReadDir(dir)
		if err != nil {
			return err
		}
		for _, e := range es {
			if !slices.Contains(keep, e.Name()) {
				if err := rmtree.Remove(filepath.Join(dir, e.Name())); err != nil {
					return err
				}
			}
		}
	}
	w, err := os.MkdirTemp(dir, ".new-")
	if err != nil {
		return err
	}
	defer removeWork("workbench", w)
	snap := filepath.Join(w, id)
	if err := os.Mkdir(snap, 0o755); err != nil {
		return err
	}
	u := osplan.Unit{ID: unitID("lists"), Work: filepath.Join(w, "w"), Etc: filepath.Join(snap, "etc"), Exe: p.exe, Arch: p.arch}
	l := benchLists{Release: s.cfg.Version}
	if l.Snapshot, _, err = c.Lists(p.run, u, p.aptDir, filepath.Join(snap, "lists"), status); err != nil {
		return err
	}
	b, _ := json.Marshal(l)
	if err := os.WriteFile(filepath.Join(snap, "snapshot.json"), b, 0o644); err != nil {
		return err
	}
	syscall.Sync() // the dir shows under its id only once its files are on disk
	if err := rmtree.Remove(filepath.Join(dir, id)); err != nil {
		return err
	}
	return os.Rename(snap, filepath.Join(dir, id))
}

// errNoBench is a box that can plan or build no workbench.
var errNoBench = errors.New("the box has no planner, or its tasks run a test's image")

// benchAdd is workbench.add_package's executor.
type benchAdd struct{}

// Bind is the workbench binder (§4.2, §5.2): os.pkg's (planClosure) on the agent's current image in place of the host. It
// reads the image's dpkg status and apt sources from its checked archive, and plans from the snapshot those sources name,
// whose lists the release pins. A closure may only add or upgrade: one that removes a package, as one the snapshot lacks
// or one that changes nothing, is INVALID_ARGS at /packages. It is BUSY while the box has no task image yet, or an OS
// change runs, which would reboot a build away, and while the archive or the lists, which it then fetches, aren't read
// yet. A quote reads and starts nothing: each check it skips can only refuse.
//
// workbench.plan binds a human's request here too, for the agent c names, with no slot or receipt.
func (benchAdd) Bind(s *server, c *bindCtx, args map[string]any) (binding, reply) {
	b := binding{args: maps.Clone(args)}
	if c.skipped("refuse") {
		return b, nil
	}
	busy := func(rule, why string) (binding, reply) {
		return b, denyBecause(floor(ops.Busy, "", benchOp), rule, why)
	}
	failed := func(rule string, err error) (binding, reply) {
		log.Printf("%s: %v", benchOp, err)
		return b, denyBecause(floor(ops.EffectFailed, "", benchOp), rule, trunc(escaped(err.Error()), 900))
	}
	if why := s.osBusy(); why != "" {
		return busy("floor.os_busy", why)
	}
	if s.osp == nil || s.tasks == nil || s.tasks.images == nil {
		return failed("floor.workbench_none", errNoBench)
	}
	m := s.tasks.images
	a, err := s.tasks.cfg.Accounts.Lookup(cmp.Or(c.agent, c.row.agent))
	if err != nil {
		return failed("floor.workbench_none", err)
	}
	base, err := m.base(a)
	var none *imagePending
	switch {
	case errors.As(err, &none):
		return busy("floor.task_image", err.Error())
	case err != nil:
		return failed("floor.workbench_base", err)
	}
	f := s.bench.read(base)
	select {
	case <-f.done:
	case <-time.After(benchReadWait):
		return busy("floor.workbench_read", "agent "+a.Name+"'s image is still being read: try again in a minute")
	}
	if f.err != nil {
		return failed("floor.workbench_base", f.err)
	}
	rel, err := m.release()
	var bc *build.Context
	if err == nil {
		bc, err = build.ReadContext(rel)
	}
	if err != nil {
		return failed("floor.workbench_base", err)
	}
	snap := bc.Snapshot(f.sources)
	if snap == "" { // this release has no pins for that snapshot
		return busy("floor.workbench_release", "agent "+a.Name+"'s image is an earlier release's: try again once this release's is built")
	}
	dir, x, err := s.benchIndex(bc, snap)
	if err != nil {
		if !errors.Is(err, fs.ErrNotExist) {
			log.Printf("workbench: the apt lists of %s: %v", snap, err)
		}
		return busy("floor.lists_stale", s.fetchBench(bc, snap, f.status, err))
	}
	var pkgs []string
	l, _ := args["packages"].([]any)
	for _, v := range l {
		p, _ := v.(string)
		pkgs = append(pkgs, p)
	}
	pl, acts, rep := s.planClosure(c, planIn{op: benchOp, kind: osfloor.Workbench, pkgs: pkgs, status: f.status, x: x, dir: dir})
	if rep != nil {
		return b, rep
	}
	if i := slices.IndexFunc(acts, func(a gens.Action) bool { return a.Op != "Inst" }); i >= 0 {
		return b, denyBecause(ops.Deny(ops.InvalidArgs, "", ops.Slots{Op: benchOp, By: "floor", Subject: ops.Subject{Pointer: "/packages"}, Expect: "valid"}),
			"floor.workbench_remove", "it would remove "+acts[i].Package)
	}
	pl.Kind, pl.BaseImage, pl.Snapshot = osplan.KindWorkbench, strings.TrimPrefix(base.config, "sha256:"), snap
	if b.bound, err = pl.Bound(); err != nil {
		return failed("floor.osplan", err)
	}
	b.bound["packages"] = args["packages"]
	return b, nil
}

// benchHold is a build's lock on its agent's workbench, from before its re-check through its RESULT: a second build on the
// same base would drop the first one's packages. It waits for as long as the build or the rollback that has it runs.
func (s *server) benchHold(p pendingP) (unlock func()) {
	if p.Name != benchOp || s.tasks == nil || s.tasks.images == nil {
		return func() {}
	}
	return s.tasks.images.benchLocks.lock(p.Agent)
}

// benchOf is p's agent and its current image, which must still be the one that b, P's closure, was planned on: else an
// *effectDenial, STALE{stale_base}. A removed agent's name can come back, so a task's agent must be the one the task ran as.
func (s *server) benchOf(p pendingP, b osplan.Bound) (a Account, base benchBase, err error) {
	if s.tasks == nil || s.tasks.images == nil || s.osp == nil || s.cas == nil {
		return a, base, errNoBench
	}
	if a, err = s.tasks.cfg.Accounts.Lookup(p.Agent); err != nil {
		return a, base, err
	}
	if p.Task != "" {
		if n, err := s.taskOwner(p.Task); err != nil || n != benchN(a) {
			return a, base, fmt.Errorf("agent %s is not the one task %s ran as (%v)", a.Name, p.Task, err)
		}
	}
	if base, err = s.tasks.images.base(a); err == nil && base.config != "sha256:"+b.BaseImage {
		err = &effectDenial{staleBase(p.Name), fmt.Sprintf("agent %s's image is %s, and the packages are for sha256:%s", a.Name, base.config, b.BaseImage)}
	}
	return a, base, err
}

// Recheck is a build's re-check, with the workbench's lock held: BUSY while the quota fence is up or an OS change runs, as
// the bind; STALE{stale_base} unless the agent's image is still the one P binds; and BUSY with no room for the build.
func (benchAdd) Recheck(s *server, id string, p pendingP, raw json.RawMessage) reply {
	busy := floor(ops.Busy, "", p.Name)
	if s.fenced.Load() {
		return s.refusal(id, busy, "the quota fence is up: nothing is built until the rescan ends")
	}
	if why := s.osBusy(); why != "" {
		return s.refusal(id, busy, why)
	}
	b, err := osplan.ParseWorkbench(raw)
	var a Account
	var base benchBase
	if err == nil {
		a, base, err = s.benchOf(p, b)
	}
	var stale *effectDenial
	switch {
	case errors.As(err, &stale):
		return s.refusal(id, stale.d, stale.detail)
	case err != nil:
		return s.refusal(id, floor(ops.EffectFailed, "", p.Name), err.Error())
	}
	why, err := s.benchRoom(a, base, b)
	if d, why := noRoom(p.Name, why, err); why != "" {
		return s.refusal(id, d, why)
	}
	return nil
}

// benchRoom says what room a build in agent a's disk limit lacks, "" if none. When podman squashes the image, the build
// holds two unpacked layers and two tars of one: 7.6 times the base's compressed archive on the gate's VM. Each .deb counts
// twelve times, as its files are in all four.
func (s *server) benchRoom(a Account, base benchBase, b osplan.Bound) (string, error) {
	fi, err := os.Stat(base.archive)
	if err != nil {
		return "", err
	}
	room, err := s.bench.room(benchN(a))
	if need := uint64(8*fi.Size() + 12*b.DebBytes()); err == nil && need > room {
		return fmt.Sprintf("the build takes about %d bytes, and agent %s's disk limit leaves %d", need, a.Name, room), nil
	}
	return "", err
}

// benchUnit is the unit that builds row id's image.
func benchUnit(id string) string { return "osbuild-image@" + id + ".service" }

// Effect builds P's image and makes it the agent's (§4.2), once its INTENT is ACKed. Its first step downloads the bound
// .debs into the content store, and its second builds, checks and publishes. A stop of rootd waits for neither: the row
// stays executing, and the next start settles it. The agent's current image stays as it was unless all of it worked.
func (benchAdd) Effect(s *server, id string, p pendingP, raw json.RawMessage) effectOut {
	b, err := osplan.ParseWorkbench(raw)
	var a Account
	var base benchBase
	var debs, cfg string
	if err == nil {
		a, base, err = s.benchOf(p, b)
	}
	if err == nil {
		err = s.osStep(id, "fetch", func() (err error) {
			debs, err = s.benchDebs(id, base, b)
			return err
		})
	}
	if err == nil {
		err = s.osStep(id, "workbench", func() (err error) {
			if cfg, err = s.benchMake(id, a, base, b, debs, raw); err == nil {
				err = s.benchPublish(id, a, base, cfg)
			}
			return err
		})
	}
	switch {
	case err == nil:
		log.Printf("pending %s: agent %s's workbench image is %s", id, a.Name, cfg)
		return effectOut{out: map[string]any{"image": strings.TrimPrefix(cfg, "sha256:")}}
	case errors.Is(err, errOSLeft):
		return effectOut{unknown: true, err: err}
	}
	log.Printf("pending %s: %s", id, escaped(err.Error()))
	d := floor(ops.EffectFailed, "", p.Name)
	var stale *effectDenial
	var r *image.Refused
	if _, _, now := s.benchOf(p, b); errors.As(now, &stale) { // the box recorded a new task image meanwhile
		d, err = stale.d, fmt.Errorf("%s: %w", stale.detail, err)
	} else if errors.As(err, &r) {
		d = floor(ops.EffectFailed, imageWhat(r.Code), p.Name)
	}
	return effectOut{d: d, detail: trunc(escaped(err.Error()), 1024), err: err}
}

// benchDebs downloads b's .debs in osbuild-fetch@ (debs) and returns their tree in the content store.
func (s *server) benchDebs(id string, base benchBase, b osplan.Bound) (string, error) {
	f := s.bench.read(base)
	if <-f.done; f.err != nil {
		return "", f.err
	}
	digest, err := s.fetchDebs(id, b, filepath.Join(s.bench.dir, b.Snapshot), f.status, false)
	if err != nil {
		return "", err
	}
	return s.cas.Open(cas.Debs, digest)
}

// benchMake builds the image in agent a's workbench dir, where its limit counts it, and leaves only the checked archive
// there.
func (s *server) benchMake(id string, a Account, base benchBase, b osplan.Bound, debs string, raw []byte) (cfg string, err error) {
	for s.fenced.Load() { // no build unit starts then (build.Props)
		if s.stopping.Load() {
			return "", errOSLeft
		}
		time.Sleep(time.Second)
	}
	m := s.tasks.images
	work := filepath.Join(m.benchDir(a), id)
	defer func() { // benchPublish's load takes its space in the same limit
		if err := build.Discard(work); err != nil {
			log.Printf("pending %s: can't delete the build's work dir: %v", id, err)
		}
	}()
	log.Printf("pending %s: agent %s's workbench: %s builds closure %s on %s", id, a.Name, benchUnit(id), b.ClosureHash, base.config) // the gates count builds by this line
	archive, cfg, err := build.MakeWorkbench(context.Background(), work, build.Unit{ID: id, Base: base.archive, Seccomp: s.seccompPath(),
		Exe: s.osp.exe, Arch: s.osp.arch, Config: base.config, Closure: b.ClosureHash, Debs: debs}, raw, s.bench.build)
	if err == nil {
		err = os.Chmod(archive, 0o444) // the agent's podman opens it by its path
	}
	if err == nil {
		err = os.Rename(archive, m.benchFile(a, cfg))
	}
	return cfg, err
}

// benchPublish loads image cfg, which row id built on base, into a's podman and records it, while no start of a runs: a's
// next task has it, and one that runs keeps its own. It waits for the quota fence.
func (s *server) benchPublish(id string, a Account, base benchBase, cfg string) error {
	m := s.tasks.images
	for {
		err := m.loadThen(a, func() error {
			defer m.pruneBench(a) // also what failed
			if _, err := m.give(a, benchRepo, cfg, m.benchFile(a, cfg), nil); err != nil {
				return err
			}
			if err := m.recordBench(id, a, base, cfg); err != nil {
				return err
			}
			m.setBench(a, cfg)
			return nil
		})
		if !errors.Is(err, errHeld) || s.stopping.Load() {
			return err
		}
		time.Sleep(time.Second)
	}
}

// recordBench makes cfg agent a's workbench image, and puts it on row id: with that, a start that finds the row executing
// knows it is done. A task image recorded since the re-check keeps cfg out.
func (m *taskImages) recordBench(id string, a Account, base benchBase, cfg string) error {
	out, _ := json.Marshal(map[string]any{"image": strings.TrimPrefix(cfg, "sha256:")})
	tx, err := m.t.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	// later than the agent's every other image, whatever the clock says: current takes the last one
	res, err := tx.Exec(`INSERT OR REPLACE INTO workbench_images SELECT ?1, ?2, ?3, ?4,
		max(?5, (SELECT coalesce(max(created_at), 0) + 1 FROM workbench_images WHERE agent_n=?1))
		WHERE ?4 = (SELECT config_digest FROM task_images ORDER BY built_at DESC LIMIT 1)`, benchN(a), cfg, base.config, base.task, m.t.now())
	if err != nil {
		return err
	}
	if n, err := res.RowsAffected(); err != nil || n != 1 {
		return fmt.Errorf("the box has another task image than %s now (%v)", base.task, err)
	}
	if _, err := tx.Exec(`UPDATE pending SET result=? WHERE id=?`, string(out), id); err != nil {
		return err
	}
	return tx.Commit()
}

// Reconcile settles a build whose INTENT has no RESULT, and never builds again: the image recorded on the row is executed.
// Anything else failed, once its units are stopped and its work dir is gone. An archive it left goes with the next load.
func (benchAdd) Reconcile(s *server, row pendingRow, p pendingP) reply {
	wait := func(err error) reply {
		return reply{"ok": false, "id": row.ID, "state": "executing", "retry": true, "error": err.Error()}
	}
	if s.stopping.Load() {
		return wait(errOSLeft)
	}
	var out map[string]any
	if json.Unmarshal(row.Result, &out) == nil && reHex64.MatchString(str(out, "image")) {
		return s.ended(row.ID, p, effectOut{out: map[string]any{"image": out["image"]}})
	}
	if err := s.stopUnits(row.ID, debsUnit(row.ID)+".service", benchUnit(row.ID)); err != nil {
		return wait(err)
	}
	if s.tasks != nil && s.tasks.images != nil {
		if err := rmtree.Remove(filepath.Join(s.tasks.images.benches, p.Agent, row.ID)); err != nil {
			log.Printf("pending %s: %v", row.ID, err)
		}
	}
	return s.ended(row.ID, p, effectOut{d: floor(ops.EffectFailed, "", p.Name),
		detail: "the workbench's build did not finish before rootd stopped: nothing was recorded, and it never builds again"})
}

// stopBenches stops what builds a removed agent's workbench, whose dir goes with the agent: the row then fails.
func (s *server) stopBenches(agent string) {
	for _, id := range s.pendingIDs(`state='executing' AND agent=? AND json_extract(op, '$.name')=?`, agent, benchOp) {
		if err := s.stopUnits(id, debsUnit(id)+".service", benchUnit(id)); err != nil {
			log.Printf("pending %s: %v", id, err)
		}
	}
}

// benchPlan is workbench.plan{agent, packages} on rootd-admin.sock from user: a human-started workbench.add_package, bound as
// the agent's own ask, which an approver signs on the laptop.
func (s *server) benchPlan(r request, user string) reply {
	args, a, rep := s.benchArgs(r)
	if rep != nil {
		return rep
	}
	delete(args, "agent")
	o, _ := ops.Lookup(benchOp)
	c := &bindCtx{id: s.pendingID(), agent: a.Name}
	defer func() { c.ticket.Close() }()
	b, rep := benchAdd{}.Bind(s, c, args)
	if rep != nil {
		return s.planRefused(a.Name, rep)
	}
	return s.humanPRow(c.id, c.ticket, o, user, a.Name, b.args, b.bound, nil, 0)
}

// benchArgs are the args of admin op r and the agent they name.
func (s *server) benchArgs(r request) (args map[string]any, a Account, rep reply) {
	o, _ := ops.Lookup(r.Op)
	args, aerr := o.ValidateArgs(r.Args)
	if aerr != nil {
		return nil, a, reply{"ok": false, "error": r.Op + ": args " + aerr.Error()}
	}
	a, rep = s.benchAgent(r.Op, str(args, "agent"))
	return args, a, rep
}

// benchAgent is the agent that admin op op names, on a box with workbenches.
func (s *server) benchAgent(op, name string) (Account, reply) {
	if s.tasks == nil || s.tasks.images == nil {
		return Account{}, reply{"ok": false, "error": op + ": this box's tasks run a test's image"}
	}
	a, err := s.tasks.cfg.Accounts.Lookup(name)
	switch {
	case errors.Is(err, accounts.ErrNotFound):
		return a, reply{"ok": false, "reason": "not_found", "error": op + ": no agent " + name}
	case err != nil:
		return a, reply{"ok": false, "error": op + ": " + err.Error()}
	}
	return a, nil
}

// benchRollback is workbench.rollback{agent, taskImage?} on rootd-admin.sock: the agent's tasks run the image before its
// current workbench image again, or with taskImage the task image. What goes back to an earlier image needs no signature:
// a human signed each. A build that waits for the lock is then for another base, STALE.
func (s *server) benchRollback(r request) reply {
	args, a, rep := s.benchArgs(r)
	if rep == nil {
		rep = s.fenceDeny(r.Op) // the fence froze the agent's user manager
	}
	if rep != nil {
		return rep
	}
	m := s.tasks.images
	unlock := m.benchLocks.lockWithin(a.Name, appWait)
	if unlock == nil {
		return reply{"ok": false, "reason": "busy", "error": r.Op + ": a build of the agent's workbench runs: try again once it ends"}
	}
	defer unlock()
	_, w, err := m.current(a)
	to := w.Prev
	if args["taskImage"] == true {
		to = w.Task
	}
	if err == nil && w.Config == "" {
		err = fmt.Errorf("agent %s has no workbench image: its tasks run the task image", a.Name)
	}
	if err == nil && to != w.Task {
		if _, serr := os.Stat(m.benchFile(a, to)); serr != nil {
			err = fmt.Errorf("the image before it is gone (%v): taskImage goes back to the task image", serr)
		}
	}
	if err != nil {
		return reply{"ok": false, "error": r.Op + ": " + err.Error()}
	}
	o, _ := ops.Lookup(r.Op)
	id := ids.New(ids.Op)
	if err := s.audit(map[string]any{"type": "INTENT", "opId": id, "name": r.Op, "origin": "admin", "args": ops.Classify(o.Args, args),
		"ts": s.clock().UnixMilli()}); err != nil {
		return reply{"ok": false, "error": r.Op + ": the INTENT was not ACKed, nothing changed: " + err.Error()}
	}
	res := map[string]any{"type": "RESULT", "opId": id, "status": "executed"}
	if err = m.loadThen(a, func() error { return m.benchBack(a, w, to) }); err != nil {
		res["status"], res["detail"] = "failed", trunc(escaped(err.Error()), 1024)
	}
	if aerr := s.audit(res); err == nil && aerr != nil {
		err = fmt.Errorf("it is done, but its audit RESULT was not ACKed: %v", aerr)
	}
	if err != nil {
		log.Printf("%s: agent %s: %v", r.Op, a.Name, err)
		return reply{"ok": false, "op": id, "error": r.Op + ": " + err.Error()}
	}
	log.Printf("%s: agent %s's image is %s again, not %s (%s)", r.Op, a.Name, to, w.Config, id)
	return reply{"ok": true, "op": id, "image": strings.TrimPrefix(to, "sha256:")}
}

// benchBack makes to, the task image or the workbench image before w, agent a's again. loadThen runs it.
func (m *taskImages) benchBack(a Account, w benchImage, to string) error {
	defer m.pruneBench(a)
	keep := ""
	if to != w.Task {
		if _, err := m.give(a, benchRepo, to, m.benchFile(a, to), func() error { return m.benchIntact(a, to) }); err != nil {
			return err
		}
		keep = to
	}
	if _, err := m.t.db.Exec(`DELETE FROM workbench_images WHERE agent_n=? AND config_digest!=?`, benchN(a), keep); err != nil {
		return err
	}
	m.setBench(a, keep)
	return nil
}
