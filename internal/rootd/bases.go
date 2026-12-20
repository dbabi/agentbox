package rootd

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log"
	"maps"
	"os"
	"os/user"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"agentbox/internal/ids"
	"agentbox/internal/image"
	"agentbox/internal/image/pull"
	"agentbox/internal/ops"
	"agentbox/internal/rootd/quota"
	"agentbox/internal/task"
)

// The image base allowlist (#173, §5.3): bases.list names the bases an app build may start FROM, one ref a line,
// sorted, at most maxBases; a start with no file writes the release's own, the task image's base. rootd fetches each
// in an osbuild-pull@ unit, as agentbox-pull, which owns only its pull dir, then writes the base's archive itself from
// what the unit left, root 0444, once ArchiveCheck and CheckPin pass, with its config digest beside it. Only a human
// adds a base: its labels, annotations and layers are part of what every app build trusts.
var (
	BasesList = task.ControlDir + "/apps/bases.list"
	BasesDir  = quota.Data + "/images/bases" // <hex>.tar and <hex>.config per pinned digest
	PullDir   = quota.Data + "/images/pull"  // <id>/, one per pull unit, the unit user's
)

const (
	maxBases  = 16
	baseEvery = time.Hour
	// pullSlice is the slice systemd puts every osbuild-pull@ unit in: the quota fence freezes it (fence.go)
	pullSlice = `system-osbuild\x2dpull.slice`
)

// baseStates is what apps.base.list shows of the pulls besides the archives on disk: the base a pull runs for now,
// and each base's last refusal or error.
type baseStates struct {
	mu      sync.Mutex
	pulling string
	failed  map[string]baseFail
}

type baseFail struct {
	code, err string
	at        time.Time
}

func (s *server) basePaths() (list, dir, pulls string) {
	list, dir, pulls = s.cfg.BasesList, s.cfg.BasesDir, s.cfg.PullDir
	if list == "" {
		list = BasesList
	}
	if dir == "" {
		dir = BasesDir
	}
	if pulls == "" {
		pulls = PullDir
	}
	return list, dir, pulls
}

// readBases reads bases.list: each line a ref in the image grammar, the lines sorted and unique, at most maxBases.
func readBases(p string) ([]image.Ref, error) {
	b, err := os.ReadFile(p)
	if err != nil {
		return nil, err
	}
	var out []image.Ref
	lines := strings.Split(strings.TrimSuffix(string(b), "\n"), "\n")
	if len(b) == 0 {
		lines = nil
	}
	for i, l := range lines {
		r, err := image.ParseRef(l)
		if err != nil {
			return nil, fmt.Errorf("%s:%d: %v", p, i+1, err)
		}
		out = append(out, r)
	}
	if !slices.IsSortedFunc(out, cmpRef) || len(slices.CompactFunc(slices.Clone(out), func(a, b image.Ref) bool { return a == b })) != len(out) ||
		len(out) > maxBases {
		return nil, fmt.Errorf("%s: want at most %d refs, sorted, each once", p, maxBases)
	}
	return out, nil
}

func cmpRef(a, b image.Ref) int { return strings.Compare(a.String(), b.String()) }

// writeBases replaces bases.list with refs, sorted.
func writeBases(p string, refs []image.Ref) error {
	refs = slices.SortedFunc(slices.Values(refs), cmpRef)
	var b bytes.Buffer
	for _, r := range refs {
		b.WriteString(r.String() + "\n")
	}
	return replaceFile(p, b.Bytes(), 0o600)
}

// replaceFile writes p through a temp file in its dir, synced, with mode, and a rename.
func replaceFile(p string, b []byte, mode os.FileMode) error {
	f, err := os.CreateTemp(filepath.Dir(p), ".new-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	_, err = f.Write(b)
	if err == nil {
		err = f.Chmod(mode)
	}
	if err == nil {
		err = f.Sync()
	}
	if err = errors.Join(err, f.Close()); err != nil {
		return err
	}
	if err := os.Rename(f.Name(), p); err != nil {
		return err
	}
	return syncDir(filepath.Dir(p))
}

// ensureBases is rootd's start step (#173): bases.list with the release's own base if there is none, then the archive
// and pull dirs, root 0700. It makes no dir in data/images unless data/images is there: reconcile makes that
// subvolume inside 2/0, and a plain dir in its place would be outside the reserve. A failure is logged: rootd starts,
// with no base to pull until a later start.
func (s *server) ensureBases() {
	list, dir, pulls := s.basePaths()
	if err := os.MkdirAll(filepath.Dir(list), 0o700); err != nil {
		log.Printf("bases: %v", err)
		return
	}
	if _, err := os.Lstat(list); errors.Is(err, fs.ErrNotExist) {
		r, _ := image.ParseRef(task.Base)
		if err := writeBases(list, []image.Ref{r}); err != nil {
			log.Printf("bases: writing %s: %v", list, err)
			return
		}
		log.Printf("bases: %s lists the release's own base, %s", list, task.Base)
	}
	if _, err := os.Stat(filepath.Dir(dir)); err != nil {
		log.Printf("bases: %v; no base is pulled until reconcile makes it", err)
		return
	}
	for _, d := range []string{dir, pulls} {
		if err := os.Mkdir(d, 0o700); err != nil && !errors.Is(err, fs.ErrExist) {
			log.Printf("bases: %v", err)
		}
	}
}

// pullUser is the pull unit's uid and gid; a var: tests take their own.
var pullUser = func() (int, int, error) {
	u, err := user.Lookup(pull.User)
	if err != nil {
		return 0, 0, fmt.Errorf("the pull user: %v", err)
	}
	uid, _ := strconv.Atoi(u.Uid)
	gid, _ := strconv.Atoi(u.Gid)
	return uid, gid, nil
}

var reConfigFile = regexp.MustCompile(`^sha256:[0-9a-f]{64}\n$`)

// baseReady is r's config digest when its archive and the digest beside it are there, else "".
func (s *server) baseReady(r image.Ref) string {
	_, dir, _ := s.basePaths()
	if fi, err := os.Lstat(filepath.Join(dir, r.Hex()+".tar")); err != nil || !fi.Mode().IsRegular() {
		return ""
	}
	b, err := os.ReadFile(filepath.Join(dir, r.Hex()+".config"))
	if err != nil || !reConfigFile.Match(b) {
		return ""
	}
	return strings.TrimSuffix(string(b), "\n")
}

func (b *baseStates) set(ref string, f *baseFail, pulling bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.failed == nil {
		b.failed = map[string]baseFail{}
	}
	delete(b.failed, ref)
	if f != nil {
		b.failed[ref] = *f
	}
	if pulling {
		b.pulling = ref
	} else if b.pulling == ref {
		b.pulling = ""
	}
}

// pullBase pulls r and keeps its archive: an osbuild-pull@ unit fetches it into a dir only its user owns, then rootd
// writes the archive from that layout and checks it, and the dir goes. It returns r's config digest. With baseMu held.
func (s *server) pullBase(ctx context.Context, r image.Ref) (cfg string, err error) {
	s.bases.set(r.String(), nil, true)
	defer func() {
		var f *baseFail
		if err != nil {
			code, _ := image.IsRefused(err)
			f = &baseFail{code: code, err: trunc(escaped(err.Error()), 1024), at: time.Now()}
		}
		s.bases.set(r.String(), f, false)
	}()
	if s.fenced.Load() {
		return "", errors.New("the quota fence is up: no pull writes inside 2/0 until the rescan ends")
	}
	_, dir, pulls := s.basePaths()
	uid, gid, err := pullUser()
	if err != nil {
		return "", err
	}
	exe, err := os.Executable()
	if err != nil {
		return "", err
	}
	id := make([]byte, 8)
	rand.Read(id)
	work := filepath.Join(pulls, "b"+hex.EncodeToString(id))
	if err := os.Mkdir(work, 0o700); err != nil {
		return "", err
	}
	defer os.RemoveAll(work)
	if err := os.Lchown(work, uid, gid); err != nil {
		return "", err
	}
	run := s.basePull
	if run == nil {
		run = pull.RunUnit
	}
	t0 := time.Now()
	if err := run(ctx, pull.Unit{ID: filepath.Base(work), Work: work, Exe: exe, Arch: runtime.GOARCH, Ref: r, Test: s.cfg.TestRegistry}); err != nil {
		if rerr := refusalIn(work); rerr != nil {
			return "", rerr
		}
		return "", err
	}
	if s.fenced.Load() { // the unit's writes sat frozen; rootd's own copy would go into 2/0 unchecked
		return "", errors.New("the quota fence went up during the pull: the base is pulled again later")
	}
	cfg, err = keepBase(work, r, dir)
	if err == nil {
		log.Printf("bases: %s ready, config %s, in %d s", r, cfg, int(time.Since(t0).Seconds()))
	}
	return cfg, err
}

// imageCodes are the refusals a pull unit may name in refused.json: the codes of image's checks.
var imageCodes = []string{image.BadArchive, image.BlobMismatch, image.BadEnv, image.AutoUpdate, image.Workdir, image.User,
	image.Checkpoint, image.LayerName, image.ConfigKey, image.Label}

// refusalIn is the typed refusal a pull unit left in work, if it left one: a regular file of at most 4 KiB naming one
// of imageCodes. Its detail is the unit's, escaped: the refusal's code is what rootd's reply and RESULT rest on.
func refusalIn(work string) error {
	root, err := os.OpenRoot(work)
	if err != nil {
		return nil
	}
	defer root.Close()
	if fi, err := root.Lstat(pull.Refusal); err != nil || !fi.Mode().IsRegular() || fi.Size() > 4096 {
		return nil
	}
	f, err := root.Open(pull.Refusal)
	if err != nil {
		return nil
	}
	defer f.Close()
	var r struct{ Code, Detail string }
	if b, err := io.ReadAll(io.LimitReader(f, 4097)); err != nil || json.Unmarshal(b, &r) != nil || !slices.Contains(imageCodes, r.Code) {
		return nil
	}
	return &image.Refused{Code: r.Code, Detail: "the pull unit: " + trunc(escaped(r.Detail), 512)}
}

// keepBase writes r's archive from the layout in work into dir, then checks it: ArchiveCheck, which gives the config
// digest, and CheckPin. Only then is it r's: <hex>.config, then <hex>.tar, root 0444. A refusal leaves no archive.
func keepBase(work string, r image.Ref, dir string) (string, error) {
	f, err := os.CreateTemp(dir, ".new-*.tar")
	if err != nil {
		return "", err
	}
	tmp := f.Name()
	defer os.Remove(tmp) // nothing once renamed
	w := bufio.NewWriterSize(f, 1<<20)
	err = image.FromLayout(work, w)
	if err == nil {
		err = w.Flush()
	}
	if err == nil {
		err = f.Sync()
	}
	if err = errors.Join(err, f.Close()); err != nil {
		return "", err
	}
	cfg, err := image.ArchiveCheck(tmp)
	if err == nil {
		err = image.CheckPin(tmp, r, runtime.GOARCH)
	}
	if err != nil {
		return "", err
	}
	if err := os.Chmod(tmp, 0o444); err != nil {
		return "", err
	}
	if err := replaceFile(filepath.Join(dir, r.Hex()+".config"), []byte(cfg+"\n"), 0o444); err != nil {
		return "", err
	}
	if err := os.Rename(tmp, filepath.Join(dir, r.Hex()+".tar")); err != nil {
		return "", err
	}
	return cfg, syncDir(dir)
}

// sweepPulls is a start's cleanup of the pulls an earlier rootd left (#173): their units stopped, their dirs and
// half-written archives gone. It holds baseMu: rootd listens before it runs, and an add that came first keeps its unit,
// dir and archive.
func (s *server) sweepPulls() {
	s.baseMu.Lock()
	defer s.baseMu.Unlock()
	stop := s.stopPulls
	if stop == nil {
		stop = func() error { return runFor(2*time.Minute, "systemctl", "stop", "osbuild-pull@*.service") }
	}
	if err := stop(); err != nil {
		log.Printf("bases: stopping an earlier rootd's pulls: %v", err)
	}
	_, dir, pulls := s.basePaths()
	n := 0
	ents, _ := os.ReadDir(pulls)
	for _, e := range ents {
		if err := os.RemoveAll(filepath.Join(pulls, e.Name())); err != nil {
			log.Printf("bases: %v", err)
		}
		n++
	}
	ents, _ = os.ReadDir(dir)
	for _, e := range ents {
		if strings.HasPrefix(e.Name(), ".new-") {
			os.Remove(filepath.Join(dir, e.Name()))
			n++
		}
	}
	if n > 0 {
		log.Printf("bases: %d pull dirs and half-written archives an earlier rootd left are gone", n)
	}
}

// baseLoop runs after READY=1 (#173): an earlier rootd's pulls cleaned up, then every listed base with no archive
// pulled, at once and every hour, so an outage at first start retries.
func (s *server) baseLoop(ctx context.Context) {
	s.sweepPulls()
	t := time.NewTicker(baseEvery)
	defer t.Stop()
	for {
		s.pullMissing(ctx)
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// pullMissing pulls each listed base with no archive, one at a time.
func (s *server) pullMissing(ctx context.Context) {
	list, _, _ := s.basePaths()
	refs, err := readBases(list)
	if err != nil {
		if !errors.Is(err, fs.ErrNotExist) {
			log.Printf("bases: %v; no base is pulled", err)
		}
		return
	}
	for _, r := range refs {
		if ctx.Err() != nil || s.baseReady(r) != "" {
			continue
		}
		s.baseMu.Lock()
		if s.baseReady(r) == "" { // an add may have pulled it meanwhile
			if _, err := s.pullBase(ctx, r); err != nil {
				log.Printf("bases: %s: %v; tried again in an hour", r, err)
			}
		}
		s.baseMu.Unlock()
	}
}

// readyBases are system.info's appBases: the listed bases whose archive rootd checked, in list order.
func (s *server) readyBases() []any {
	list, _, _ := s.basePaths()
	refs, _ := readBases(list)
	out := []any{}
	for _, r := range refs {
		if s.baseReady(r) != "" {
			out = append(out, r.String())
		}
	}
	return out
}

// baseRef reads apps.base.add's or apps.base.remove's ref, in the registry's grammar and then the image ref's.
func baseRef(op string, raw json.RawMessage) (image.Ref, reply) {
	o, _ := ops.Lookup(op)
	args, aerr := o.ValidateArgs(raw)
	if aerr != nil {
		return image.Ref{}, reply{"ok": false, "error": op + ": args " + aerr.Error()}
	}
	r, err := image.ParseRef(str(args, "ref"))
	if err != nil {
		return image.Ref{}, reply{"ok": false, "error": op + ": " + escaped(err.Error())}
	}
	return r, nil
}

// baseAudit writes an apps.base op's INTENT, then runs do and writes its RESULT (§9): unsigned admin ops, audited.
func (s *server) baseAudit(op string, r image.Ref, do func() (string, error)) (string, error) {
	o, _ := ops.Lookup(op)
	id := ids.New(ids.Op)
	if err := s.audit(map[string]any{"type": "INTENT", "opId": id, "name": op, "origin": "admin", "args": ops.Classify(o.Args, map[string]any{"ref": r.String()}),
		"ts": s.clock().UnixMilli()}); err != nil {
		return "", fmt.Errorf("audit: the INTENT was not ACKed, nothing changed: %v", err)
	}
	out, err := do()
	rec := map[string]any{"type": "RESULT", "opId": id, "status": "executed"}
	if err != nil {
		rec = map[string]any{"type": "RESULT", "opId": id, "status": "failed", "detail": trunc(escaped(err.Error()), 1024)}
	}
	if rerr := s.audit(rec); rerr != nil && err == nil {
		return out, fmt.Errorf("done, but its audit RESULT was not ACKed: %v", rerr)
	}
	return out, err
}

// baseAdd is apps.base.add{ref} (#173): it pulls and checks the base first, and lists it only once its archive is kept.
func (s *server) baseAdd(rq request) reply {
	if rep := s.fenceDeny(rq.Op); rep != nil { // the pull writes inside 2/0
		return rep
	}
	r, rep := baseRef("apps.base.add", rq.Args)
	if rep != nil {
		return rep
	}
	s.baseMu.Lock()
	defer s.baseMu.Unlock()
	list, _, _ := s.basePaths()
	refs, err := readBases(list)
	if err != nil {
		return reply{"ok": false, "error": "apps.base.add: " + escaped(err.Error())}
	}
	listed := slices.Contains(refs, r)
	if cfg := s.baseReady(r); listed && cfg != "" {
		return reply{"ok": true, "ref": r.String(), "state": "ready", "config": cfg}
	}
	if !listed && len(refs) >= maxBases {
		return reply{"ok": false, "error": fmt.Sprintf("apps.base.add: bases.list holds at most %d bases: remove one first", maxBases)}
	}
	ctx, cancel := context.WithTimeout(context.Background(), pull.Timeout+time.Minute)
	defer cancel()
	cfg, err := s.baseAudit("apps.base.add", r, func() (string, error) {
		cfg, err := s.pullBase(ctx, r)
		if err == nil && !listed {
			err = writeBases(list, append(refs, r))
		}
		return cfg, err
	})
	if err != nil {
		rep := reply{"ok": false, "ref": r.String(), "error": "apps.base.add: " + escaped(err.Error())}
		if code, ok := image.IsRefused(err); ok {
			rep["code"] = code
		}
		return rep
	}
	return reply{"ok": true, "ref": r.String(), "state": "ready", "config": cfg}
}

// baseRemove is apps.base.remove{ref} (#173): bases.list loses the line, and the archive goes unless another line pins
// its digest. The release's own base stays: the task image builds from it.
func (s *server) baseRemove(rq request) reply {
	r, rep := baseRef("apps.base.remove", rq.Args)
	if rep != nil {
		return rep
	}
	if r.String() == task.Base {
		return reply{"ok": false, "error": "apps.base.remove: " + task.Base + " is the release's own base, which the task image builds from: it stays"}
	}
	s.baseMu.Lock()
	defer s.baseMu.Unlock()
	list, dir, _ := s.basePaths()
	refs, err := readBases(list)
	if err != nil {
		return reply{"ok": false, "error": "apps.base.remove: " + escaped(err.Error())}
	}
	if !slices.Contains(refs, r) {
		return reply{"ok": false, "reason": "not_found", "error": "apps.base.remove: " + r.String() + " is not in bases.list"}
	}
	_, err = s.baseAudit("apps.base.remove", r, func() (string, error) {
		left := slices.DeleteFunc(slices.Clone(refs), func(x image.Ref) bool { return x == r })
		if err := writeBases(list, left); err != nil {
			return "", err
		}
		if !slices.ContainsFunc(left, func(x image.Ref) bool { return x.Digest == r.Digest }) {
			for _, ext := range []string{".tar", ".config"} {
				if err := os.Remove(filepath.Join(dir, r.Hex()+ext)); err != nil && !errors.Is(err, fs.ErrNotExist) {
					return "", err
				}
			}
		}
		return "", nil
	})
	s.bases.set(r.String(), nil, false)
	if err != nil {
		return reply{"ok": false, "ref": r.String(), "error": "apps.base.remove: " + escaped(err.Error())}
	}
	return reply{"ok": true, "ref": r.String(), "state": "removed"}
}

// baseList is apps.base.list (#173), an admin read: each listed base and its state, ready with its config digest,
// pulling, failed with its refusal or error, or missing (no pull tried yet); the release's own base says so.
func (s *server) baseList() reply {
	list, _, _ := s.basePaths()
	refs, err := readBases(list)
	if err != nil {
		return reply{"ok": false, "error": "apps.base.list: " + escaped(err.Error())}
	}
	s.bases.mu.Lock()
	pulling, failed := s.bases.pulling, maps.Clone(s.bases.failed)
	s.bases.mu.Unlock()
	out := []map[string]any{}
	for _, r := range refs {
		b := map[string]any{"ref": r.String(), "state": "missing"}
		if r.String() == task.Base {
			b["release"] = true
		}
		f, ok := failed[r.String()]
		switch cfg := s.baseReady(r); {
		case pulling == r.String():
			b["state"] = "pulling"
		case cfg != "":
			b["state"], b["config"] = "ready", cfg
		case ok:
			b["state"], b["error"], b["at"] = "failed", f.err, f.at.UTC().Format(time.RFC3339)
			if f.code != "" {
				b["code"] = f.code
			}
		}
		out = append(out, b)
	}
	return reply{"ok": true, "bases": out}
}

// systemInfo is system.info (§5.3, #173): rootd's own read, every byte of it agentbox's, so it taints nothing and
// writes no INTENT: the release, the box's architecture and the bases an app build may name, only those whose archive
// rootd checked. Cedar's Deny and another policy set refuse it first, as they refuse app.status.
func (s *server) systemInfo(cedar cedarOutcome, digest string) reply {
	if rep := s.ownRead("system.info", cedar, digest); rep != nil {
		return rep
	}
	return reply{"ok": true, "result": map[string]any{"release": s.cfg.Version, "arch": runtime.GOARCH, "appBases": s.readyBases()}}
}

// loadBase loads a checked base into a podman (#173), for an app build (#748) or the task image's (#757): archive is a
// root-owned copy of data/images/bases/<hex>.tar, and ArchiveCheck on it must give cfg, the config digest its pull
// kept; only then does podman load read it, and the image must be there under that digest.
func loadBase(archive, cfg string, podman func(args ...string) error) error {
	got, err := image.ArchiveCheck(archive)
	if err != nil {
		return err
	}
	if got != cfg {
		return &image.Refused{Code: image.BlobMismatch, Detail: fmt.Sprintf("the archive's config is %s, its pull kept %s", got, cfg)}
	}
	id := strings.TrimPrefix(cfg, "sha256:")
	if podman("image", "exists", id) == nil {
		return nil
	}
	if err := podman("load", "-q", "-i", archive); err != nil {
		return err
	}
	if err := podman("image", "exists", id); err != nil {
		return fmt.Errorf("podman load gave no image %s: %v", id, err)
	}
	return nil
}
