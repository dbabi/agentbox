package rootd

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"agentbox/internal/ids"
	"agentbox/internal/image"
	"agentbox/internal/image/build"
	"agentbox/internal/rootd/accounts"
	"agentbox/internal/rootd/attach"
	"agentbox/internal/task"
)

// imageAgents are agents by name, each with its uid.
type imageAgents map[string]uint32

func (m imageAgents) Lookup(a string) (Account, error) {
	uid, ok := m[a]
	if !ok {
		return Account{}, accounts.ErrNotFound
	}
	return Account{Name: a, UID: uid, GID: uint32(os.Getgid()), Workspace: "/ws/" + a}, nil
}

// imageRig is a rig whose tasks run the image the box builds. Its release holds the repo's own image/task. Each agent's
// podman is a map of its images' names by id, and a build writes a small archive, whose bytes text decides, with no unit.
type imageRig struct {
	*rig
	m      *taskImages
	dir    string // the image dir's parent
	rel    string
	agents imageAgents

	mu      sync.Mutex
	text    string // the next build's image
	fail    error  // and its error
	builds  int
	stores  map[string]map[string][]string       // by agent: its podman's images by id, each with its names
	left    map[string]string                    // by agent: the image of a container that its podman still has
	calls   []string                             // podman's, as "<agent>: <args>", and "sync"
	busy    int                                  // podman calls that run
	loading func(a Account)                      // runs in each podman load; nil: nothing
	refuse  func(a Account, args []string) error // podman's error; nil: none
}

func newImageRig(t *testing.T, names ...string) *imageRig { return imageRigOn(t, newRig(t), names...) }

func imageRigOn(t *testing.T, on *rig, names ...string) *imageRig {
	r := &imageRig{rig: on, dir: t.TempDir(), rel: t.TempDir(), agents: imageAgents{}, text: "one", stores: map[string]map[string][]string{}, left: map[string]string{}}
	for i, n := range names {
		r.agents[n] = uint32(70001 + i)
	}
	r.t.cfg.Accounts = r.agents
	src := filepath.Join("..", "..", build.Dir)
	if err := os.CopyFS(filepath.Join(r.rel, build.Dir), os.DirFS(src)); err != nil {
		t.Fatal(err)
	}
	r.sums(t)
	r.boot("0.7.0")
	return r
}

// sums makes the release's SHA256SUMS name the files it has.
func (r *imageRig) sums(t *testing.T) {
	t.Helper()
	var b strings.Builder
	es, err := os.ReadDir(filepath.Join(r.rel, build.Dir))
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range es {
		f, err := os.ReadFile(filepath.Join(r.rel, build.Dir, e.Name()))
		if err != nil {
			t.Fatal(err)
		}
		fmt.Fprintf(&b, "%x  %s/%s\n", sha256.Sum256(f), build.Dir, e.Name())
	}
	must(t, os.WriteFile(filepath.Join(r.rel, "SHA256SUMS"), []byte(b.String()), 0o644))
}

// touch appends a line to the Containerfile, which SHA256SUMS doesn't know yet.
func (r *imageRig) touch(t *testing.T) {
	t.Helper()
	p := filepath.Join(r.rel, build.Dir, build.Containerfile)
	b, err := os.ReadFile(p)
	must(t, err, os.WriteFile(p, append(b, '\n'), 0o644))
}

// boot is a start of rootd at release version: the same rootd.db, image dir and podmans, with nothing in memory.
func (r *imageRig) boot(version string) {
	r.m = &taskImages{t: r.t, dir: filepath.Join(r.dir, "task"), benches: filepath.Join(r.dir, "workbench"), version: version, release: func() (string, error) { return r.rel, nil },
		build: func(_ context.Context, _ string, c *build.Context) (build.Image, error) {
			r.mu.Lock()
			defer r.mu.Unlock()
			r.builds++
			if r.fail != nil {
				return build.Image{}, r.fail
			}
			os.MkdirAll(r.m.dir, 0o755)
			im := build.Image{ID: c.ID, Archive: filepath.Join(r.m.dir, c.ID+".tar")}
			err := os.WriteFile(im.Archive, []byte(r.text), 0o600)
			im.SHA256, im.Config = sumHex(r.text), cfgIn(im.Archive)
			return im, err
		},
		podman: r.runPodman,
		sync:   func() { r.set(func() { r.calls = append(r.calls, "sync") }) },
		agents: func() ([]string, error) {
			var out []string
			for n := range r.agents {
				out = append(out, n)
			}
			slices.Sort(out)
			return out, nil
		},
		recheck: make(chan struct{}, 1), loaded: map[uint32]string{}, bench: map[uint32]string{}, failed: map[uint32]error{}, loads: map[uint32]*imageLoad{}, state: "checking"}
	r.t.images = r.m
}

func sumHex(s string) string { h := sha256.Sum256([]byte(s)); return hex.EncodeToString(h[:]) }

// cfgOf is the config digest of the image a build of text gives, and nameOf the name an agent's podman has it by.
func cfgOf(text string) string  { return "sha256:" + sumHex("config of "+text) }
func nameOf(text string) string { return "localhost/agentbox-task:" + sumHex("config of " + text)[:12] }

// cfgIn is the config digest of the archive at p: its own if it is a real one (#758), else cfgOf its text.
func cfgIn(p string) string {
	if cfg, err := image.ArchiveCheck(p); err == nil {
		return cfg
	}
	b, _ := os.ReadFile(p)
	return cfgOf(string(b))
}

func (r *imageRig) runPodman(_ time.Duration, a Account, args ...string) error {
	r.mu.Lock()
	r.calls = append(r.calls, a.Name+": "+strings.Join(args, " "))
	r.busy++
	busy, loading, refuse := r.busy, r.loading, r.refuse
	r.mu.Unlock()
	defer func() { r.mu.Lock(); r.busy--; r.mu.Unlock() }()
	if busy > 1 {
		return errors.New("two podman calls at once")
	}
	if refuse != nil {
		if err := refuse(a, args); err != nil {
			return err
		}
	}
	if args[0] == "load" && loading != nil {
		loading(a)
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	ims := r.stores[a.Name]
	if ims == nil {
		ims = map[string][]string{}
		r.stores[a.Name] = ims
	}
	has := func(name string) bool {
		for id, names := range ims {
			if name == id || slices.Contains(names, name) {
				return true
			}
		}
		return false
	}
	switch args[0] {
	case "image":
		if !has(args[2]) {
			return errors.New("no such image")
		}
	case "load":
		if _, err := os.Stat(args[3]); err != nil {
			return err
		}
		id := strings.TrimPrefix(cfgIn(args[3]), "sha256:")
		ims[id] = []string{"localhost/sha256:" + id} // the name podman gives an image whose archive has none
	case "run":
		if !has(strings.TrimPrefix(args[len(args)-2], "sha256:")) {
			return errors.New("image not known")
		}
	case "untag":
		ims[args[1]] = nil
	case "tag":
		ims[args[1]] = append(ims[args[1]], args[2])
	case "rmi":
		for _, id := range args[1:] {
			if len(ims[id]) > 1 && !slices.Contains(args, "-f") {
				return errors.New("unable to delete image by ID with more than one tag: please force removal")
			}
			if r.left[a.Name] == id {
				if !slices.Contains(args, "-f") {
					return errors.New("image is in use by a container")
				}
				delete(r.left, a.Name)
			}
			delete(ims, id)
		}
	}
	return nil
}

// podman is podman's calls since the last one, and set changes the rig's fakes.
func (r *imageRig) podman() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	c := r.calls
	r.calls = nil
	return c
}

func (r *imageRig) set(f func()) { r.mu.Lock(); defer r.mu.Unlock(); f() }

func (r *imageRig) begin(agent string) reply { return r.t.start(ids.New(ids.Task), agent, "daemon") }

func (r *imageRig) ensure(t *testing.T) {
	t.Helper()
	if err := r.m.ensure(context.Background()); err != nil {
		t.Fatal(err)
	}
}

func patience(t *testing.T, d time.Duration) {
	saved := imageWait
	imageWait = d
	t.Cleanup(func() { imageWait = saved })
}

// #757's gate: before the box has its first image, task.start answers task_image_pending with nothing registered, and
// the admin's request stays good for the next try. Then a task runs the recorded image by its config digest, never
// pulls, and mounts no host /usr.
func TestTaskImagePending(t *testing.T) {
	r := newImageRig(t, "claude")
	req, err := r.t.newRequest("boxadmin", "claude", 3, time.Hour)
	must(t, err)
	id := ids.New(ids.Task)
	if rep := r.t.start(id, "claude", "admin:"+req); rep["ok"] != false || rep["reason"] != "task_image_pending" || rep["error"] == "" {
		t.Fatalf("before the first image: %v", rep)
	}
	var rows int
	must(t, r.db.QueryRow(`SELECT count(*) FROM task_registry`).Scan(&rows))
	if rows != 0 || len(r.launch) != 0 || len(r.recs()) != 0 || len(r.podman()) != 0 {
		t.Fatalf("a refused start left %d rows, launches %q, records %v", rows, r.launch, r.recs())
	}
	r.ensure(t)
	if rep := r.t.start(id, "claude", "admin:"+req); rep["ok"] != true {
		t.Fatalf("with the image: %v", rep)
	}
	argv := strings.Join(r.launch[0], " ")
	if !strings.HasSuffix(argv, " "+cfgOf("one")+" /usr/local/bin/agentbox taskrun") || !strings.Contains(argv, " --pull=never ") || strings.Contains(argv, ":/usr/bin:") || strings.Contains(argv, ":/usr/lib:") {
		t.Errorf("argv %s", argv)
	}
	// one record of the image, and the archive alone in its dir
	var im builtImage
	if im, err = r.m.recorded(); err != nil || im.Config != cfgOf("one") || im.SHA256 != sumHex("one") || im.Release != "0.7.0" || im.Built == 0 {
		t.Errorf("recorded %+v, %v", im, err)
	}
	must(t, os.MkdirAll(filepath.Join(r.m.dir, im.ID, "debs"), 0o755)) // the inputs of a second build that a restart ended
	r.ensure(t)
	if es, _ := os.ReadDir(r.m.dir); r.builds != 1 || len(es) != 1 || es[0].Name() != im.ID+".tar" {
		t.Errorf("%d builds, the image dir holds %v", r.builds, es)
	}
}

// #970: a test box with AGENTBOX_TEST_NO_IMAGE_BUILD=1 has no image, and says so. Each start that would run a container is
// refused with nothing registered, and its error names the setting: a box whose first build still runs gives the same word.
// A start with no launch works. An attach always runs a container (TestAttachImagePending).
func TestNoTaskImage(t *testing.T) {
	r := newRig(t)
	r.t.cfg.NoImage = true
	s := &server{db: r.db, tasks: r.t}
	if got := jsonOf(s.imageStatus()); got != `{"state":"off"}` {
		t.Errorf("status %s", got)
	}
	rep := r.t.start(ids.New(ids.Task), "claude", "daemon")
	if rep["reason"] != "task_image_pending" || !strings.Contains(fmt.Sprint(rep["error"]), "AGENTBOX_TEST_NO_IMAGE_BUILD") {
		t.Errorf("a start: %v", rep)
	}
	var rows int
	must(t, r.db.QueryRow(`SELECT count(*) FROM task_registry`).Scan(&rows))
	if rows != 0 || len(r.launch) != 0 || len(r.recs()) != 0 || len(r.calls) != 0 {
		t.Errorf("the refused start left %d rows, launches %q, records %v, calls %q", rows, r.launch, r.recs(), r.calls)
	}
	r.t.cfg.NoLaunch = true
	if rep := r.t.start(ids.New(ids.Task), "claude", "daemon"); rep["ok"] != true || len(r.launch) != 0 {
		t.Errorf("a start with no launch: %v, launches %q", rep, r.launch)
	}
	if _, rep := s.benchAgent("workbench.plan", "claude"); rep["ok"] != false || !strings.Contains(fmt.Sprint(rep["error"]), "AGENTBOX_TEST_NO_IMAGE_BUILD") {
		t.Errorf("a workbench: %v", rep)
	}
}

// Agents get the image one at a time, each in a podman that works, after a hash of the archive. A load ends with the first
// container under keep-id, then a sync, and the image's one name last. A start waits for its own agent's load, and for no
// other's once it has an image.
func TestTaskImageLoads(t *testing.T) {
	r := newImageRig(t, "claude", "codex")
	var steps []string
	r.t.cfg.Pause = func(a Account) (string, error) {
		r.set(func() { r.calls = append(r.calls, a.Name+": pause") })
		return "", nil
	}
	r.ensure(t)
	id := strings.TrimPrefix(cfgOf("one"), "sha256:")
	im, _ := r.m.recorded()
	for _, a := range []string{"claude", "codex"} {
		steps = append(steps, a+": pause", a+": image exists "+nameOf("one"), a+": rmi -f -i "+id, a+": load -q -i "+r.m.archive(im), a+": image exists "+id,
			a+": run --rm --pull=never --network=none --userns=keep-id --read-only --cap-drop=all --security-opt=no-new-privileges --security-opt=seccomp=/s.json --log-driver=none "+cfgOf("one")+" /usr/bin/true",
			"sync", a+": untag "+id, a+": tag "+id+" "+nameOf("one"))
	}
	if got := r.podman(); !slices.Equal(got, steps) {
		t.Fatalf("podman calls\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(steps, "\n"))
	}
	// the next release's image: claude's load is held, codex waits its turn and runs the older image meanwhile
	patience(t, 50*time.Millisecond)
	r.touch(t)
	r.sums(t)
	in, out := make(chan bool), make(chan bool)
	r.set(func() { r.text, r.loading = "two", func(a Account) { in <- true; <-out } })
	done := make(chan error)
	go func() { done <- r.m.ensure(context.Background()) }()
	<-in
	second := r.m.load(Account{Name: "codex", UID: r.agents["codex"], GID: uint32(os.Getgid()), Workspace: "/ws/codex"})
	if rep := r.begin("claude"); rep["reason"] != "task_image_pending" || !strings.Contains(fmt.Sprint(rep["error"]), "being loaded for agent claude") {
		t.Errorf("a start while its agent's load runs: %v", rep)
	}
	if rep := r.begin("codex"); rep["ok"] != true || !slices.Contains(r.launch[len(r.launch)-1], cfgOf("one")) {
		t.Errorf("a start while another agent's load runs: %v, %q", rep, r.launch)
	}
	out <- true
	<-in
	out <- true
	<-second.done
	if err := <-done; err != nil || second.err != nil {
		t.Fatal(err, second.err)
	}
	for i, a := range []string{"claude", "codex"} {
		if rep := r.begin(a); rep["ok"] != true || !slices.Contains(r.launch[1+i], cfgOf("two")) {
			t.Errorf("%s after the upgrade: %v, %q", a, rep, r.launch)
		}
	}
	// the older image goes from an agent's podman a pass later, and its archive went with the record of the newer. Only
	// claude's is sure to be there still: codex's load was not the pass's own, so the pass can come to codex after it
	if len(r.stores["claude"]) != 2 {
		t.Errorf("claude's podman has %q right after the load", r.stores["claude"])
	}
	r.set(func() { r.loading = nil })
	r.ensure(t)
	for _, a := range []string{"claude", "codex"} {
		if want := map[string][]string{strings.TrimPrefix(cfgOf("two"), "sha256:"): {nameOf("two")}}; !reflect.DeepEqual(r.stores[a], want) {
			t.Errorf("%s's podman has %q, want %q", a, r.stores[a], want)
		}
	}
	if es, _ := os.ReadDir(r.m.dir); len(es) != 1 {
		t.Errorf("the image dir holds %v", es)
	}
}

// A load that fails refuses that agent's start with podman's words, and the next start loads again. That one has the words
// too when the load outlasts its patience: an agent's disk limit too small for the image fails each load after seconds.
func TestTaskImageLoadFails(t *testing.T) {
	r := newImageRig(t, "claude", "codex")
	r.set(func() {
		r.refuse = func(a Account, args []string) error {
			if a.Name == "claude" && args[0] == "load" {
				return errors.New("disk quota exceeded")
			}
			return nil
		}
	})
	r.ensure(t) // one agent's full disk is no failed build
	if rep := r.begin("codex"); rep["ok"] != true {
		t.Errorf("codex: %v", rep)
	}
	if rep := r.begin("claude"); rep["reason"] != "launch_failed" || !strings.Contains(fmt.Sprint(rep["error"]), "disk quota exceeded") {
		t.Errorf("claude: %v", rep)
	}
	patience(t, 50*time.Millisecond)
	end := make(chan bool)
	r.set(func() { r.refuse, r.loading = nil, func(Account) { <-end } })
	if rep := r.begin("claude"); rep["reason"] != "task_image_pending" || !strings.Contains(fmt.Sprint(rep["error"]), "disk quota exceeded") {
		t.Errorf("claude, while the next load runs: %v", rep)
	}
	patience(t, 30*time.Second)
	close(end)
	if rep := r.begin("claude"); rep["ok"] != true || len(r.m.failed) != 0 {
		t.Errorf("claude, with room again: %v, the last failures are %v", rep, r.m.failed)
	}
}

// A power cut soon after a load loses files of the image, and podman takes it for whole. So an image without the name that
// comes after the sync is loaded again, and one with it is not.
func TestTaskImageCutLoad(t *testing.T) {
	r := newImageRig(t, "claude")
	r.set(func() {
		r.refuse = func(_ Account, args []string) error {
			if args[0] == "tag" {
				return errors.New("the power went")
			}
			return nil
		}
	})
	r.ensure(t)
	loads := func() (n int) {
		for _, c := range r.podman() {
			if strings.Contains(c, ": load ") {
				n++
			}
		}
		return n
	}
	id := strings.TrimPrefix(cfgOf("one"), "sha256:")
	if n := loads(); n != 1 || len(r.stores["claude"]) != 1 {
		t.Fatalf("the cut load: %d loads, claude's podman has %q", n, r.stores["claude"])
	}
	if rep := r.begin("claude"); rep["ok"] != false || len(r.launch) != 0 {
		t.Errorf("a start with the cut image: %v", rep)
	}
	r.set(func() { r.refuse = nil })
	r.podman()
	for i, want := range []int{1, 0} { // the next start of rootd, and the one after it
		r.boot("0.7.0")
		if rep := r.begin("claude"); rep["ok"] != true {
			t.Errorf("start %d: %v", i+1, rep)
		}
		if n := loads(); n != want || !reflect.DeepEqual(r.stores["claude"], map[string][]string{id: {nameOf("one")}}) {
			t.Errorf("start %d: %d loads, want %d; claude's podman has %q", i+1, n, want, r.stores["claude"])
		}
	}
}

// #1001: a task or a session that ends while its agent's disk is full leaves its container, and podman keeps an image that a container
// uses. The next pass removes the older image with that container, but only while nothing of the agent's runs, and no session is about to:
// rmi -f would end that one's container. Whatever becomes of the older image, the agent keeps the new one, and a task starts on it.
func TestTaskImageLeftContainer(t *testing.T) {
	r := newImageRig(t, "claude")
	r.ensure(t)
	for _, text := range []string{"two", "three"} { // both older images are there, as no pass came between the two loads
		r.touch(t)
		r.sums(t)
		r.set(func() { r.text = text })
		r.ensure(t)
	}
	one, three := strings.TrimPrefix(cfgOf("one"), "sha256:"), strings.TrimPrefix(cfgOf("three"), "sha256:")
	pass := func(when string, keeps bool) {
		t.Helper()
		r.set(func() { r.left = map[string]string{"claude": one} })
		r.podman()
		r.ensure(t)
		_, left := r.left["claude"]
		if _, older := r.stores["claude"][one]; left != keeps || older != keeps || r.stores["claude"][three] == nil {
			t.Errorf("%s: claude's podman keeps the container %v and the older image %v, want %v; images %q; calls %q", when, left, older, keeps, r.stores["claude"], r.podman())
		}
	}
	app := filepath.Dir(filepath.Join(r.t.cfg.Cgroup, task.CgroupDir(r.agents["claude"], ids.New(ids.Task))))
	populate(t, app, "populated 1")
	pass("while a task runs", true)
	populate(t, app, "populated 0")
	must(t, attach.Begin(r.db, "claude", "ses_new", time.Now()))
	pass("while a session is about to start", true)
	must(t, attach.End(r.db, "claude", "ses_new", nil))
	rename := func(from, to string) {
		_, err := r.db.Exec(`ALTER TABLE ` + from + ` RENAME TO ` + to)
		must(t, err)
	}
	rename("task_leftover", "away")
	pass("while rootd can't read whether one is", true)
	rename("away", "task_leftover")
	r.set(func() {
		r.refuse = func(a Account, args []string) error {
			if a.Name == "claude" && args[0] == "rmi" {
				return errors.New("disk quota exceeded")
			}
			return nil
		}
	})
	pass("while the disk is still full", true)
	if rep := r.begin("claude"); rep["ok"] != true {
		t.Errorf("a start then: %v", rep)
	}
	r.set(func() { r.refuse = nil })
	pass("with room again", false)
	if len(r.stores["claude"]) != 1 {
		t.Errorf("claude's podman keeps an older image: %q", r.stores["claude"])
	}
}

// The daily check finds agents' tasks on the image. podman's word that the image is there can fail to come: out of time on a
// busy box, or killed in a full share of memory. A forced removal would then take the live task's container with the image,
// so only an agent with nothing running gets one.
func TestTaskImageCheckLive(t *testing.T) {
	r := newImageRig(t, "claude")
	r.ensure(t)
	r.podman()
	cg := filepath.Join(r.t.cfg.Cgroup, task.CgroupDir(r.agents["claude"], ids.New(ids.Task)))
	id := strings.TrimPrefix(cfgOf("one"), "sha256:")
	for _, c := range []struct {
		events, rmi string
		loads       bool
	}{{"populated 1", "rmi -i " + id, false}, {"populated 0", "rmi -f -i " + id, true}} {
		populate(t, filepath.Dir(cg), c.events)
		slow := true
		r.set(func() {
			r.refuse = func(_ Account, args []string) error {
				switch {
				case args[0] == "image" && slow:
					slow = false
					return errors.New("Result: timeout")
				case args[0] == "rmi" && c.events == "populated 1" && args[1] != "-f":
					return errors.New("image is in use by a container")
				}
				return nil
			}
		})
		r.ensure(t)
		got := r.podman()
		if len(got) < 2 || got[1] != "claude: "+c.rmi {
			t.Errorf("%s: podman calls %q, want %q after the first", c.events, got, c.rmi)
		}
		if loaded := slices.ContainsFunc(got, func(s string) bool { return strings.Contains(s, ": load ") }); loaded != c.loads {
			t.Errorf("%s: loaded again %v, want %v", c.events, loaded, c.loads)
		}
		if want := map[string][]string{id: {nameOf("one")}}; !reflect.DeepEqual(r.stores["claude"], want) {
			t.Errorf("%s: claude's podman has %q, want %q", c.events, r.stores["claude"], want)
		}
		if rep := r.begin("claude"); rep["ok"] != true {
			t.Errorf("%s: a start after the check: %v", c.events, rep)
		}
	}
}

// A load runs in the agent's user manager, so within its share of memory and beside its live tasks (#218): MemoryHigh=
// bounds the page cache of the gigabytes it reads and writes. podman's copies of the archive go to a dir of their own in
// the agent's store, which goes with the load, however that ends.
func TestUserPodman(t *testing.T) {
	bin := t.TempDir()
	out := filepath.Join(bin, "argv")
	must(t, os.WriteFile(filepath.Join(bin, "systemd-run"), []byte("#!/bin/sh\necho \"$*\" >'"+out+"'\n"), 0o755))
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	const props = "--user -M ag-a1@ --pipe --wait --quiet --collect -p RuntimeMaxSec=60 -p MemoryHigh=256M "
	for args, want := range map[string]string{
		"ps -q": props + "--setenv=TMPDIR=/s/a1 ",
		"load -q -i /i.tar": props + "-p ExecStartPre=/usr/bin/rm -rf /s/a1/load -p ExecStartPre=/usr/bin/mkdir /s/a1/load " +
			"-p ExecStopPost=/usr/bin/rm -rf /s/a1/load --setenv=TMPDIR=/s/a1/load ",
	} {
		must(t, userPodman(time.Minute, Account{Name: "a1", Storage: "/s/a1"}, strings.Fields(args)...))
		got, err := os.ReadFile(out)
		must(t, err)
		if want += task.Podman + " " + args + "\n"; string(got) != want {
			t.Errorf("systemd-run %swant        %s", got, want)
		}
	}
}

// #757's gate: one byte appended to the recorded archive refuses the load for a new agent, IMAGE_RECORD_SHA256, before
// its podman reads it. An agent that has the image still runs, and the box builds the image again.
func TestTaskImageRecordSHA256(t *testing.T) {
	r := newImageRig(t, "claude")
	r.ensure(t)
	im, _ := r.m.recorded()
	f, err := os.OpenFile(r.m.archive(im), os.O_APPEND|os.O_WRONLY, 0)
	must(t, err)
	_, err = f.Write([]byte{0})
	must(t, err, f.Close())
	r.podman()
	r.agents["codex"] = 70002
	if rep := r.begin("codex"); rep["reason"] != "image_refused" || rep["code"] != image.RecordSha256 {
		t.Errorf("a new agent: %v", rep)
	}
	for _, c := range r.podman() {
		if strings.Contains(c, " load ") {
			t.Errorf("podman read the archive: %s", c)
		}
	}
	if rep := r.begin("claude"); rep["ok"] != true {
		t.Errorf("an agent with the image: %v", rep)
	}
	select {
	case <-r.m.recheck:
	default:
		t.Error("the refusal asks for no new build")
	}
	r.set(func() { r.text = "one, again" }) // no build gives the same bytes twice
	r.ensure(t)
	if now, err := r.m.recorded(); r.builds != 2 || err != nil || now.ID != im.ID || now.SHA256 != sumHex("one, again") {
		t.Errorf("%d builds, recorded %+v, %v", r.builds, now, err)
	}
	for _, a := range []string{"codex", "claude"} {
		if rep := r.begin(a); rep["ok"] != true || !slices.Contains(r.launch[len(r.launch)-1], cfgOf("one, again")) {
			t.Errorf("%s after the build: %v", a, rep)
		}
	}
	// an archive that is gone is built again too, at the next check
	must(t, os.Remove(r.m.archive(im)))
	r.ensure(t)
	if r.builds != 3 {
		t.Errorf("%d builds", r.builds)
	}
}

// The image a box ran serves until the release's own is built: through a failed build, and after a rollback, whose
// image the box built before but keeps no archive of.
func TestTaskImageUpgrade(t *testing.T) {
	r := newImageRig(t, "claude")
	r.ensure(t)
	old := filepath.Join(r.dir, "old")
	must(t, os.CopyFS(old, os.DirFS(r.rel)))
	r.touch(t)
	r.sums(t)
	r.boot("0.8.0")
	r.set(func() { r.text, r.fail = "two", errors.New("no route") })
	if err := r.m.ensure(context.Background()); err == nil {
		t.Fatal("a failed build passed")
	}
	if rep := r.begin("claude"); rep["ok"] != true || !slices.Contains(r.launch[0], cfgOf("one")) {
		t.Errorf("while the build fails: %v, %q", rep, r.launch)
	}
	r.set(func() { r.fail = nil })
	r.ensure(t)
	im, err := r.m.recorded()
	must(t, err)
	if es, _ := os.ReadDir(r.m.dir); len(es) != 1 || es[0].Name() != im.ID+".tar" { // 1.2 GB each
		t.Errorf("after the upgrade the image dir holds %v, want %s.tar alone", es, im.ID)
	}
	if rep := r.begin("claude"); rep["ok"] != true || !slices.Contains(r.launch[1], cfgOf("two")) {
		t.Errorf("after the upgrade: %v, %q", rep, r.launch)
	}
	r.rel = old
	r.boot("0.7.0")
	if rep := r.begin("claude"); rep["ok"] != true || !slices.Contains(r.launch[2], cfgOf("two")) {
		t.Errorf("right after the rollback: %v, %q", rep, r.launch)
	}
	r.set(func() { r.text = "one" })
	r.ensure(t)
	if im, err := r.m.recorded(); err != nil || im.Config != cfgOf("one") || im.Release != "0.7.0" || r.builds != 4 {
		t.Errorf("after the rollback: %+v, %v, %d builds", im, err, r.builds)
	}
	if rep := r.begin("claude"); rep["ok"] != true || !slices.Contains(r.launch[3], cfgOf("one")) {
		t.Errorf("after the rollback's build: %v, %q", rep, r.launch)
	}
}

// alerts are the ALERT task_image_failed records so far.
func (r *imageRig) alerts() []map[string]any {
	var out []map[string]any
	for _, m := range r.recs() {
		if m["type"] == "ALERT" {
			out = append(out, m)
		}
	}
	return out
}

// until waits for the loop to reach state.
func (r *imageRig) until(t *testing.T, state string) map[string]any {
	t.Helper()
	for range 500 {
		if st := r.m.status(); st["state"] == state {
			return st
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("the image never got %s: %v", state, r.m.status())
	return nil
}

// #757's gate: a Containerfile changed by one byte fails its check. The box writes nothing, alerts once for the release,
// whatever restarts, and says why in agentbox status. An image recorded since makes a later failure alert again.
func TestTaskImageAlert(t *testing.T) {
	r := newImageRig(t, "claude")
	r.t.alert = func(string, string) error { return nil }
	r.touch(t)
	for range 2 { // rootd's start, and a restart
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan struct{})
		go func() { r.m.run(ctx); close(done) }()
		st := r.until(t, "failed")
		if !strings.Contains(fmt.Sprint(st["error"]), image.ReleaseSha256) || st["nextTry"] == nil || st["image"] != nil {
			t.Errorf("status %v", st)
		}
		if rep := r.begin("claude"); rep["reason"] != "task_image_pending" {
			t.Errorf("a start: %v", rep)
		}
		cancel()
		<-done
		if es, err := os.ReadDir(r.dir); err != nil || len(es) != 0 || r.builds != 0 {
			t.Errorf("a refused context: %d builds, wrote %v, %v", r.builds, es, err)
		}
		r.boot("0.7.0")
	}
	if a := r.alerts(); len(a) != 1 || a[0]["reason"] != "task_image_failed" || a[0]["release"] != "0.7.0" || len(a[0]) != 3 {
		t.Errorf("alerts %v", a)
	}
	var title, msg string
	if err := r.db.QueryRow(`SELECT title, msg FROM alert_outbox`).Scan(&title, &msg); err != nil || !strings.Contains(msg, "release 0.7.0 was not built: no task starts") {
		t.Errorf("the phone's alert %q %q, %v", title, msg, err)
	}
	r.sums(t)
	r.ensure(t)
	r.m.alert(errors.New("x"), time.Minute)
	if a := r.alerts(); len(a) != 2 {
		t.Errorf("a failure after a good build: %d alerts, want 2", len(a))
	}
	r.boot("0.8.0")
	r.m.alert(errors.New("x"), time.Minute)
	r.m.alert(errors.New("x"), time.Minute)
	if a := r.alerts(); len(a) != 3 || a[2]["release"] != "0.8.0" {
		t.Errorf("another release's failure: alerts %v", a)
	}
	// auditd down: the record waits in the outbox
	r.boot("0.9.0")
	r.rig.mu.Lock()
	r.auditUp = false
	r.rig.mu.Unlock()
	r.m.alert(errors.New("x"), time.Minute)
	r.rig.mu.Lock()
	r.auditUp = true
	r.rig.mu.Unlock()
	r.t.drainAudit()
	if a := r.alerts(); len(a) != 4 || a[3]["release"] != "0.9.0" {
		t.Errorf("after auditd came back: alerts %v", a)
	}
}

// A failed build is tried again after 5 minutes, and each time after twice as long, at most a day.
func TestImageBackoff(t *testing.T) {
	want := []time.Duration{5 * time.Minute, 10 * time.Minute, 20 * time.Minute, 40 * time.Minute, 80 * time.Minute, 160 * time.Minute, 320 * time.Minute, 640 * time.Minute, 1280 * time.Minute, 24 * time.Hour, 24 * time.Hour}
	for i, w := range want {
		if d := imageBackoff(i + 1); d != w {
			t.Errorf("after failure %d: %v, want %v", i+1, d, w)
		}
	}
	if d := imageBackoff(1000); d != 24*time.Hour {
		t.Errorf("after 1000 failures: %v", d)
	}
}

// A build waits for a boot's network before its first fetch, and starts none without its room in the shared stores. What
// an earlier attempt left there never keeps the next one out: a cut build's store goes first, and the inputs count.
func TestTaskImageRoom(t *testing.T) {
	saved := TaskImageDir
	t.Cleanup(func() { TaskImageDir = saved })
	TaskImageDir = filepath.Join(t.TempDir(), "task")
	work := filepath.Join(TaskImageDir, "task-1")
	var calls []string
	s := &server{cfg: Config{Systemctl: func(args ...string) ([]byte, error) { calls = append(calls, strings.Join(args, " ")); return nil, nil }}}
	s.qparent = func() (uint64, uint64, error) {
		if _, err := os.Lstat(filepath.Join(work, "build")); err == nil {
			t.Error("the shared stores' use is read before a cut build's store is gone")
		}
		return 9 << 30, 20 << 30, nil
	}
	s.fenced.Store(true) // Make ends at its first Hold
	attempt := func() error {
		_, err := s.buildTaskImage(context.Background(), "", &build.Context{ID: "task-1"})
		return err
	}
	if err := attempt(); err == nil || !strings.Contains(err.Error(), "a build needs 12884901888 more") || !slices.Equal(calls, []string{"start network-online.target"}) {
		t.Errorf("%v, systemctl calls %q", err, calls)
	}
	// 1 GiB of inputs, and what a restart left of a build
	in := filepath.Join(work, "in", "archives")
	must(t, os.MkdirAll(in, 0o755), os.WriteFile(filepath.Join(in, "a"), nil, 0o644), os.Truncate(filepath.Join(in, "a"), 1<<30),
		os.MkdirAll(filepath.Join(work, "build", "store"), 0o755))
	if err := attempt(); !errors.Is(err, errHeld) {
		t.Errorf("a retry with room for the rest: %v", err)
	}
	must(t, os.Truncate(filepath.Join(in, "a"), 1<<30-1))
	if err := attempt(); err == nil || !strings.Contains(err.Error(), "a build needs 11811160065 more") {
		t.Errorf("a retry one byte short: %v", err)
	}
}

// The quota fence: a build or a load it stops is no failure, and a start meanwhile is BUSY, as the fence's own refusal. A
// build that a shutdown stops is no failure either.
func TestTaskImageHeld(t *testing.T) {
	r := newImageRig(t, "claude")
	r.t.alert = func(string, string) error { return nil }
	r.set(func() { r.fail = fmt.Errorf("the base: %w", errHeld) })
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { r.m.run(ctx); close(done) }()
	if st := r.until(t, "held"); st["nextTry"] == nil {
		t.Errorf("status %v", st)
	}
	cancel()
	<-done
	if a := r.alerts(); len(a) != 0 {
		t.Errorf("alerts %v", a)
	}
	r.set(func() { r.fail = nil })
	r.ensure(t)
	r.boot("0.7.0")
	r.t.fenced = func() bool { return true }
	r.podman()
	if rep := r.begin("claude"); rep["reason"] != "quota_fence" || len(r.podman()) != 0 {
		t.Errorf("a start under the fence: %v", rep)
	}
	// an image that the fence keeps out of an agent's podman is tried again soon too, not a day later
	passes, release := 0, r.m.release
	r.m.release = func() (string, error) { passes++; return release() }
	ctx, cancel = context.WithCancel(context.Background())
	done = make(chan struct{})
	go func() { r.m.run(ctx); close(done) }()
	st := r.until(t, "held")
	next, err := time.Parse(time.RFC3339, fmt.Sprint(st["nextTry"]))
	if must(t, err); time.Until(next) > imageRetry || fmt.Sprint(st["agents"]) != "[]" {
		t.Errorf("a load under the fence: %v", st)
	}
	cancel()
	if <-done; passes != 1 {
		t.Errorf("%d passes: the loop's end begins another one", passes)
	}
	r.t.fenced = func() bool { return false }
	if r.ensure(t); fmt.Sprint(r.m.status()["agents"]) != "[claude]" {
		t.Errorf("once the fence is down: %v", r.m.status())
	}
	r.t.fenced = func() bool { return true }
	// a unit the fence froze until its time ended fails the build with an error of its own
	r.touch(t)
	r.sums(t)
	r.set(func() { r.fail = errors.New("timeout") })
	ctx, cancel = context.WithCancel(context.Background())
	done = make(chan struct{})
	go func() { r.m.run(ctx); close(done) }()
	r.until(t, "held")
	cancel()
	<-done
	if a := r.alerts(); len(a) != 0 {
		t.Errorf("alerts %v", a)
	}
	// nor is one that the box's shutdown stopped: the loop ends there, with no alert
	r.t.fenced, r.t.cfg.GoingDown = nil, func() bool { return true }
	ctx, cancel = context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	r.m.run(ctx)
	if a := r.alerts(); ctx.Err() != nil || len(a) != 0 {
		t.Errorf("a build that the shutdown stopped: %v, alerts %v", ctx.Err(), a)
	}
}

// #217: a build reads the files of one release, though an upgrade moves current while it runs.
func TestTaskImageOneRelease(t *testing.T) {
	r := newImageRig(t)
	rel, err := filepath.EvalSymlinks(r.rel)
	must(t, err)
	link := filepath.Join(r.dir, "current")
	must(t, os.Symlink(r.rel, link))
	r.m.release = func() (string, error) { return releaseNow(link) }
	builds, got := r.m.build, ""
	r.m.build = func(ctx context.Context, from string, c *build.Context) (build.Image, error) {
		// install.sh: ln -sfn releases/NEXT .current.new && mv -T .current.new current
		must(t, os.Symlink(t.TempDir(), link+".new"), os.Rename(link+".new", link))
		got, err = filepath.EvalSymlinks(from)
		must(t, err)
		return builds(ctx, from, c)
	}
	must(t, r.m.ensure(context.Background()))
	if got != rel {
		t.Errorf("the build reads %s, and its checked files are %s's", got, rel)
	}
	if _, err := releaseNow(filepath.Join(r.dir, "none")); err == nil {
		t.Error("no release: no error")
	}
}

// The status names the image, its release and the agents whose podman has it.
func TestTaskImageStatus(t *testing.T) {
	r := newImageRig(t, "claude", "codex")
	if st := r.m.status(); len(st) != 1 || st["state"] != "checking" {
		t.Errorf("at the start: %v", st)
	}
	r.ensure(t)
	r.m.set("ready", "", time.Hour)
	r.agents["new"] = 70003
	st := r.m.status()
	if st["state"] != "ready" || st["image"] != cfgOf("one") || st["release"] != "0.7.0" || fmt.Sprint(st["agents"]) != "[claude codex]" || st["error"] != nil ||
		st["builtAt"] != time.UnixMilli(1_800_000_000_000).UTC().Format(time.RFC3339) {
		t.Errorf("with the image: %v", st)
	}
	// a failure's error holds words of podman or a server: none of its control bytes reach the admin's terminal
	r.m.set("failed", "x\x1b[2J\n"+strings.Repeat("y", 2000), time.Hour)
	if e := fmt.Sprint(r.m.status()["error"]); !strings.HasPrefix(e, `x\x1b[2J\ny`) || len(e) != 1024 {
		t.Errorf("a failure's error: %q", e)
	}
}

// #757, #173: the build's base is the release's own FROM ref. A box whose bases.list predates it pulls it and lists it,
// next to the ref of the release before; a full list keeps its 16, and the build has its base all the same.
func TestReleaseBase(t *testing.T) {
	b := newBaseRig(t)
	if task.Base != mustRef(t, task.Base).String() {
		t.Fatalf("task.Base %q is not in the list's own form", task.Base)
	}
	own := mustRef(t, task.Base)
	other := b.serve(t, image.Config{}, baseLayer("etc/old"))
	must(t, writeBases(b.list, []image.Ref{other}))
	b.fail[task.Base] = errors.New("registry-1.docker.io: no route")
	if _, _, err := b.s.releaseBase(context.Background()); err == nil || strings.Contains(b.listed(), task.Base) {
		t.Errorf("a pull that failed: %v, listed %q", err, b.listed())
	}
	// no layout has the real base's digest, so its pulled archive is a file of the test's own
	delete(b.fail, task.Base)
	arch := filepath.Join(b.dir, own.Hex()+".tar")
	must(t, os.WriteFile(arch, image.Build([][]byte{baseLayer("etc/hostname")}, image.Config{Architecture: runtime.GOARCH, OS: "linux"}, "x"), 0o600))
	cfg, err := image.ArchiveCheck(arch)
	must(t, err, os.WriteFile(filepath.Join(b.dir, own.Hex()+".config"), []byte(cfg+"\n"), 0o600))
	if b.s.baseReady(own) != cfg {
		t.Fatalf("the fake base is not ready: %q", b.s.baseReady(own))
	}
	n := len(b.units)
	got, digest, err := b.s.releaseBase(context.Background())
	if err != nil || got != arch || digest != cfg || len(b.units) != n {
		t.Errorf("a base that is there: %s, %s, %v, %d pulls", got, digest, err, len(b.units)-n)
	}
	if l := b.listed(); !strings.Contains(l, task.Base+"\n") || !strings.Contains(l, other.String()+"\n") {
		t.Errorf("listed %q", l)
	}
	var full []image.Ref
	for i := range maxBases {
		full = append(full, mustRef(t, fmt.Sprintf("r.example/a%02d@sha256:%s", i, strings.Repeat("a", 64))))
	}
	must(t, writeBases(b.list, full))
	before := b.listed()
	if _, digest, err := b.s.releaseBase(context.Background()); err != nil || digest != cfg || b.listed() != before {
		t.Errorf("with a full list: %s, %v, listed %q", digest, err, b.listed())
	}
}
