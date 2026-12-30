package rootd

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"os/user"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"agentbox/internal/ids"
	"agentbox/internal/image"
	"agentbox/internal/image/build"
	"agentbox/internal/ops"
	"agentbox/internal/rootd/gens"
	"agentbox/internal/rootd/osplan"
	"agentbox/internal/rootd/rmtree/rmtreetest"
)

// benchBox stands in for what a box's workbenches need (#758): the image rig's release and podmans, with a task image
// whose archive is a real one; the image's apt snapshot, which u's units fetch and the release's pins name; and builds
// that add a closure's packages to their base's archive, with no unit.
type benchBox struct {
	*imageRig
	u     *osUnits
	srcs  []osplan.Source
	files map[string]map[string][]byte // each image's, by its config digest

	units  []build.Unit                  // the builds that ran
	during func(build.Unit) error        // runs in a build before it writes, and its error is the build's
	edit   func(files map[string][]byte) // changes what a build writes
	free   uint64                        // an agent's room
}

const benchSnap = "20261201T000000Z" // image/task/ubuntu.sources'

func withBench(t *testing.T, s *server, u *osUnits, names ...string) *benchBox {
	t.Helper()
	r := &benchBox{imageRig: imageRigOn(t, &rig{t: s.tasks, db: s.db}, names...), u: u, files: map[string]map[string][]byte{}, free: 1 << 40}
	c, err := build.ReadContext(r.rel)
	must(t, err)
	r.srcs, _, err = c.Sources("")
	must(t, err)
	s.bench.dir, s.bench.build, s.bench.room = filepath.Join(r.dir, "lists"), r.make, func(int) (uint64, error) { return r.free, nil }
	u.snap = func(etc string) []osplan.Source {
		if strings.HasPrefix(etc, s.bench.dir+"/") {
			return r.srcs
		}
		return nil
	}
	r.pin(t)
	r.next(t, planBase)
	for _, n := range names {
		must(t, os.MkdirAll(filepath.Join(r.m.benches, n), 0o700)) // accounts.EnsureStore makes it a subvolume
	}
	return r
}

// pin makes the release's pins name the lists that u has now.
func (r *benchBox) pin(t *testing.T) {
	t.Helper()
	d := t.TempDir()
	r.u.lists(d, r.srcs)
	var b strings.Builder
	for _, s := range r.srcs {
		rel, err := os.ReadFile(filepath.Join(d, osplan.ListName(s, "InRelease")))
		must(t, err)
		fmt.Fprintf(&b, "%x  %s\n", sha256.Sum256(rel), s.Dist())
	}
	must(t, os.WriteFile(filepath.Join(r.rel, build.Dir, "InRelease.sha256"), []byte(b.String()), 0o644))
	r.sums(t)
}

// next makes the task image that the box builds next one with dpkg status status.
func (r *benchBox) next(t *testing.T, status string) {
	t.Helper()
	src, err := os.ReadFile(filepath.Join(r.rel, build.Dir, "ubuntu.sources"))
	must(t, err)
	p := filepath.Join(t.TempDir(), "task.tar")
	must(t, r.archiveOf(p, map[string][]byte{benchStatus: []byte(status), benchSources: src, "usr/local/bin/claude": []byte("the CLI")}))
	b, err := os.ReadFile(p)
	must(t, err)
	r.set(func() { r.text = string(b) })
}

// upgrade has the box build and load the task image of another release, one with dpkg status status.
func (r *benchBox) upgrade(t *testing.T, status string) {
	t.Helper()
	r.next(t, status)
	r.touch(t)
	r.sums(t)
	r.ensure(t)
}

// archiveOf writes an image of files at p, in the one layer a build writes.
func (r *benchBox) archiveOf(p string, files map[string][]byte) error {
	if err := os.WriteFile(p, image.Build([][]byte{image.Tar(files)}, image.Config{Architecture: "arm64", OS: "linux"}, "x"), 0o600); err != nil {
		return err
	}
	r.set(func() { r.files[cfgIn(p)] = files })
	return nil
}

// make is the build unit: it writes the base's files with the closure's packages in the dpkg status, and each .deb.
func (r *benchBox) make(_ context.Context, u build.Unit) error {
	r.mu.Lock()
	r.units = append(r.units, u)
	files, during, edit := maps.Clone(r.files[u.Config]), r.during, r.edit
	r.mu.Unlock()
	if during != nil {
		if err := during(u); err != nil {
			return err
		}
	}
	raw, err := os.ReadFile(filepath.Join(u.Inputs, "closure.json"))
	if err != nil {
		return err
	}
	b, err := osplan.ParseWorkbench(raw)
	if err != nil {
		return err
	}
	inst, err := gens.Installed(files[benchStatus])
	if err != nil {
		return err
	}
	end, err := gens.EndState(inst, b.Actions(), u.Arch)
	if err != nil {
		return err
	}
	var st strings.Builder
	for _, l := range end { // <package>:<arch>=<version>
		name, rest, _ := strings.Cut(l, ":")
		arch, ver, _ := strings.Cut(rest, "=")
		fmt.Fprintf(&st, "Package: %s\nStatus: install ok installed\nArchitecture: %s\nVersion: %s\n\n", name, arch, ver)
	}
	files[benchStatus] = []byte(st.String())
	for _, d := range b.Debs {
		if files["usr/share/"+d.File], err = os.ReadFile(filepath.Join(u.Debs, d.File)); err != nil {
			return err
		}
	}
	if edit != nil {
		edit(files)
	}
	return r.archiveOf(filepath.Join(u.Work, "image.tar"), files)
}

func (r *benchBox) builds() []build.Unit {
	r.mu.Lock()
	defer r.mu.Unlock()
	return slices.Clone(r.units)
}

// open gives the box what a first ask finds missing: the task image and its snapshot's lists.
func (r *benchBox) open(t *testing.T, s *server) {
	t.Helper()
	r.ensure(t)
	c, err := build.ReadContext(r.rel)
	must(t, err, s.putBenchLists(c, benchSnap, []byte(planBase)))
}

// benchRig is the planner's rig on a box with workbenches, for its agents claude and codex.
type benchRig struct {
	*osRig
	box    *benchBox
	starts *rig // what a start of a task called
	ctl    []string
}

func newBenchRig(t *testing.T) *benchRig {
	t.Helper()
	r := &benchRig{osRig: newOSRig(t), starts: newRig(t)}
	r.starts.t.cfg.Now = time.Now
	r.s.tasks.cfg, r.s.tasks.audit = r.starts.t.cfg, r.starts.t.audit
	r.box = withBench(t, r.s, r.osUnits, "claude", "codex")
	r.s.cfg.Systemctl = func(args ...string) ([]byte, error) {
		r.box.set(func() { r.ctl = append(r.ctl, strings.Join(args, " ")) })
		return []byte("ActiveState=inactive\n"), nil
	}
	return r
}

// want is agent's ask for pkgs in a task of its own, and returns the ask's id.
func (r *benchRig) want(t *testing.T, agent string, pkgs ...string) string {
	t.Helper()
	d := denial(r.ask(r.taskFor(t, agent, 5), agent, benchOp, pkgs...))
	if d.Code != "NEEDS_SIGNATURE" {
		t.Fatalf("%s's %s %q: %s", agent, benchOp, pkgs, d.JSON())
	}
	return d.ID
}

// runs is the image that a new task of agent's runs.
func (r *benchRig) runs(t *testing.T, agent string) string {
	t.Helper()
	r.starts.launch = nil
	if rep := r.box.begin(agent); rep["ok"] != true || len(r.starts.launch) != 1 {
		t.Fatalf("a task of %s: %v, launches %q", agent, rep, r.starts.launch)
	}
	argv := r.starts.launch[0]
	return argv[len(argv)-3] // <image> /usr/local/bin/agentbox taskrun
}

// has is each image that agent's podman holds.
func (r *benchRig) has(agent string) (out []string) {
	r.box.set(func() {
		for id := range r.box.stores[agent] {
			out = append(out, "sha256:"+id)
		}
	})
	slices.Sort(out)
	return out
}

// left is what is in agent's workbench dir, and its rows' config digests.
func (r *benchRig) left(t *testing.T, agent string) (files, rows []string) {
	t.Helper()
	es, err := os.ReadDir(filepath.Join(r.box.m.benches, agent))
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		t.Fatal(err)
	}
	for _, e := range es {
		files = append(files, e.Name())
	}
	a, _ := r.box.agents.Lookup(agent)
	q, err := r.s.db.Query(`SELECT config_digest FROM workbench_images WHERE agent_n=? ORDER BY created_at`, benchN(a))
	must(t, err)
	defer q.Close()
	for q.Next() {
		var c string
		must(t, q.Scan(&c))
		rows = append(rows, c)
	}
	return files, rows
}

func tarOf(cfg string) string { return strings.TrimPrefix(cfg, "sha256:") + ".tar" }

// built is the image that row id's RESULT names, once it executed.
func (r *benchRig) built(t *testing.T, id string) string {
	t.Helper()
	if rep := r.approve(t, id); rep["state"] != "executed" {
		t.Fatalf("the approved %s: %v", id, rep)
	}
	out, _ := r.body("RESULT", id)["outputs"].(map[string]any)
	return "sha256:" + str(out, "image")
}

// fetched waits for the fetch of the lists that runs.
func (r *benchRig) fetched() {
	for {
		r.s.bench.mu.Lock()
		busy := r.s.bench.fetching
		r.s.bench.mu.Unlock()
		if !busy {
			return
		}
		time.Sleep(time.Millisecond)
	}
}

// TestWorkbenchArgs: an ask names 1 to 64 packages, sorted, each once and by its plain name; rootd refuses any other at
// its pointer before it reads the agent's image or runs a unit. An admin's plan has the same grammar.
func TestWorkbenchArgs(t *testing.T) {
	r := newBenchRig(t)
	r.box.open(t, r.s)
	names := func(n int) string {
		var l []string
		for i := range n {
			l = append(l, fmt.Sprintf(`"p%02d"`, i))
		}
		return `{"packages":[` + strings.Join(l, ",") + `]}`
	}
	ask := func(args string) ops.Denial {
		return denial(r.s.taskOp(runOp(r.s, request{Op: "task.op", Name: benchOp, Task: r.taskFor(t, "claude", 5), Agent: "claude", Args: json.RawMessage(args)})))
	}
	for _, c := range []struct{ args, at string }{
		{`{}`, "/packages"}, {`{"packages":[]}`, "/packages"}, {names(65), "/packages"}, {`{"packages":"hello"}`, "/packages"},
		{`{"packages":["hello=2.10-6"]}`, "/packages"}, {`{"packages":["hello:arm64"]}`, "/packages"}, {`{"packages":["../hello"]}`, "/packages"},
		{`{"packages":["-o"]}`, "/packages"}, {`{"packages":["jq","hello"]}`, "/packages"}, {`{"packages":["jq","jq"]}`, "/packages"},
		{`{"packages":["jq"],"agent":"codex"}`, "/agent"},
	} {
		if d := ask(c.args); d.Code != "INVALID_ARGS" || d.Subject == nil || !strings.HasPrefix(d.Subject.Pointer, c.at) {
			t.Errorf("%s: %s, want INVALID_ARGS at %s", c.args, d.JSON(), c.at)
		}
		if rep := r.s.admin(request{Op: "workbench.plan", Args: json.RawMessage(`{"agent":"claude",` + c.args[1:])}, peer{uid: uint32(os.Getuid())}); c.at == "/packages" &&
			(rep["ok"] != false || !strings.Contains(str(rep, "error"), "workbench.plan: args ")) {
			t.Errorf("workbench.plan %s: %v", c.args, rep)
		}
	}
	if len(r.s.bench.facts) != 0 || r.count(osplan.ModePlan) != 0 {
		t.Error("bad args had the image read, or a unit run")
	}
	// 64 names pass, and then the lists have none of them
	if d := ask(names(64)); d.Code != "INVALID_ARGS" || len(r.s.bench.facts) != 1 {
		t.Errorf("64 names: %s, %d images read", d.JSON(), len(r.s.bench.facts))
	}
}

// TestWorkbenchBind: P binds the packages' closure on the agent's own image and nothing of the host (#758): the entries,
// each .deb's size and hash, the image, and the snapshot that its apt source names. The ask is BUSY until the box has a
// task image, its archive is read and its lists are here, with one fetch at a time and only the pinned lists taken. It is
// INVALID_ARGS at /packages for a package the snapshot lacks, a closure that changes nothing and one that removes a
// package. No ask downloads, and a quote reads nothing at all.
func TestWorkbenchBind(t *testing.T) {
	r := newBenchRig(t)
	refused := func(agent, pkg, code, why string) ops.Denial {
		t.Helper()
		plans := r.n(t, `SELECT (SELECT count(*) FROM pending) + (SELECT count(*) FROM cas_reservations)`)
		d := denial(r.ask(r.taskFor(t, agent, 5), agent, benchOp, pkg))
		rec := r.denyOfID(d.ID)
		if d.Code != code || !strings.Contains(fmt.Sprint(rec["detail"]), why) {
			t.Errorf("%s: %s, its record %v, want %s: %s", pkg, d.JSON(), rec, code, why)
		}
		if n := r.n(t, `SELECT (SELECT count(*) FROM pending) + (SELECT count(*) FROM cas_reservations)`); n != plans {
			t.Errorf("%s: a refusal left a row or a reservation", pkg)
		}
		return d
	}
	// a quote reads no image and fetches no lists, so its price is not exact
	if q := r.quoted(t, r.taskFor(t, "claude", 5), []any{it(benchOp, map[string]any{"packages": []any{"hello"}})}); q.Items[0] != (ops.QuoteItem{Cost: "ask_cli", Reason: "signed"}) {
		t.Errorf("a quote: %+v", q.Items)
	}
	if len(r.s.bench.facts) != 0 || r.count(osplan.ModeLists) != 0 {
		t.Error("a quote read an image or fetched lists")
	}
	refused("claude", "hello", "BUSY", "has not built its first task image")
	r.box.ensure(t)
	wait := benchReadWait
	t.Cleanup(func() { benchReadWait = wait })
	benchReadWait = 10 * time.Millisecond
	r.s.bench.reading.Lock()
	refused("claude", "hello", "BUSY", "is still being read")
	r.s.bench.reading.Unlock()
	benchReadWait = wait
	hold := make(chan struct{})
	r.osUnits.mu.Lock()
	r.hold = hold
	r.osUnits.mu.Unlock()
	refused("claude", "hello", "BUSY", "are being fetched")
	refused("codex", "hello", "BUSY", "are being fetched")
	close(hold)
	r.fetched()
	if r.count(osplan.ModeLists) != 1 || r.count(osplan.ModePlan) != 0 {
		t.Fatalf("units %v, want one fetch of the lists", r.osUnits.runs)
	}

	id := r.want(t, "claude", "hello")
	var bound string
	r.s.db.QueryRow(`SELECT bound FROM pending WHERE id=?`, id).Scan(&bound)
	var b struct {
		Packages, Entries, Debs json.RawMessage
		BaseImage, Snapshot     string
	}
	keys := map[string]any{}
	must(t, json.Unmarshal([]byte(bound), &b), json.Unmarshal([]byte(bound), &keys))
	im, _ := r.box.m.recorded()
	if got := slices.Sorted(maps.Keys(keys)); !slices.Equal(got, []string{"baseImage", "closureHash", "debs", "entries", "packages", "snapshot"}) {
		t.Errorf("P binds %q", got)
	}
	if string(b.Packages) != `["hello"]` || "sha256:"+b.BaseImage != im.Config || b.Snapshot != benchSnap ||
		string(b.Entries) != `[{"arch":"arm64","key":"`+ops.UbuntuArchiveKey+`","old":"2.10-5","op":"Inst","package":"hello","suite":"ubuntu/resolute-security","version":"2.10-6"}]` ||
		string(b.Debs) != `[{"algo":"sha512","file":"hello_2.10-6_arm64.deb","hash":"`+sha5("hello6")+`","size":6}]` {
		t.Errorf("bound %s", bound)
	}
	if _, err := osplan.ParseWorkbench([]byte(bound)); err != nil {
		t.Errorf("what P binds: %v", err)
	}
	if r.n(t, `SELECT bytes FROM cas_reservations WHERE holder=?`, id) != 6 {
		t.Error("the closure's 6 bytes are not reserved for its row")
	}
	if r.count(osplan.ModeDebs) != 0 || len(r.box.builds()) != 0 || strings.Contains(r.chain(), `"INTENT"`) || r.count(osplan.ModePlan) != 1 {
		t.Errorf("an ask downloaded or built: units %v", r.osUnits.runs)
	}
	// the agent's open ask holds its one slot in the store
	if d := refused("claude", "jq", "ADMISSION_REJECTED", ""); d.What != "own_cas_pending" {
		t.Errorf("a second ask: %s", d.JSON())
	}

	at := func(d ops.Denial) {
		t.Helper()
		if d.Subject == nil || d.Subject.Pointer != "/packages" {
			t.Errorf("%s, want /packages", d.JSON())
		}
	}
	at(refused("codex", "nosuch", "INVALID_ARGS", "nosuch: the apt lists have no such package"))
	r.plans["jq"] = [2]string{"", ""}
	at(refused("codex", "jq", "INVALID_ARGS", "nothing to install"))
	r.plans["curl"] = [2]string{"Remv jq [1.6]\nInst curl [7.0] (8.0 x [arm64])\n", fmt.Sprintf("'http://m/c' curl_8.0_arm64.deb 5 SHA512:%s\n", sha5("curl8"))}
	at(refused("codex", "curl", "INVALID_ARGS", "it would remove jq"))
	os.WriteFile(r.s.cfg.Budgets, []byte("os.plan_max_bytes = 8\n"), 0o644)
	if d := refused("codex", "big", "ADMISSION_REJECTED", ""); d.What != "closure_too_large" || d.Limit == nil || *d.Limit != 8 {
		t.Errorf("a closure of 10 bytes: %s", d.JSON())
	}
	os.Remove(r.s.cfg.Budgets)
	// an OS change holds the box
	plans := r.count(osplan.ModePlan)
	osb := r.s.osb
	r.s.osb = &osBox{pending: func() (*gens.Pending, error) { return &gens.Pending{Gen: "gen-4", Entry: "agentbox-gen-4-k"}, nil }}
	refused("codex", "hello", "BUSY", "the trial of agentbox-gen-4-k is pending")
	r.s.osb = osb
	// lists that are not the pinned ones are never kept, and the next fetch waits
	r.pkgs["ubuntu/resolute"] += pkgStanza("tree", "2.3", "tree23")
	must(t, os.RemoveAll(r.s.bench.dir))
	r.s.bench.tried = time.Time{}
	refused("codex", "tree", "BUSY", "are being fetched")
	r.fetched()
	stale := refused("codex", "tree", "BUSY", "s: ubuntu/resolute: the InRelease has SHA-256 ")
	if why := fmt.Sprint(r.denyOfID(stale.ID)["detail"]); !regexp.MustCompile(` are not here, and the next try is in (5m0|4m5\d)s: `).MatchString(why) {
		t.Errorf("lists that are not the pinned ones: %s", why)
	}
	if es, _ := os.ReadDir(r.s.bench.dir); len(es) != 0 || r.count(osplan.ModeLists) != 2 || r.count(osplan.ModePlan) != plans {
		t.Errorf("the lists dir has %v after %v units", es, r.osUnits.runs)
	}
	// a release whose image is not built yet has no pins for the older one's snapshot
	src := filepath.Join(r.box.rel, build.Dir, "ubuntu.sources")
	f, err := os.ReadFile(src)
	must(t, err, os.WriteFile(src, append(f, "# later\n"...), 0o644))
	r.box.sums(t)
	refused("codex", "hello", "BUSY", "agent codex's image is an earlier release's")
}

// TestWorkbenchReads: an ask is planned only from what the box recorded and the release pins (#758). A base whose archive
// isn't the recorded one is EFFECT_FAILED, with no unit run, and the box builds that image again; the next ask reads the
// archive anew. Lists that another release left, or that this release doesn't pin, are fetched again. A fetch takes the
// lists of other snapshots away, but for those that an open row binds.
func TestWorkbenchReads(t *testing.T) {
	r := newBenchRig(t)
	r.box.open(t, r.s)
	ask := func(pkg string) ops.Denial {
		return denial(r.ask(r.taskFor(t, "claude", 5), "claude", benchOp, pkg))
	}
	im, _ := r.box.m.recorded()
	tar := r.box.m.archive(im)
	good, err := os.ReadFile(tar)
	must(t, err, os.WriteFile(tar, append(slices.Clone(good), 0), 0o600))
	d := ask("hello")
	if why := fmt.Sprint(r.denyOfID(d.ID)["detail"]); d.Code != "EFFECT_FAILED" || !strings.Contains(why, "its record in rootd.db says") || r.count(osplan.ModePlan) != 0 || len(r.box.m.recheck) != 1 {
		t.Errorf("a broken archive: %s, %s; %d plans, %d rebuilds", d.JSON(), why, r.count(osplan.ModePlan), len(r.box.m.recheck))
	}
	must(t, os.WriteFile(tar, good, 0o600))

	// an open row binds the lists of may's snapshot, and none april's
	may, april := filepath.Join(r.s.bench.dir, "20260501T000000Z"), filepath.Join(r.s.bench.dir, "20260401T000000Z")
	must(t, os.Mkdir(may, 0o700), os.Mkdir(april, 0o700))
	if _, err := r.s.db.Exec(`INSERT INTO pending(id, task, agent, op, bound, h, nonce, state, match_key, expires_at, created_at, kind)
		VALUES('pnd_may','t','codex','{}','{"snapshot":"20260501T000000Z"}','h','n','pending','',9e15,1,'ask')`); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		name string
		set  func()
	}{
		{"another release's lists", func() { r.s.cfg.Version += "1" }},
		{"lists the release doesn't pin", func() { r.pkgs["ubuntu/resolute"] += pkgStanza("tree", "2.3", "tree23"); r.box.pin(t) }}, // and tree is new
	} {
		c.set()
		r.s.bench.tried = time.Time{}
		n := r.count(osplan.ModeLists)
		if d := ask("tree"); d.Code != "BUSY" {
			t.Errorf("%s: %s", c.name, d.JSON())
		}
		if r.fetched(); r.count(osplan.ModeLists) != n+1 || r.s.bench.fetched != nil {
			t.Errorf("%s: %d fetches, %v", c.name, r.count(osplan.ModeLists)-n, r.s.bench.fetched)
		}
		if _, err := os.Stat(april); err == nil {
			t.Errorf("%s: april's stayed", c.name)
		}
		if _, err := os.Stat(may); err != nil {
			t.Errorf("%s: an open row binds may's: %v", c.name, err)
		}
	}
	r.vers["tree"] = [2]string{"2.3", "tree23"}
	r.want(t, "claude", "tree")
}

// TestWorkbenchFloor: the protected floor judges a workbench's closure as the host's (§3.3, #126): a protected package is
// FLOOR_NEVER, before any unit when the ask names it, else once the plan shows it, also for an admin's plan. The refusal
// leaves nothing, and only the record and the admin learn which package it was.
func TestWorkbenchFloor(t *testing.T) {
	r := newBenchRig(t)
	r.pkgs["ubuntu/resolute"] += pkgStanza("sudo", "1.9", "sudo") + pkgStanza("openssh-server", "10.2", "sshd") + pkgStanza("ssh", "10.2", "ssh")
	r.box.pin(t)
	r.box.open(t, r.s)
	r.plans["ssh"] = [2]string{"Inst openssh-server (10.2 x [arm64])\nInst ssh (10.2 x [arm64])\n",
		fmt.Sprintf("'http://m/d' openssh-server_10.2_arm64.deb 4 SHA512:%s\n'http://m/s' ssh_10.2_arm64.deb 3 SHA512:%s\n", sha5("sshd"), sha5("ssh"))}
	for _, c := range []struct {
		pkg, what string
		units     int
	}{{"sudo", "Inst sudo: a protected package", 0}, {"ssh", "Inst openssh-server 10.2: a protected package", 1}} {
		n := r.count(osplan.ModePlan)
		rep := r.ask(r.taskFor(t, "claude", 5), "claude", benchOp, c.pkg)
		d := denial(rep)
		if d.Code != "FLOOR_NEVER" || d.What != "protected_package" || r.count(osplan.ModePlan)-n != c.units {
			t.Errorf("%s: %s after %d plan units, want %d", c.pkg, d.JSON(), r.count(osplan.ModePlan)-n, c.units)
		}
		if out, _ := json.Marshal(rep); strings.Contains(string(out), "openssh") || strings.Contains(string(out), "detail") {
			t.Errorf("%s: the agent's denial names what the floor refused: %s", c.pkg, out)
		}
		if rec := r.denyOfID(d.ID); rec["detail"] != c.what {
			t.Errorf("%s: its record %v, want %q", c.pkg, rec, c.what)
		}
		if rep := r.plan(c.pkg); denial(rep).What != "protected_package" || rep["error"] != "FLOOR_NEVER: "+c.what {
			t.Errorf("%s: an admin's plan: %v", c.pkg, rep)
		}
	}
	if r.n(t, `SELECT (SELECT count(*) FROM pending) + (SELECT count(*) FROM cas_reservations) + (SELECT count(*) FROM cas)`) != 0 || r.count(osplan.ModeDebs) != 0 {
		t.Error("a refusal left a row, a reservation, an object or a download")
	}
}

// plan is workbench.plan of pkgs for claude, from this user.
func (r *benchRig) plan(pkgs ...string) reply {
	b, _ := json.Marshal(map[string]any{"agent": "claude", "packages": pkgs})
	return r.s.admin(request{Op: "workbench.plan", Args: b}, peer{uid: uint32(os.Getuid())})
}

// TestWorkbenchBuild: an approved ask runs once its INTENT is ACKed: the bound .debs come into the content store, one
// unit builds on the bound base from them, and the checked image goes into that agent's podman alone, where its next task
// runs it. The RESULT names it. Only the archive stays in the agent's workbench dir, readable for its podman. The next
// ask is planned on the new image, and its build keeps the packages of the one before.
func TestWorkbenchBuild(t *testing.T) {
	r := newBenchRig(t)
	r.box.open(t, r.s)
	im, _ := r.box.m.recorded()
	id := r.want(t, "claude", "hello")
	var at string
	r.box.during = func(u build.Unit) error {
		at = fmt.Sprintf("%d INTENTs, %d downloads", r.intents(id), r.count(osplan.ModeDebs))
		if b, err := os.ReadFile(filepath.Join(u.Debs, "hello_2.10-6_arm64.deb")); err != nil || string(b) != "hello6" {
			t.Errorf("the build's .deb: %q, %v", b, err)
		}
		return nil
	}
	cfg := r.built(t, id)
	units := r.box.builds()
	if at != "1 INTENTs, 1 downloads" || len(units) != 1 {
		t.Fatalf("%d builds, the first after %s", len(units), at)
	}
	work := filepath.Join(r.box.m.benches, "claude", id)
	var hash string
	r.s.db.QueryRow(`SELECT json_extract(bound, '$.closureHash') FROM pending WHERE id=?`, id).Scan(&hash)
	if u := units[0]; u.ID != id || u.Config != im.Config || u.Base != r.box.m.archive(im) || u.Closure != hash || hash == "" || !strings.HasPrefix(u.Work, work+"/") ||
		!strings.HasPrefix(u.Debs, r.s.cas.Dir) || u.Arch != "arm64" || u.Exe != "/bin/agentbox" || u.Seccomp != "/s.json" || u.Release != "" {
		t.Errorf("the build unit %+v", u)
	}
	files, rows := r.left(t, "claude")
	if !slices.Equal(files, []string{tarOf(cfg)}) || !slices.Equal(rows, []string{cfg}) {
		t.Errorf("the workbench dir has %q, the rows %q, want image %s alone", files, rows, cfg)
	}
	if fi, err := os.Stat(filepath.Join(r.box.m.benches, "claude", tarOf(cfg))); err != nil || fi.Mode().Perm() != 0o444 {
		t.Errorf("the archive: %v, %v", fi.Mode(), err)
	}
	if r.held(t, id) != 0 {
		t.Error("the ended row still holds its .debs")
	}
	if got := r.runs(t, "claude"); got != cfg {
		t.Errorf("claude's next task runs %s, want its workbench %s", got, cfg)
	}
	if got := r.runs(t, "codex"); got != im.Config || slices.Contains(r.has("codex"), cfg) {
		t.Errorf("codex's next task runs %s, and its podman has %q", got, r.has("codex"))
	}
	r.box.set(func() {
		if names := r.box.stores["claude"][strings.TrimPrefix(cfg, "sha256:")]; !slices.Equal(names, []string{benchRepo + strings.TrimPrefix(cfg, "sha256:")[:12]}) {
			t.Errorf("the image's names %q", names)
		}
	})

	// the second: on the first, whose archive stays for a rollback while its image leaves the podman
	r.box.during = nil
	if d := denial(r.ask(r.taskFor(t, "claude", 5), "claude", benchOp, "hello")); d.Code != "INVALID_ARGS" {
		t.Errorf("a package the workbench has: %s", d.JSON())
	}
	id2 := r.want(t, "claude", "jq")
	r.s.tasks.cfg.Now = func() time.Time { return time.Now().Add(-time.Hour) } // the clock went back
	var mark string
	r.box.refuse = func(_ Account, args []string) error {
		if args[0] == "rmi" { // the last one is the prune's, between the publish and the RESULT
			r.s.db.QueryRow(`SELECT coalesce(result, '') FROM pending WHERE id=?`, id2).Scan(&mark)
		}
		return nil
	}
	cfg2 := r.built(t, id2)
	r.box.refuse, r.s.tasks.cfg.Now = nil, time.Now
	if mark != `{"image":"`+strings.TrimPrefix(cfg2, "sha256:")+`"}` {
		t.Errorf("once its image is recorded the row has result %q: a crash before its RESULT would fail it", mark)
	}
	if u := r.box.builds()[1]; u.Config != cfg || filepath.Base(u.Base) != tarOf(cfg) {
		t.Errorf("the second build's base %s in %s, want %s", u.Config, u.Base, cfg)
	}
	r.box.set(func() {
		if st := string(r.box.files[cfg2][benchStatus]); !strings.Contains(st, "Package: hello\nStatus: install ok installed\nArchitecture: arm64\nVersion: 2.10-6\n") ||
			!strings.Contains(st, "Package: jq\nStatus: install ok installed\nArchitecture: arm64\nVersion: 1.7\n") {
			t.Errorf("the second image has\n%s", st)
		}
	})
	files, rows = r.left(t, "claude")
	want := []string{tarOf(cfg), tarOf(cfg2)}
	slices.Sort(want)
	if !slices.Equal(files, want) || !slices.Equal(rows, []string{cfg, cfg2}) || r.runs(t, "claude") != cfg2 {
		t.Errorf("after the second build: files %q, rows %q, a task runs %s", files, rows, r.runs(t, "claude"))
	}
	if has := r.has("claude"); slices.Contains(has, cfg) || !slices.Contains(has, cfg2) || !slices.Contains(has, im.Config) {
		t.Errorf("claude's podman has %q", has)
	}
	// and with a third, only the one before it stays
	r.plans["big"] = [2]string{"Inst big (1.0 x [arm64])\n", fmt.Sprintf("'http://m/b' big_1.0_arm64.deb 10 SHA512:%s\n", sha5("0123456789"))}
	cfg3 := r.built(t, r.want(t, "claude", "big"))
	files, rows = r.left(t, "claude")
	want = []string{tarOf(cfg2), tarOf(cfg3)}
	slices.Sort(want)
	if !slices.Equal(files, want) || !slices.Equal(rows, []string{cfg2, cfg3}) {
		t.Errorf("after the third build: files %q, rows %q", files, rows)
	}
}

// TestWorkbenchRecheck: an approved row's re-check, with the workbench's lock held (#758): BUSY while the quota fence is
// up, an OS change runs or the agent's disk limit has no room for the build, STALE{stale_base} once the agent has another
// image, and EFFECT_FAILED for another agent under the same name, or if the room can't be read. None sends an INTENT,
// downloads or builds.
func TestWorkbenchRecheck(t *testing.T) {
	r := newBenchRig(t)
	r.box.open(t, r.s)
	im, _ := r.box.m.recorded()
	fi, err := os.Stat(r.box.m.archive(im))
	must(t, err)
	need := uint64(8*fi.Size() + 12*6)
	osb, room := r.s.osb, r.s.bench.room
	for _, c := range []struct {
		name          string
		set, undo     func()
		state, reason string
	}{
		{"the quota fence", func() { r.s.fenced.Store(true) }, func() { r.s.fenced.Store(false) }, "refused", "BUSY"},
		{"an OS change", func() {
			r.s.osb = &osBox{pending: func() (*gens.Pending, error) { return &gens.Pending{Entry: "agentbox-gen-4-k"}, nil }}
		}, func() { r.s.osb = osb }, "refused", "BUSY"},
		{"a byte too little room", func() { r.box.free = need - 1 }, func() {}, "refused", "BUSY"},
		{"no word of the room", func() {
			r.s.bench.room = func(int) (uint64, error) { return 0, errors.New("btrfs qgroup show: exit status 1") }
		}, func() { r.s.bench.room = room }, "refused", "EFFECT_FAILED"},
		{"another agent of the name", func() { r.box.agents["claude"] = 70009 }, func() { r.box.agents["claude"] = 70001 }, "refused", "EFFECT_FAILED"},
		{"a new task image", func() { r.box.upgrade(t, planBase+"\n") }, func() {}, "refused", "STALE:stale_base"},
		{"just enough room", func() { r.box.free = need }, func() {}, "executed", ""},
	} {
		id := r.want(t, "claude", "hello")
		c.set()
		r.approve(t, id)
		c.undo()
		st, reason := r.gitRig.state(id)
		if st != c.state || reason != c.reason {
			t.Errorf("%s: %s %s, want %s %s", c.name, st, reason, c.state, c.reason)
		}
		if n := r.count(osplan.ModeDebs) + len(r.box.builds()) + r.intents(id); st == "refused" && n != 0 {
			t.Errorf("%s: a refused row sent an INTENT, downloaded or built", c.name)
		}
	}
}

// TestWorkbenchFence: a quota fence that comes up after a build's INTENT holds the build and fails nothing (#758): no unit
// starts behind it, and the agent's podman takes the image once it is down.
func TestWorkbenchFence(t *testing.T) {
	r := newBenchRig(t)
	r.box.open(t, r.s)
	id := r.want(t, "claude", "hello")
	ack := r.s.audit
	r.s.audit = func(m map[string]any) error {
		if m["type"] == "INTENT" {
			r.s.fenced.Store(true)
		}
		return ack(m)
	}
	r.s.tasks.fenced = r.s.fenced.Load
	built := make(chan bool)
	r.box.during = func(build.Unit) error { r.s.fenced.Store(true); close(built); return nil }
	done := make(chan reply, 1)
	go func() { done <- r.approve(t, id) }()
	for r.count(osplan.ModeDebs) == 0 {
		time.Sleep(time.Millisecond)
	}
	time.Sleep(50 * time.Millisecond)
	if len(r.box.builds()) != 0 {
		t.Error("a build started behind the fence")
	}
	r.s.fenced.Store(false)
	<-built
	time.Sleep(50 * time.Millisecond)
	if _, rows := r.left(t, "claude"); len(rows) != 0 {
		t.Errorf("behind the fence the agent got %q", rows)
	}
	r.s.fenced.Store(false)
	if rep := <-done; rep["state"] != "executed" {
		t.Errorf("once the fence is down: %v", rep)
	}
}

// TestWorkbenchLock: one lock covers an agent's workbench from a build's re-check through its RESULT (#758). A second
// approved row on the same base waits for it with no INTENT, and then finds another image: STALE{stale_base}, with no
// build. Meanwhile a rollback is busy, a load of the agent touches nothing of the build, and another agent's build runs.
func TestWorkbenchLock(t *testing.T) {
	r := newBenchRig(t)
	r.box.open(t, r.s)
	first := r.want(t, "claude", "hello")
	in, out := make(chan bool), make(chan bool)
	r.box.during = func(u build.Unit) error {
		if u.ID == first {
			in <- true
			<-out
		}
		return nil
	}
	done := make(chan reply, 2)
	go func() { done <- r.approve(t, first) }()
	select {
	case <-in:
	case rep := <-done:
		t.Fatalf("the first row did not build: %v", rep)
	}
	// a human's row on the same base: the agent's one slot in the store is not its
	second := str(r.plan("jq"), "pending")
	go func() { done <- r.approve(t, second) }()
	for i := 0; i < 500; i++ {
		if st, _ := r.gitRig.state(second); st == "executing" {
			break
		}
		time.Sleep(time.Millisecond)
	}
	if rep := shortWait(func() reply { return r.rollback(false) }); rep["reason"] != "busy" {
		t.Errorf("a rollback while a build runs: %v", rep)
	}
	a, _ := r.box.agents.Lookup("claude")
	<-r.box.m.load(a).done
	if files, _ := r.left(t, "claude"); !slices.Equal(files, []string{first}) {
		t.Errorf("a load while a build runs left %q", files)
	}
	other := r.built(t, r.want(t, "codex", "hello"))
	if st, _ := r.gitRig.state(second); st != "executing" || r.intents(second) != 0 {
		t.Errorf("the second row while the first builds: %s, %d INTENTs", st, r.intents(second))
	}
	out <- true
	<-done
	<-done
	cfg := "sha256:" + str(r.body("RESULT", first)["outputs"].(map[string]any), "image")
	if st, reason := r.gitRig.state(second); st != "refused" || reason != "STALE:stale_base" || r.intents(second) != 0 || len(r.box.builds()) != 2 {
		t.Errorf("the second row: %s %s, %d INTENTs, %d builds", st, reason, r.intents(second), len(r.box.builds()))
	}
	if files, rows := r.left(t, "claude"); !slices.Equal(files, []string{tarOf(cfg)}) || !slices.Equal(rows, []string{cfg}) || r.runs(t, "claude") != cfg || r.runs(t, "codex") != other {
		t.Errorf("claude's workbench: files %q, rows %q, want image %s", files, rows, cfg)
	}
}

// rollback is workbench.rollback of claude's workbench.
func (r *benchRig) rollback(taskImage bool) reply {
	args := map[string]any{"agent": "claude"}
	if taskImage {
		args["taskImage"] = true
	}
	b, _ := json.Marshal(args)
	return r.s.admin(request{Op: "workbench.rollback", Args: b}, peer{uid: uint32(os.Getuid())})
}

// TestWorkbenchSelect: a task and an attach session of the agent run its workbench image only while the task image under
// it is the recorded one (#758). A new task image resets every workbench: until its load an agent runs the older task
// image, and the load takes the stale rows, archives and images away. An image that a session may hold leaves the podman
// only once none is open. A workbench image whose archive is broken gives way to the one before it, and that to the task
// image, so the agent's tasks still start; while a build of the agent's runs, which may be on that image, none gives way.
func TestWorkbenchSelect(t *testing.T) {
	r := newBenchRig(t)
	r.box.open(t, r.s)
	old, _ := r.box.m.recorded()
	a, _ := r.box.agents.Lookup("claude")
	cfg := r.built(t, r.want(t, "claude", "hello"))
	if got, err := r.s.tasks.ensureAttach("claude"); err != nil || got != cfg {
		t.Errorf("an attach session runs %s (%v), want the workbench %s", got, err, cfg)
	}
	// rootd's start: nothing in memory, and the podman has the image
	r.box.boot("0.7.0")
	r.box.podman()
	if got, err := r.box.m.of(a); err == nil {
		t.Errorf("with nothing known of its podman, a start may run %s", got)
	}
	if got := r.runs(t, "claude"); got != cfg {
		t.Errorf("after rootd's start a task runs %s, want %s", got, cfg)
	}
	if calls := strings.Join(r.box.podman(), "\n"); strings.Contains(calls, " load ") {
		t.Errorf("rootd's start loaded again:\n%s", calls)
	}
	// a podman that lost it gets it from the archive before a task starts, and a load that podman fails takes no row
	r.box.set(func() { delete(r.box.stores["claude"], strings.TrimPrefix(cfg, "sha256:")) })
	r.box.refuse = func(_ Account, args []string) error {
		if args[0] == "load" {
			return errors.New("no space left on device")
		}
		return nil
	}
	r.box.boot("0.7.0")
	if rep := r.box.begin("claude"); rep["ok"] != false {
		t.Errorf("a task starts though podman can't load the image: %v", rep)
	}
	r.box.refuse = nil
	if got := r.runs(t, "claude"); got != cfg || !slices.Contains(r.has("claude"), cfg) {
		t.Errorf("after its podman lost the image a task runs %s", got)
	}

	// broken archives: the second image gives way to the first, and the first to the task image
	other, err := os.ReadFile(r.box.m.archive(old))
	must(t, err)
	for _, rot := range [][]byte{[]byte("rot"), other} { // another image's is no better
		p := filepath.Join(r.box.m.benches, "claude", tarOf(r.built(t, r.want(t, "claude", "jq"))))
		must(t, os.Chmod(p, 0o600), os.WriteFile(p, rot, 0o600))
		r.box.set(func() { delete(r.box.stores["claude"], strings.TrimSuffix(filepath.Base(p), ".tar")) })
		r.box.boot("0.7.0")
		unlock := r.box.m.benchLocks.lock("claude")
		rep := r.box.begin("claude")
		unlock()
		if _, rows := r.left(t, "claude"); rep["ok"] != false || len(rows) != 2 {
			t.Errorf("while a build runs: a start is %v, the rows %q", rep, rows)
		}
		if got := r.runs(t, "claude"); got != cfg {
			t.Errorf("with its archive broken a task runs %s, want the image before it, %s", got, cfg)
		}
	}
	must(t, os.Remove(filepath.Join(r.box.m.benches, "claude", tarOf(cfg))))
	r.box.set(func() { delete(r.box.stores["claude"], strings.TrimPrefix(cfg, "sha256:")) })
	r.box.boot("0.7.0")
	if got := r.runs(t, "claude"); got != old.Config {
		t.Errorf("with no archive left a task runs %s, want the task image %s", got, old.Config)
	}
	if _, rows := r.left(t, "claude"); len(rows) != 0 {
		t.Errorf("the rows of broken images stayed: %q", rows)
	}

	// a new task image, with an attach session open
	cfg = r.built(t, r.want(t, "claude", "hello"))
	r.box.next(t, planBase+"\n")
	r.box.touch(t)
	r.box.sums(t)
	c, err := build.ReadContext(r.box.rel)
	must(t, err)
	im, err := r.box.m.build(context.Background(), r.box.rel, c)
	must(t, err, r.box.m.record(im))
	if got := r.runs(t, "claude"); got != old.Config {
		t.Errorf("before the new task image's load a task runs %s, want the older task image %s", got, old.Config)
	}
	if _, err := r.s.db.Exec(`INSERT INTO task_block(agent, session, reason, started_ms) VALUES('claude', 'x', 'attach_live', 1)`); err != nil {
		t.Fatal(err)
	}
	<-r.box.m.load(a).done
	if files, rows := r.left(t, "claude"); !slices.Equal(files, []string{tarOf(cfg)}) || len(rows) != 0 || !slices.Contains(r.has("claude"), cfg) {
		t.Errorf("while a session is open: files %q, rows %q, the podman has %q", files, rows, r.has("claude"))
	}
	r.s.db.Exec(`DELETE FROM task_block`)
	r.box.refuse = func(_ Account, args []string) error {
		if args[0] == "rmi" {
			return errors.New("image is in use by a container")
		}
		return nil
	}
	<-r.box.m.load(a).done
	if files, _ := r.left(t, "claude"); !slices.Equal(files, []string{tarOf(cfg)}) {
		t.Errorf("the podman keeps the image, and the archive that says so is gone: %q", files)
	}
	r.box.refuse = nil
	r.box.set(func() { r.box.left["claude"] = strings.TrimPrefix(cfg, "sha256:") }) // a task on it ended while the disk was full (#1001)
	r.box.ensure(t)
	if files, _ := r.left(t, "claude"); len(files) != 0 || slices.Contains(r.has("claude"), cfg) || len(r.box.left) != 0 {
		t.Errorf("after the reset: files %q, the podman has %q and containers of %q", files, r.has("claude"), r.box.left)
	}
	if got := r.runs(t, "claude"); got != im.Config {
		t.Errorf("a task runs %s, want the new task image %s", got, im.Config)
	}
}

// TestWorkbenchFails: what stops a build after its INTENT fails the row and leaves the agent's image, its podman and its
// workbench dir as they were (#758). An image that isn't the base with packages added, or that podman doesn't take, is
// never recorded; the agent gets the image check's name for it, and only the record and the admin the reason.
func TestWorkbenchFails(t *testing.T) {
	for _, c := range []struct {
		name         string
		set          func(r *benchRig)
		reason, says string
	}{
		{"another .deb", func(r *benchRig) { r.debs = map[string]string{"hello_2.10-6_arm64.deb": "hello7"} }, "EFFECT_FAILED", "does not match the signed index"},
		{"the unit", func(r *benchRig) { r.box.during = func(build.Unit) error { return errors.New("apt-get says no") } }, "EFFECT_FAILED", "apt-get says no"},
		{"one of agentbox's own files", func(r *benchRig) {
			r.box.edit = func(f map[string][]byte) { f["usr/local/bin/claude"] = []byte("another CLI") }
		}, "EFFECT_FAILED:image_layers", "IMAGE_OWN_PATH"},
		{"podman", func(r *benchRig) {
			r.box.refuse = func(a Account, args []string) error {
				if args[0] == "load" {
					return errors.New("no space left on device")
				}
				return nil
			}
		}, "EFFECT_FAILED", "no space left on device"},
		{"a new task image during the build", func(r *benchRig) {
			r.box.during = func(build.Unit) error { r.box.upgrade(t, planBase+"\n"); return nil }
		}, "STALE:stale_base", "and the packages are for sha256:"},
		{"a new task image during the load", func(r *benchRig) {
			r.box.loading = func(Account) {
				r.s.db.Exec(`INSERT INTO task_images SELECT 'later', archive_sha256, 'sha256:later', release, built_at+1 FROM task_images`)
			}
		}, "STALE:stale_base", "the box has another task image than"},
		{"the unit with a very deep tree left", func(r *benchRig) {
			rmtreetest.FewFiles(t, 1024)
			r.box.during = func(u build.Unit) error { rmtreetest.Chain(t, u.Work, 20_000, 1); return errors.New("apt-get says no") }
		}, "EFFECT_FAILED", "apt-get says no"},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := newBenchRig(t)
			r.box.open(t, r.s)
			had := r.has("claude")
			id := r.want(t, "claude", "hello")
			c.set(r)
			r.approve(t, id)
			if st, reason := r.gitRig.state(id); st != "failed" || reason != c.reason || r.intents(id) != 1 || r.body("RESULT", id)["status"] != "failed" {
				t.Errorf("the row: %s %s, its RESULT %v; want failed %s", st, reason, r.body("RESULT", id), c.reason)
			}
			if _, err := os.Stat(filepath.Join(r.box.m.benches, "claude", id)); err == nil {
				t.Error("the build's dir stayed")
			}
			if left, _ := asides(t, filepath.Join(r.box.m.benches, "claude")); len(left) != 0 {
				t.Errorf("the build's dir still takes space, as %q", left)
			}
			if l := r.records("DENY", 2); len(l) < 2 || !strings.Contains(fmt.Sprint(l[len(l)-1]["detail"]), c.says) {
				t.Errorf("DENY records %v, want one that says %q", l, c.says)
			}
			r.box.set(func() { r.box.refuse, r.box.loading = nil, nil })
			r.box.ensure(t) // the next sweep
			im, _ := r.box.m.recorded()
			if files, rows := r.left(t, "claude"); len(files) != 0 || len(rows) != 0 {
				t.Errorf("left files %q and rows %q", files, rows)
			}
			if got := r.has("claude"); c.reason != "STALE:stale_base" && !slices.Equal(got, had) || r.runs(t, "claude") != im.Config {
				t.Errorf("the podman has %q, had %q", got, had)
			}
		})
	}
}

// TestWorkbenchReconcile: rootd never builds twice for one row (#758). A row that rootd's stop cut keeps its state for the
// next start, which stops the build's units and fails it with nothing left, or, once the image is recorded, ends it
// executed. The agent can ask again at once.
func TestWorkbenchReconcile(t *testing.T) {
	r := newBenchRig(t)
	r.box.open(t, r.s)
	im, _ := r.box.m.recorded()
	id := r.want(t, "claude", "hello")
	in, out := make(chan bool), make(chan bool)
	r.box.during = func(build.Unit) error { in <- true; <-out; return errors.New("killed") }
	go func() { <-in; r.s.stopping.Store(true) }()
	if rep := r.approve(t, id); rep["state"] != "executing" {
		t.Fatalf("a row that a stop of rootd cut: %v", rep)
	}
	work := filepath.Join(r.box.m.benches, "claude", id)
	if _, err := os.Stat(work); err != nil {
		t.Fatal(err)
	}
	r.s.reconcileStart() // while it stops still: no verdict
	if st, _ := r.gitRig.state(id); st != "executing" {
		t.Fatalf("a rootd that stops settled the row: %s", st)
	}
	r.s.stopping.Store(false)
	r.box.during, r.ctl = nil, nil
	r.s.cfg.Systemctl = func(...string) ([]byte, error) { return nil, errors.New("no bus") }
	r.s.reconcileStart()
	if st, _ := r.gitRig.state(id); st != "executing" {
		t.Fatalf("the row is settled while its unit may still build: %s", st)
	}
	r.s.cfg.Systemctl = func(args ...string) ([]byte, error) {
		r.ctl = append(r.ctl, strings.Join(args, " "))
		if args[0] == "show" && slices.Contains(args, benchUnit(id)) && !slices.Contains(r.ctl, "stop "+benchUnit(id)) {
			return []byte("ActiveState=active\n"), nil
		}
		return []byte("ActiveState=inactive\n"), nil
	}
	r.s.reconcileStart()
	if st, reason := r.gitRig.state(id); st != "failed" || reason != "EFFECT_FAILED" || len(r.box.builds()) != 1 || !slices.Contains(r.ctl, "stop "+benchUnit(id)) {
		t.Errorf("the next start: %s %s, %d builds, systemctl %q", st, reason, len(r.box.builds()), r.ctl)
	}
	if _, err := os.Stat(work); err == nil {
		t.Error("the build's dir stayed")
	}
	out <- true
	if _, rows := r.left(t, "claude"); len(rows) != 0 || r.runs(t, "claude") != im.Config {
		t.Errorf("a failed build left rows %q", rows)
	}

	// auditd takes no RESULT: the row stays executing with its image recorded, and the next start knows it is done
	id = r.want(t, "claude", "hello")
	ack := r.s.audit
	r.s.audit = func(m map[string]any) error {
		if m["type"] == "RESULT" {
			return errors.New("auditd down")
		}
		return ack(m)
	}
	if rep := r.approve(t, id); rep["state"] != "executing" {
		t.Fatalf("a row whose RESULT was not ACKed: %v", rep)
	}
	r.s.audit = ack
	if _, err := r.s.db.Exec(`UPDATE pending SET reason='' WHERE id=?`, id); err != nil {
		t.Fatal(err)
	}
	r.s.reconcileStart()
	_, rows := r.left(t, "claude")
	if st, _ := r.gitRig.state(id); st != "executed" || len(rows) != 1 || len(r.box.builds()) != 2 || "sha256:"+str(r.body("RESULT", id)["outputs"].(map[string]any), "image") != rows[0] {
		t.Errorf("a row with its image recorded: %s, rows %q, %d builds, RESULT %v", st, rows, len(r.box.builds()), r.body("RESULT", id))
	}
}

// TestWorkbenchStart: rootd's start stops what an earlier rootd left of the task image's build, and no workbench's (#758):
// the sweep may have an approved row building by then, and Reconcile stops what the row it ends left.
func TestWorkbenchStart(t *testing.T) {
	r := newBenchRig(t)
	c, err := build.ReadContext(r.box.rel)
	must(t, err)
	must(t, os.Remove(filepath.Join(r.box.rel, "SHA256SUMS"))) // the task image's loop ends there
	r.s.stopPulls = func() error { return nil }
	r.s.cfg.BasesList, r.s.cfg.BasesDir, r.s.cfg.PullDir = filepath.Join(r.box.dir, "none"), filepath.Join(r.box.dir, "none"), filepath.Join(r.box.dir, "none")
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	r.s.imageLoops(ctx)
	stops := func(unit string) bool {
		return slices.ContainsFunc(strings.Fields(strings.Join(r.ctl, " ")), func(p string) bool {
			ok, _ := filepath.Match(p, unit)
			return ok
		})
	}
	id := ids.New(ids.Pending)
	if !stops("osbuild-image@"+c.ID+".service") || !stops("osbuild-fetch@"+c.ID+".service") || stops(benchUnit(id)) || stops(debsUnit(id)+".service") {
		t.Errorf("rootd's start runs systemctl %q", r.ctl)
	}
}

// TestWorkbenchPlan: workbench.plan makes a P that the human started, for the named agent's image (#758): an approver signs
// it, it takes neither the agent's slot nor its asks, and its build is the agent's. An agent that isn't there is
// not_found, and a refusal says why, with a DENY record under the agent.
func TestWorkbenchPlan(t *testing.T) {
	r := newBenchRig(t)
	me, err := user.Current()
	must(t, err)
	if rep := r.plan("hello"); rep["reason"] != "busy" || !strings.Contains(str(rep, "error"), "has not built its first task image") {
		t.Errorf("before the task image: %v", rep)
	}
	r.box.open(t, r.s)
	r.want(t, "claude", "jq")
	rep := r.plan("hello")
	id := str(rep, "pending")
	var task, agent, human, state, h, op string
	r.s.db.QueryRow(`SELECT task, agent, human, state, h, op FROM pending WHERE id=?`, id).Scan(&task, &agent, &human, &state, &h, &op)
	if rep["ok"] != true || len(rep) != 3 || h == "" || rep["h"] != h || state != "pending" || task != "" || agent != "claude" || human != me.Username ||
		!strings.Contains(op, `"args":{"packages":["hello"]}`) || !strings.Contains(op, `"chain":["human:`+me.Username+`"]`) {
		t.Fatalf("workbench.plan: %v; the row: %s, task %q, agent %q, human %q, op %s", rep, state, task, agent, human, op)
	}
	if len(r.box.builds()) != 0 || r.count(osplan.ModeDebs) != 0 {
		t.Error("a plan built or downloaded")
	}
	cfg := r.built(t, id)
	if in := r.body("INTENT", id); in["origin"] != "admin" || in["agent"] != "claude" || r.runs(t, "claude") != cfg {
		t.Errorf("INTENT %v, a task runs %s, want %s", in, r.runs(t, "claude"), cfg)
	}
	rep = r.plan("nosuch")
	if d := denial(rep); d.Code != "INVALID_ARGS" || rep["error"] != "INVALID_ARGS: nosuch: the apt lists have no such package or version" || r.denyOfID(d.ID)["agent"] != "claude" {
		t.Errorf("a package the snapshot lacks: %v, its record %v", rep, r.denyOfID(d.ID))
	}
	b := json.RawMessage(`{"agent":"nobody","packages":["hello"]}`)
	if rep := r.s.admin(request{Op: "workbench.plan", Args: b}, peer{uid: uint32(os.Getuid())}); rep["reason"] != "not_found" {
		t.Errorf("no such agent: %v", rep)
	}
}

// TestWorkbenchRollback: workbench.rollback gives the agent the image before its current one again, or the task image, with
// an INTENT and a RESULT and no signature (#758). What it leaves goes, an ask planned on that image is STALE, and with
// nothing to go back to it changes nothing and says so. A rollback whose image podman doesn't take keeps the current one.
func TestWorkbenchRollback(t *testing.T) {
	r := newBenchRig(t)
	r.box.open(t, r.s)
	im, _ := r.box.m.recorded()
	if rep := r.rollback(false); rep["ok"] != false || !strings.Contains(str(rep, "error"), "has no workbench image") {
		t.Errorf("with no workbench: %v", rep)
	}
	one := r.built(t, r.want(t, "claude", "hello"))
	two := r.built(t, r.want(t, "claude", "jq"))
	on2 := r.want(t, "claude", "curl")
	r.s.fenced.Store(true)
	if rep := r.rollback(false); rep["ok"] != false || r.runs(t, "claude") != two {
		t.Errorf("under the quota fence: %v", rep)
	}
	r.s.fenced.Store(false)
	r.box.refuse = func(a Account, args []string) error {
		if args[0] == "load" {
			return errors.New("no space left on device")
		}
		return nil
	}
	rep := r.rollback(false)
	if rep["ok"] != false || !strings.Contains(str(rep, "error"), "no space left") || r.body("RESULT", str(rep, "op"))["status"] != "failed" || r.runs(t, "claude") != two ||
		len(r.box.m.failed) != 0 {
		t.Errorf("a podman that takes no image: %v; the loads that failed: %v", rep, r.box.m.failed)
	}
	r.box.refuse = nil
	p := filepath.Join(r.box.m.benches, "claude", tarOf(one))
	whole, err := os.ReadFile(p)
	must(t, err, os.Chmod(p, 0o600), os.WriteFile(p, []byte("rot"), 0o600))
	if rep := r.rollback(false); rep["ok"] != false || !strings.Contains(str(rep, "error"), "IMAGE_") || r.runs(t, "claude") != two {
		t.Errorf("with the archive before broken: %v", rep)
	}
	must(t, os.WriteFile(p, whole, 0o600))
	ack := r.s.audit
	r.s.audit = func(map[string]any) error { return errors.New("auditd down") }
	if rep := r.rollback(false); rep["ok"] != false || !strings.Contains(str(rep, "error"), "nothing changed") || r.runs(t, "claude") != two {
		t.Errorf("with no INTENT: %v", rep)
	}
	r.s.audit = ack
	rep = r.rollback(false)
	op := str(rep, "op")
	if rep["ok"] != true || "sha256:"+str(rep, "image") != one || r.runs(t, "claude") != one {
		t.Errorf("the rollback: %v, a task runs %s, want %s", rep, r.runs(t, "claude"), one)
	}
	if in := r.body("INTENT", op); in["name"] != "workbench.rollback" || in["origin"] != "admin" || r.body("RESULT", op)["status"] != "executed" {
		t.Errorf("INTENT %v, RESULT %v", in, r.body("RESULT", op))
	}
	if files, rows := r.left(t, "claude"); !slices.Equal(files, []string{tarOf(one)}) || !slices.Equal(rows, []string{one}) || slices.Contains(r.has("claude"), two) {
		t.Errorf("the image it left: files %q, rows %q, the podman has %q", files, rows, r.has("claude"))
	}
	r.approve(t, on2)
	if st, reason := r.gitRig.state(on2); st != "refused" || reason != "STALE:stale_base" {
		t.Errorf("an ask on the image it left: %s %s", st, reason)
	}
	// the one before that is the task image
	if rep := r.rollback(false); rep["ok"] != true || "sha256:"+str(rep, "image") != im.Config || r.runs(t, "claude") != im.Config {
		t.Errorf("back to the task image: %v", rep)
	}
	r.built(t, r.want(t, "claude", "hello"))
	r.built(t, r.want(t, "claude", "jq"))
	r.plans["big"] = [2]string{"Inst big (1.0 x [arm64])\n", fmt.Sprintf("'http://m/b' big_1.0_arm64.deb 10 SHA512:%s\n", sha5("0123456789"))}
	r.built(t, r.want(t, "claude", "big"))
	if rep := r.rollback(false); rep["ok"] != true { // to the second
		t.Error(rep)
	}
	if rep := r.rollback(false); rep["ok"] != false || !strings.Contains(str(rep, "error"), "the image before it is gone") { // the first went with the third build
		t.Errorf("a second step back: %v", rep)
	}
	if rep := r.rollback(true); rep["ok"] != true || "sha256:"+str(rep, "image") != im.Config || r.runs(t, "claude") != im.Config {
		t.Errorf("with taskImage: %v", rep)
	}
	if files, rows := r.left(t, "claude"); len(files) != 0 || len(rows) != 0 || !slices.Equal(r.has("claude"), []string{im.Config}) {
		t.Errorf("after taskImage: files %q, rows %q, the podman has %q", files, rows, r.has("claude"))
	}
}

// TestWorkbenchRemoved: agent.remove takes the agent's workbench rows with it, its images' and its last import's (#132), and
// stops the units of its build that runs (#758): a later agent of the same name, with another N, starts from the task image.
func TestWorkbenchRemoved(t *testing.T) {
	r := newBenchRig(t)
	r.box.open(t, r.s)
	r.built(t, r.want(t, "claude", "hello"))
	kept := r.built(t, r.want(t, "codex", "hello"))
	for _, uid := range r.box.agents {
		if _, err := r.s.db.Exec(`INSERT INTO workbench_imports(agent_n, path, script, pending) VALUES(?,'.devcontainer.json','','')`, benchN(Account{UID: uid})); err != nil {
			t.Fatal(err)
		}
	}
	id := ids.New(ids.Pending)
	if _, err := r.s.db.Exec(`INSERT INTO pending(id, task, agent, op, bound, h, nonce, state, match_key, expires_at, created_at, kind)
		VALUES(?,'t','claude','{"name":"workbench.add_package"}','{}',?,?,'executing','',2,1,'run')`, id, id, id); err != nil {
		t.Fatal(err)
	}
	r.s.cfg.Systemctl = func(args ...string) ([]byte, error) {
		r.ctl = append(r.ctl, strings.Join(args, " "))
		if args[0] == "show" && !slices.Contains(r.ctl, "stop "+args[len(args)-1]) {
			return []byte("ActiveState=active\n"), nil
		}
		return []byte("ActiveState=inactive\n"), nil
	}
	r.s.nested = func(string) ([]string, error) { return nil, nil }
	r.s.applyOS = func() error { r.ctl = append(r.ctl, "the OS half"); return nil }
	if rep := agentCall(r.s, "agent.remove", "claude"); rep["ok"] != true {
		t.Fatal(rep)
	}
	half := slices.Index(r.ctl, "the OS half")
	for _, u := range []string{benchUnit(id), "osbuild-fetch@debs-" + id + ".service"} {
		if i := slices.Index(r.ctl, "stop "+u); i < 0 || i > half {
			t.Errorf("%s isn't stopped before the agent's files go: %q", u, r.ctl)
		}
	}
	r.ctl = nil
	if r.s.stopBenches("codex"); len(r.ctl) != 0 {
		t.Errorf("codex has no build: systemctl %q", r.ctl)
	}
	_, claude := r.left(t, "claude")
	_, codex := r.left(t, "codex")
	if len(claude) != 0 || !slices.Equal(codex, []string{kept}) {
		t.Errorf("rows of claude %q, of codex %q", claude, codex)
	}
	if n, all := r.n(t, `SELECT count(*) FROM workbench_imports WHERE agent_n=?`, benchN(Account{UID: r.box.agents["codex"]})), r.n(t, `SELECT count(*) FROM workbench_imports`); n != 1 || all != 1 {
		t.Errorf("imports: %d of codex, %d in all", n, all)
	}
}
