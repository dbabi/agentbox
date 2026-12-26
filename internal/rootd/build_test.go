package rootd

import (
	"bufio"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"agentbox/internal/image"
	"agentbox/internal/ops"
	"agentbox/internal/rootd/accounts"
	"agentbox/internal/rootd/cas"
	"agentbox/internal/task"
)

// buildRig is the deploy rig with a real base archive, app image stores in a temp dir, and a fake podman that builds
// a real OCI archive from the rendered Containerfile and the context copy it is given, so the image check reads what a
// build of that context would hold.
type buildRig struct {
	*deployRig
	images string
	pod    *fakePodman
	steps  []string // the effect's steps in order: store, os, pause and each podman call
	stmu   sync.Mutex
}

func newBuildRig(t *testing.T) *buildRig {
	t.Helper()
	old := syscall.Umask(0o077) // rootd's unit's UMask: a file rootd writes for the app must set its mode itself
	t.Cleanup(func() { syscall.Umask(old) })
	g := &buildRig{deployRig: newDeployRig(t)}
	layer := image.Tar(map[string][]byte{"etc/os-release": []byte("ID=ubuntu\n")})
	arch := image.Build([][]byte{layer}, image.Config{Architecture: runtime.GOARCH, OS: "linux", Config: image.RunConfig{Env: []string{"PATH=/usr/bin"}}}, "base")
	tar := filepath.Join(g.s.cfg.BasesDir, sha("base")+".tar")
	must(t, os.WriteFile(tar, arch, 0o444))
	cfg, err := image.ArchiveCheck(tar)
	if err != nil {
		t.Fatal(err)
	}
	must(t, os.WriteFile(filepath.Join(g.s.cfg.BasesDir, sha("base")+".config"), []byte(cfg+"\n"), 0o444))
	g.cfg = cfg
	g.images = filepath.Join(g.dir, "images")
	must(t, os.Mkdir(g.images, 0o711))
	g.s.cfg.AppImages = g.images
	g.pod = &fakePodman{t: t, base: layer, images: map[string][]byte{}, tags: map[string]string{}, step: g.step}
	g.s.podman = g.pod.run
	g.s.stopBuilds = func(a accounts.App, start bool) error {
		g.step(fmt.Sprintf("stop %s start=%v", a.User(), start))
		return nil
	}
	// the account step, as agent.add's: the stores, then agentbox-accounts.service; each makes the app's image store
	g.s.storeApp = func(a accounts.App, _ uint64) error {
		g.step("store " + a.User())
		return os.MkdirAll(filepath.Join(g.images, a.User()), 0o711)
	}
	g.s.applyOS = func() error { g.step("os"); return nil }
	g.s.tasks.cfg.Pause = func(a Account) (string, error) { g.step("pause " + a.Name); return "", nil }
	return g
}

func (g *buildRig) step(s string) {
	g.stmu.Lock()
	g.steps = append(g.steps, s)
	g.stmu.Unlock()
}

func (g *buildRig) stepsNow() []string {
	g.stmu.Lock()
	defer g.stmu.Unlock()
	return slices.Clone(g.steps)
}

// fakePodman is podman as an app: load checks the archive as podman's own parse would take it; build builds a real
// image from the rendered Containerfile (FROM a loaded base, COPY, ENV, LABEL, WORKDIR; RUN false fails) and the
// context dir, writing a line per step; inspect, save and rmi read and drop what build made. hold, when set, holds a
// build after its first line until it is closed. swap, when set, is what save writes instead.
type fakePodman struct {
	t      *testing.T
	mu     sync.Mutex
	base   []byte
	images map[string][]byte
	tags   map[string]string
	loaded []string
	builds int
	units  []string
	seen   map[string]string // the last build's context: each path, its mode and its bytes
	cf     string            // the last build's Containerfile
	cfMode os.FileMode       // and its mode, which the app's podman must be able to read
	hold   chan struct{}
	swap   []byte
	step   func(string)
}

func (f *fakePodman) run(_ context.Context, a accounts.App, unit string, out io.Writer, args ...string) error {
	f.step(a.User() + " " + args[0])
	if out == nil {
		out = io.Discard
	}
	switch args[0] {
	case "load":
		cfg, err := image.ArchiveCheck(args[len(args)-1])
		if err != nil {
			return fmt.Errorf("podman load: %v", err)
		}
		f.mu.Lock()
		f.loaded = append(f.loaded, cfg)
		f.mu.Unlock()
		return nil
	case "build":
		f.mu.Lock()
		f.builds++
		f.units = append(f.units, unit)
		f.mu.Unlock()
		return f.build(out, args)
	case "image":
		f.mu.Lock()
		defer f.mu.Unlock()
		if slices.Contains(args, "{{json .Config}}") { // a start's read of the image's command
			_, err := fmt.Fprint(out, `{"Entrypoint":null,"Cmd":["/app/run"]}`)
			return err
		}
		_, err := fmt.Fprintln(out, f.tags[args[len(args)-1]])
		return err
	case "save":
		if !slices.Contains(args, "--uncompressed") { // its gzip takes more than a small part of RAM (#926)
			return errors.New("podman save: gzipped")
		}
		f.mu.Lock()
		b := f.images[args[len(args)-1]]
		if f.swap != nil {
			b = f.swap
		}
		f.mu.Unlock()
		_, err := out.Write(b)
		return err
	case "rmi":
		f.mu.Lock()
		delete(f.images, args[len(args)-1])
		f.mu.Unlock()
		return nil
	case "ps": // the call that makes a new pause process
		return nil
	}
	return fmt.Errorf("podman %s: not faked", args[0])
}

// setHold sets the hold the next build waits on after its first line, under the fake's lock.
func (f *fakePodman) setHold(h chan struct{}) {
	f.mu.Lock()
	f.hold = h
	f.mu.Unlock()
}

func (f *fakePodman) build(out io.Writer, args []string) error {
	cf, ctx, tag := "", args[len(args)-1], ""
	for i, a := range args {
		switch a {
		case "-f":
			cf = args[i+1]
		case "-t":
			tag = args[i+1]
		}
	}
	b, err := os.ReadFile(cf)
	if err != nil {
		return err
	}
	st, err := os.Stat(cf)
	if err != nil {
		return err
	}
	f.mu.Lock()
	f.cfMode = st.Mode().Perm()
	f.mu.Unlock()
	c := image.Config{Architecture: runtime.GOARCH, OS: "linux", Config: image.RunConfig{Env: []string{"PATH=/usr/bin"},
		Labels: map[string]string{"io.buildah.version": "1.42.0"}}}
	sc, from := bufio.NewScanner(strings.NewReader(string(b))), "."
	for n := 1; sc.Scan(); n++ {
		l := sc.Text()
		fmt.Fprintf(out, "STEP %d: %s\n", n, l)
		if f.mu.Lock(); n == 1 && f.hold != nil {
			h := f.hold
			f.mu.Unlock()
			<-h
		} else {
			f.mu.Unlock()
		}
		k, v, _ := strings.Cut(l, " ")
		switch k {
		case "FROM":
			f.mu.Lock()
			ok := slices.Contains(f.loaded, v)
			f.mu.Unlock()
			if !ok {
				return fmt.Errorf("FROM %s: no such image, and --pull=never", v)
			}
		case "COPY": // the whole context, or one file of it
			from, _, _ = strings.Cut(v, " ")
		case "ENV":
			c.Config.Env = append(c.Config.Env, v)
		case "LABEL":
			lk, lv, _ := strings.Cut(v, "=")
			c.Config.Labels[lk] = lv
		case "WORKDIR":
			c.Config.WorkingDir = v
		case "RUN":
			if v == "false" {
				return errors.New("RUN false: exit status 1")
			}
		}
	}
	files, seen := map[string][]byte{}, map[string]string{}
	err = filepath.WalkDir(ctx, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(ctx, p)
		fi, err := d.Info()
		if err != nil {
			return err
		}
		if d.IsDir() {
			seen[rel] = fmt.Sprintf("%o", fi.Mode().Perm())
			return nil
		}
		b, err := os.ReadFile(p)
		seen[rel] = fmt.Sprintf("%o %s", fi.Mode().Perm(), b)
		if from == "." || from == rel {
			files["app/"+rel] = b
		}
		return err
	})
	if err != nil {
		return err
	}
	arch := image.Build([][]byte{f.base, image.Tar(files)}, c, "built")
	tmp := filepath.Join(f.t.TempDir(), "img.tar")
	if err := os.WriteFile(tmp, arch, 0o600); err != nil {
		return err
	}
	id, err := image.ArchiveCheck(tmp)
	var r *image.Refused
	if errors.As(err, &r) { // the check refuses it; podman would take it, so read its id as podman does
		id = configOf(f.t, arch)
	} else if err != nil {
		return err
	}
	f.mu.Lock()
	f.images[strings.TrimPrefix(id, "sha256:")], f.tags[tag], f.seen, f.cf = arch, strings.TrimPrefix(id, "sha256:"), seen, string(b)
	f.mu.Unlock()
	return nil
}

// configOf is the config digest of an archive image.Build made, read from its index and manifest.
func configOf(t *testing.T, arch []byte) string {
	t.Helper()
	for _, l := range strings.Split(string(arch), "\x00") {
		if i := strings.Index(l, `"config":{"mediaType":"application/vnd.oci.image.config.v1+json","digest":"`); i >= 0 {
			return l[i+len(`"config":{"mediaType":"application/vnd.oci.image.config.v1+json","digest":"`):][:71]
		}
	}
	t.Fatal("no config in the archive")
	return ""
}

// approved is claude's deploy of app from rel, asked and approved: its pending id, what P binds and the execution's
// reply.
func (g *buildRig) approved(t *testing.T, app, rel string) (string, map[string]any, reply) {
	t.Helper()
	d := denialOf(t, "app.deploy", nil, g.deploy(g.startTaskID(t), app, rel, "run"))
	if d.Code != "NEEDS_SIGNATURE" {
		t.Fatalf("%s from %s: %s", app, rel, d.JSON())
	}
	b, _ := g.boundOf(t, d.ID)
	return d.ID, b, g.approve(t, d.ID)
}

// appRow is app name's row as the checks read it.
func (g *buildRig) appRow(t *testing.T, name string) map[string]string {
	t.Helper()
	cols := []string{"m", "state", "coalesce(ctx_digest,'')", "coalesce(image_digest,'')", "coalesce(manifest_hash,'')",
		"coalesce(containerfile_digest,'')", "coalesce(base_digest,'')", "coalesce(prev_ctx_digest,'')", "coalesce(prev_image_digest,'')",
		"coalesce(prev_manifest_hash,'')", "coalesce(prev_containerfile_digest,'')", "coalesce(prev_base_digest,'')", "coalesce(port,0)",
		"exposure", "egress", "coalesce(deployed_at,0) > 0"}
	vals := make([]any, len(cols))
	strs := make([]string, len(cols))
	for i := range vals {
		vals[i] = &strs[i]
	}
	if err := g.s.db.QueryRow(`SELECT `+strings.Join(cols, ", ")+` FROM apps WHERE owner='claude' AND name=?`, name).Scan(vals...); err != nil {
		return nil
	}
	keys := []string{"m", "state", "ctx", "image", "manifest", "containerfile", "base", "prevCtx", "prevImage", "prevManifest",
		"prevContainerfile", "prevBase", "port", "exposure", "egress", "deployed"}
	m := map[string]string{}
	for i, k := range keys {
		m[k] = strs[i]
	}
	return m
}

// holders is who keeps the context object digest in cas_refs, sorted.
func (g *buildRig) holders(t *testing.T, digest string) []string {
	t.Helper()
	rows, err := g.s.db.Query(`SELECT holder FROM cas_refs WHERE kind='ctx' AND digest=? ORDER BY holder`, digest)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var h string
		rows.Scan(&h)
		out = append(out, h)
	}
	return out
}

// #748: a new app gets its M only once its approved deploy's INTENT is ACKed, then, in this order, its account step,
// the stop of any leftover build, the pause check, each base loaded and checked, the build unit agentbox-build-<id>
// of the context's copy (root-owned, with the store's modes, re-hashed), the inspect and the save; the recording
// transaction then records every digest with its previous value, the port, exposure, egress and deployed_at, and moves
// the CAS holders. build/ is gone after, logs/build.log has the build's output, and the output is the image's config
// digest. A redeploy of the deployed context builds nothing; a changed one records the first as previous.
func TestDeployBuild(t *testing.T) {
	g := newBuildRig(t)
	d := denialOf(t, "app.deploy", nil, g.deploy(g.startTaskID(t), "web", "ctx", "run"))
	if d.Code != "NEEDS_SIGNATURE" {
		t.Fatal(d.JSON())
	}
	// PLAN-11: until the approval, no M, no build unit, no podman call, no image
	if g.appRow(t, "web") != nil || len(g.stepsNow()) != 0 || len(g.pod.images) != 0 {
		t.Fatalf("before the approval: row %v, steps %v, images %d", g.appRow(t, "web"), g.stepsNow(), len(g.pod.images))
	}
	bound, plain := g.boundOf(t, d.ID)
	// a file changed after the submit doesn't reach the image (ARCH15-1)
	must(t, os.WriteFile(filepath.Join(g.ws, "ctx", "run"), []byte("#!/bin/sh\necho changed\n"), 0o755))
	rep := g.approve(t, d.ID)
	row := g.appRow(t, "web")
	if rep["ok"] != true || row == nil {
		t.Fatalf("the approved deploy: %v, row %v", rep, row)
	}
	img := rep["result"].(map[string]any)["digest"].(string)
	user := "app-" + row["m"]
	// then the new image runs: agentbox-accounts.service for its ingress socket, the pause check, then the image's
	// command, as the app
	want := []string{"store " + user, "os", "stop " + user + " start=true", "pause " + user, user + " load", user + " build", user + " image", user + " save",
		"os", "pause " + user, user + " image"}
	if got := g.stepsNow(); !slices.Equal(got, want) {
		t.Errorf("the effect's steps:\n got %v\nwant %v", got, want)
	}
	if !slices.Equal(g.pod.units, []string{"agentbox-build-" + d.ID}) || !slices.Equal(g.pod.loaded, []string{g.cfg}) {
		t.Errorf("units %v, loaded %v", g.pod.units, g.pod.loaded)
	}
	if g.pod.cf != plain["containerfile"] || g.pod.cfMode != 0o444 {
		t.Errorf("the build's Containerfile %q, mode %v; P binds %q", g.pod.cf, g.pod.cfMode, plain["containerfile"])
	}
	// the context the build got: the bound copy, the store's modes, not the workspace's later bytes
	wantSeen := map[string]string{".": "555", "Containerfile": "444 FROM " + g.base + "\n" + deployFiles, "agentbox-app.json": "444 " + deployManifest,
		"run": "555 #!/bin/sh\n"}
	if fmt.Sprint(g.pod.seen) != fmt.Sprint(wantSeen) {
		t.Errorf("the build's context:\n got %v\nwant %v", g.pod.seen, wantSeen)
	}
	wantRow := map[string]string{"m": row["m"], "state": "running", "ctx": bound["casDigest"].(string), "image": img, "manifest": bound["manifestHash"].(string),
		"containerfile": bound["containerfileDigest"].(string), "base": bound["baseDigest"].(string), "prevCtx": "", "prevImage": "", "prevManifest": "",
		"prevContainerfile": "", "prevBase": "", "port": "8000", "exposure": "none", "egress": "[]", "deployed": "1"}
	if fmt.Sprint(row) != fmt.Sprint(wantRow) {
		t.Errorf("the row:\n got %v\nwant %v", row, wantRow)
	}
	if h := g.holders(t, bound["casDigest"].(string)); !slices.Equal(h, []string{"app:" + row["m"]}) {
		t.Errorf("the context's holders %v", h)
	}
	if _, err := os.Lstat(filepath.Join(g.images, user, "build")); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("build/ is still there: %v", err)
	}
	if b, err := os.ReadFile(filepath.Join(g.images, user, "logs", "build.log")); err != nil || !strings.Contains(string(b), "STEP 1: FROM "+g.cfg) {
		t.Errorf("logs/build.log: %q %v", b, err)
	}
	if _, err := os.Lstat(filepath.Join(g.images, user, "image.tar")); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("the saved archive is still there: %v", err)
	}

	// an unchanged redeploy runs unsigned and builds nothing: the image it runs, INTENT and RESULT
	g.steps = nil
	g.context(t, "same", nil) // the first deploy's bytes, before the change above
	rep = g.deploy(g.startTaskID(t), "web", "same", "run")
	if rep["ok"] != true || rep["result"].(map[string]any)["digest"] != img || g.pod.builds != 1 || slices.Contains(g.stepsNow(), user+" build") {
		t.Errorf("an unchanged redeploy: %v, %d builds, steps %v", rep, g.pod.builds, g.stepsNow())
	}

	// a changed context asks; its build records the first as previous, and the holders move
	// §5.3's order: the old pod stops while the row still names its image, and the new image starts after the record
	g.context(t, "v2", map[string]string{"run": "#!/bin/sh\necho v2\n"})
	var atStop []string
	g.rt.onStop = func() { atStop = append(atStop, g.appRow(t, "web")["image"]) }
	g.rt.take()
	_, b2, rep := g.approved(t, "web", "v2")
	g.rt.onStop = nil
	row2 := g.appRow(t, "web")
	calls := g.rt.take()
	stop := slices.IndexFunc(calls, func(c string) bool { return strings.Contains(c, " stop "+user+"-pod.service") })
	start := slices.IndexFunc(calls, func(c string) bool { return strings.Contains(c, " start "+user+"-pod.service") })
	if !slices.Equal(atStop, []string{img}) || stop < 0 || start < stop || row2["state"] != "running" {
		t.Errorf("the old pod: stopped with the row at %q, calls %q, row %s", atStop, calls, row2["state"])
	}
	if rep["ok"] != true || row2["ctx"] != b2["casDigest"] || row2["prevCtx"] != row["ctx"] || row2["prevImage"] != img || row2["prevManifest"] != row["manifest"] ||
		row2["prevContainerfile"] != row["containerfile"] || row2["prevBase"] != row["base"] || row2["image"] == img {
		t.Errorf("the second deploy: %v, row %v", rep, row2)
	}
	if h1, h2 := g.holders(t, row["ctx"]), g.holders(t, row2["ctx"]); !slices.Equal(h1, []string{"app:" + row["m"] + ":prev"}) || !slices.Equal(h2, []string{"app:" + row["m"]}) {
		t.Errorf("holders: first %v, second %v", h1, h2)
	}
	// a third: the first image and context are no longer kept, so the image goes from the app's storage
	g.context(t, "v3", map[string]string{"run": "#!/bin/sh\necho v3\n"})
	if _, _, rep := g.approved(t, "web", "v3"); rep["ok"] != true || g.pod.images[img] != nil || g.pod.images[row2["image"]] == nil ||
		len(g.holders(t, row["ctx"])) != 0 {
		t.Errorf("the third deploy: %v; the first image kept %v, the second %v, the first context's holders %v", rep, g.pod.images[img] != nil,
			g.pod.images[row2["image"]] != nil, g.holders(t, row["ctx"]))
	}
}

// #748: the image check refuses what a build made, and the app keeps the image it had: an ENV name with '*' is
// EFFECT_FAILED{image_env}, an autoupdate label {image_label}, a WORKDIR that is not clean {image_workdir}; each
// failed image is removed, and the human sees the IMAGE_* code in the DENY record. A save whose config is not podman's
// image id and a build that fails are EFFECT_FAILED. A new app whose first build fails keeps its M, failed.
func TestDeployBuildRefusals(t *testing.T) {
	g := newBuildRig(t)
	_, _, rep := g.approved(t, "web", "ctx")
	if rep["ok"] != true {
		t.Fatal(rep)
	}
	first := g.appRow(t, "web")
	for _, c := range []struct {
		name, line, what, code string
	}{
		{"an ENV name with *", "ENV a*b=1", "image_env", image.BadEnv},
		{"an autoupdate label", "LABEL io.containers.autoupdate=registry", "image_label", image.AutoUpdate},
		{"another label", "LABEL com.example.x=1", "image_label", image.Label},
		{"a WORKDIR not clean", "WORKDIR /srv/../etc", "image_workdir", image.Workdir},
		{"a build that fails", "RUN false", "", ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			g.context(t, "bad", map[string]string{"Containerfile": "FROM " + g.base + "\n" + deployFiles + c.line + "\n"})
			images := len(g.pod.images)
			id, _, rep := g.approved(t, "web", "bad")
			reason := c.what
			if reason != "" {
				reason = ":" + reason
			}
			if rep["ok"] != false || rep["reason"] != "EFFECT_FAILED"+reason || !strings.HasPrefix(fmt.Sprint(rep["error"]), c.code) {
				t.Errorf("%v", rep)
			}
			if row := g.appRow(t, "web"); fmt.Sprint(row) != fmt.Sprint(first) {
				t.Errorf("the row changed:\n got %v\nwant %v", row, first)
			}
			if len(g.pod.images) != images {
				t.Errorf("%d images, %d before: the failed one stays", len(g.pod.images), images)
			}
			// a DENY record goes out from its coalescer's goroutine (deny.go), after the reply
			if c.code != "" && !eventually(func() bool { return strings.Contains(g.chain(), `"detail":"`+c.code) }) {
				t.Errorf("no DENY record names %s for %s", c.code, id)
			}
		})
	}
	// a save whose config is not the built image's id
	g.context(t, "swap", map[string]string{"run": "#!/bin/sh\necho swap\n"})
	g.pod.swap = image.Build([][]byte{g.pod.base}, image.Config{Architecture: runtime.GOARCH, OS: "linux"}, "other")
	_, _, rep = g.approved(t, "web", "swap")
	g.pod.swap = nil
	if rep["ok"] != false || rep["reason"] != "EFFECT_FAILED" || !strings.HasPrefix(fmt.Sprint(rep["error"]), image.BlobMismatch) {
		t.Errorf("a swapped save: %v", rep)
	}
	if row := g.appRow(t, "web"); fmt.Sprint(row) != fmt.Sprint(first) {
		t.Errorf("a swapped save changed the row: %v", row)
	}
	// a new app's first build fails: it keeps its M, failed, with no image
	g.context(t, "nb", map[string]string{"Containerfile": "FROM " + g.base + "\nRUN false\n"})
	_, _, rep = g.approved(t, "neu", "nb")
	if row := g.appRow(t, "neu"); rep["ok"] != false || row == nil || row["state"] != "failed" || row["image"] != "" || row["ctx"] != "" {
		t.Errorf("a new app's failed build: %v, row %v", rep, row)
	}
}

// #926: the kernel ends a podman call of a redeploy, as the app's part of RAM is full. The deploy is EFFECT_FAILED{memory},
// which its agent sees with ask.status, and rootd's log, the reply and the DENY record say which call it was and how big
// the part is. The app keeps its image and runs on. The same failure with no kill is EFFECT_FAILED alone. The box holds as
// many apps as its RAM allows, which stops no redeploy.
func TestDeployPartFull(t *testing.T) {
	g := newBuildRig(t)
	if _, _, rep := g.approved(t, "web", "ctx"); rep["ok"] != true {
		t.Fatal(rep)
	}
	first := g.appRow(t, "web")
	a, err := accounts.LookupApp(g.s.db, 1, "web")
	must(t, err)
	live, err := accounts.LiveApps(g.s.db)
	must(t, err)
	g.setRAM(t, ramFor(live))
	setPart(t, g.s, a, "75497472", 33<<20)
	var logs logBuf
	log.SetOutput(&logs)
	t.Cleanup(func() { log.SetOutput(os.Stderr) })
	podman := g.s.podman
	for _, c := range []struct {
		call string
		full bool
		what string
	}{{"load", true, "memory"}, {"build", true, "memory"}, {"image", true, "memory"}, {"save", true, "memory"}, {"load", false, ""}} {
		g.s.podman = func(ctx context.Context, a accounts.App, unit string, out io.Writer, args ...string) error {
			if args[0] != c.call {
				return podman(ctx, a, unit, out, args...)
			}
			oomEvent(t, g.s, a, c.full, c.full)
			return fmt.Errorf("podman %s as %s: exit status 1", args[0], a.User())
		}
		rel := fmt.Sprintf("%s%v", c.call, c.full)
		g.context(t, rel, map[string]string{"run": "#!/bin/sh\necho " + rel + "\n"})
		task := g.startTaskID(t)
		d := denialOf(t, "app.deploy", nil, g.deploy(task, "web", rel, "run"))
		rep := g.approve(t, d.ID)
		g.s.podman = podman
		want, reason := "podman "+c.call+" as "+a.User()+": exit status 1", "EFFECT_FAILED"
		if c.full {
			want, reason = want+": the kernel ended it, as the app's part of RAM is full (72 MiB)", reason+":memory"
		}
		if c.call == "build" {
			want = "unit agentbox-build-" + d.ID + ": " + want + " (logs/build.log)"
		}
		if rep["ok"] != false || rep["reason"] != reason || rep["error"] != want {
			t.Errorf("%s, full %v: %v", c.call, c.full, rep)
		}
		if st, _ := g.opIn(task, "ask.status", map[string]any{"id": d.ID})["result"].(ops.StatusReply); st.Ask == nil || st.Ask.State != "failed" ||
			st.Ask.Code != "EFFECT_FAILED" || st.Ask.What != c.what {
			t.Errorf("%s, full %v: ask.status %+v", c.call, c.full, st.Ask)
		}
		if l := "pending " + d.ID + ": app.deploy: " + want + "\n"; !strings.Contains(logs.String(), l) {
			t.Errorf("%s, full %v: the log lacks %q:\n%s", c.call, c.full, l, logs.String())
		}
		if !eventually(func() bool { return strings.Contains(g.chain(), `"detail":"`+want+`"`) }) {
			t.Errorf("%s, full %v: no DENY record says %q", c.call, c.full, want)
		}
		if row := g.appRow(t, "web"); fmt.Sprint(row) != fmt.Sprint(first) || !g.s.appLive(a) {
			t.Errorf("%s, full %v: live %v, row %v, want %v", c.call, c.full, g.s.appLive(a), row, first)
		}
	}

	// a deploy that finds too little left for a call's own login session makes none: the kernel would end the app for it
	setPart(t, g.s, a, "75497472", 65<<20)
	steps := g.stepsNow()
	g.context(t, "noroom", map[string]string{"run": "#!/bin/sh\necho noroom\n"})
	_, _, rep := g.approved(t, "web", "noroom")
	want := "not started, as the app's part of RAM is full (7 of 72 MiB left)"
	if rep["ok"] != false || rep["reason"] != "EFFECT_FAILED:memory" || rep["error"] != want {
		t.Errorf("no room for a call: %v, want %q", rep, want)
	}
	if got := g.stepsNow(); !slices.Equal(got, steps) || fmt.Sprint(g.appRow(t, "web")) != fmt.Sprint(first) || !g.s.appLive(a) {
		t.Errorf("no room for a call: live %v, row %v, steps %v", g.s.appLive(a), g.appRow(t, "web"), got[len(steps):])
	}
}

// #748: the re-check before the INTENT, which refuses with no INTENT, no build and no M: a context object changed in
// cas/ctx/ after the approval, or gone, is STALE{cas_changed}; a base that left bases.list is STALE{stale_base}; the
// quota fence is BUSY. A workspace file changed while the claim waits doesn't reach the build (ARCH15-1).
func TestDeployRecheck(t *testing.T) {
	g := newBuildRig(t)
	writable := func(p string) { must(t, os.Chmod(p, 0o755), os.Chmod(filepath.Join(p, "run"), 0o755)) }
	for _, c := range []struct {
		name, state string
		break_      func(digest string)
		mend        func()
	}{
		{"a stored file changed", "ask refused STALE:cas_changed -", func(d string) {
			p := filepath.Join(g.casDir, "ctx", d)
			writable(p)
			must(t, os.WriteFile(filepath.Join(p, "run"), []byte("#!/bin/sh\necho swapped\n"), 0o755))
		}, func() {}},
		{"the object gone", "ask refused STALE:cas_changed -", func(d string) { removeTree(filepath.Join(g.casDir, "ctx", d)) }, func() {}},
		{"the base left bases.list", "ask refused STALE:stale_base -", func(string) { must(t, os.WriteFile(g.s.cfg.BasesList, nil, 0o600)) },
			func() { must(t, os.WriteFile(g.s.cfg.BasesList, []byte(g.base+"\n"), 0o600)) }},
		{"the quota fence", "ask refused BUSY -", func(string) { g.s.fenced.Store(true) }, func() { g.s.fenced.Store(false) }},
		{"a workspace file changed while the claim waits", "ask executed  -", func(string) {
			must(t, os.WriteFile(filepath.Join(g.ws, "ctx", "run"), []byte("#!/bin/sh\necho late\n"), 0o755))
		}, func() {}},
	} {
		t.Run(c.name, func(t *testing.T) {
			g.context(t, "ctx", nil)
			d := denialOf(t, "app.deploy", nil, g.deploy(g.startTaskID(t), "web", "ctx", "run"))
			b, _ := g.boundOf(t, d.ID)
			builds := g.pod.builds
			release := g.hold(t)
			g.approveOnly(t, g.key, d.ID)
			c.break_(b["casDigest"].(string))
			release()
			g.wait()
			c.mend()
			got := g.rowKind(d.ID)
			if got != c.state {
				t.Fatalf("%s, want %s", got, c.state)
			}
			if c.state != "ask executed  -" {
				if g.intents(d.ID) != 0 || g.pod.builds != builds || g.appRow(t, "web") != nil { // a refused first deploy makes no M
					t.Errorf("%d INTENTs, %d builds, row %v", g.intents(d.ID), g.pod.builds-builds, g.appRow(t, "web"))
				}
				return
			}
			if g.pod.seen["run"] != "555 #!/bin/sh\n" {
				t.Errorf("the build got run as %q", g.pod.seen["run"])
			}
		})
	}
}

// #926: a new app's deploy that waited for its human while the box filled up is refused at its re-check with
// CAP_REACHED{live_apps}: no INTENT, no M, no build. One that runs beside the deploy that took the last place, both past
// their re-checks, fails with the same code in the transaction that would make its M.
func TestDeployAppLimitLate(t *testing.T) {
	g := newBuildRig(t)
	live, err := accounts.LiveApps(g.s.db)
	must(t, err)
	g.setRAM(t, ramFor(live+1))
	d := denialOf(t, "app.deploy", nil, g.deploy(g.startTaskID(t), "web", "ctx", "run"))
	var op, h string
	var plain sql.NullString
	must(t, g.s.db.QueryRow(`SELECT op, h, plaintext FROM pending WHERE id=?`, d.ID).Scan(&op, &h, &plain))
	p, err := loadP(op, h, plain, true)
	must(t, err)
	testApp(t, g.s.db, "codex", "theirs")
	rep := g.approve(t, d.ID)
	if rep["ok"] != false || g.rowKind(d.ID) != "ask refused CAP_REACHED:live_apps -" || g.intents(d.ID) != 0 {
		t.Errorf("the re-check on a full box: %v, %q, %d INTENTs", rep, g.rowKind(d.ID), g.intents(d.ID))
	}
	out := appDeploy{}.Effect(g.s, d.ID, p, nil)
	if out.err == nil || out.d.Code != "CAP_REACHED" || out.d.What != "live_apps" || out.d.Limit == nil || *out.d.Limit != int64(live+1) || !strings.Contains(out.detail, "apps are live") {
		t.Errorf("the effect on a full box: %s, %q, %v", out.d.JSON(), out.detail, out.err)
	}
	if n, _ := accounts.LiveApps(g.s.db); n != live+1 || g.appRow(t, "web") != nil || g.pod.builds != 0 || len(g.stepsNow()) != 0 ||
		g.n(t, `SELECT count(*) FROM ids WHERE name='claude/web'`) != 0 {
		t.Errorf("a full box took the app: %d live, row %v, %d builds, steps %v", n, g.appRow(t, "web"), g.pod.builds, g.stepsNow())
	}
}

// #748: a crash at app.deploy.building, with the build unit running, and one at app.deploy.recorded settle failed and
// executed at the restart: the reconcile stops the app's build units, but starts no user manager (user@ waits for
// rootd), empties build/ and removes a saved archive left behind, never builds again, and a new app's row that was
// still building is failed, keeping its M.
func TestDeployReconcile(t *testing.T) {
	g := newBuildRig(t)
	for _, c := range []struct {
		point, state, appState string
	}{
		{"app.deploy.building", "ask failed EFFECT_FAILED -", "failed"},
		{"app.deploy.recorded", "ask executed  -", "stopped"},
	} {
		t.Run(c.point, func(t *testing.T) {
			app := strings.ReplaceAll(strings.TrimPrefix(c.point, "app.deploy."), ".", "")
			d := denialOf(t, "app.deploy", nil, g.deploy(g.startTaskID(t), app, "ctx", "run"))
			builds := g.pod.builds
			hold := make(chan struct{})
			if c.point == "app.deploy.building" {
				g.pod.setHold(hold)
			}
			fired := g.crashAt(c.point)
			g.approveOnly(t, g.key, d.ID)
			g.wait()
			if !fired() {
				t.Fatalf("%s never fired", c.point)
			}
			g.steps = nil
			left := filepath.Join(g.images, "app-"+g.appRow(t, app)["m"], "image.tar")
			must(t, os.WriteFile(left, []byte("a save cut short"), 0o600))
			g.restart()
			close(hold)
			g.pod.setHold(nil) // the crashed run's build goroutine still runs: the fake's lock orders the two
			row := g.appRow(t, app)
			if g.rowKind(d.ID) != c.state || g.pod.builds != builds+1 || row == nil || row["state"] != c.appState ||
				!slices.Contains(g.stepsNow(), "stop app-"+row["m"]+" start=false") {
				t.Errorf("after %s: %q, %d builds, row %v, steps %v", c.point, g.rowKind(d.ID), g.pod.builds-builds, row, g.stepsNow())
			}
			for _, p := range []string{filepath.Join(g.images, "app-"+row["m"], "build"), left} {
				if _, err := os.Lstat(p); !errors.Is(err, fs.ErrNotExist) {
					t.Errorf("%s after the restart: %v", p, err)
				}
			}
		})
	}
}

// #748: the pause check before a build: a stale pause.pid of the app is removed and audited as PAUSE_PID_STALE naming
// app-<M>, and the build runs on. The start's check after the record finds the pause process the build's podman made.
func TestDeployBuildPause(t *testing.T) {
	g := newBuildRig(t)
	why := "dead"
	g.s.tasks.cfg.Pause = func(a Account) (string, error) {
		g.step("pause " + a.Name)
		w := why
		why = ""
		return w, nil
	}
	_, _, rep := g.approved(t, "web", "ctx")
	user := "app-" + g.appRow(t, "web")["m"]
	n := 0
	for _, l := range strings.Split(g.chain(), "\n") {
		var r struct {
			Type string
			Body map[string]any
		}
		if json.Unmarshal([]byte(l), &r) != nil || r.Type != "PAUSE_PID_STALE" {
			continue
		}
		if n++; r.Body["app"] != user || r.Body["reason"] != "dead" || r.Body["agent"] != nil {
			t.Errorf("record %v", r.Body)
		}
	}
	if rep["ok"] != true || n != 1 || g.pod.builds != 1 {
		t.Errorf("%v: %d PAUSE_PID_STALE records, %d builds", rep, n, g.pod.builds)
	}
}

// copyTree and the re-hash: a stored context copied for a build hashes to its digest, with the store's modes.
func TestCopyTree(t *testing.T) {
	d := t.TempDir()
	src := filepath.Join(d, "src")
	for p, b := range map[string]string{"a": "1", "d/b": "2", "d/e/c": "3"} {
		must(t, os.MkdirAll(filepath.Dir(filepath.Join(src, p)), 0o755), os.WriteFile(filepath.Join(src, p), []byte(b), 0o644))
	}
	must(t, os.Chmod(filepath.Join(src, "d/b"), 0o755))
	want, _, err := cas.TreeDigest(src)
	if err != nil {
		t.Fatal(err)
	}
	dst := filepath.Join(d, "dst")
	if err := copyTree(src, dst); err != nil {
		t.Fatal(err)
	}
	if got, _, err := cas.TreeDigest(dst); err != nil || got != want {
		t.Errorf("the copy hashes to %s (%v), want %s", got, err, want)
	}
	for p, m := range map[string]os.FileMode{".": 0o555, "d": 0o555, "d/e": 0o555, "a": 0o644, "d/b": 0o755} {
		if fi, err := os.Lstat(filepath.Join(dst, p)); err != nil || fi.Mode().Perm() != m {
			t.Errorf("%s: %v %v, want %v", p, fi.Mode().Perm(), err, m)
		}
	}
	if err := removeTree(dst); err != nil {
		t.Fatal(err)
	}
}

// #748: a build unit runs in the app's user manager as a task's does (task.Argv): delegated, so podman keeps each RUN
// container in the unit, and stopped, timed out or OOM-killed whole; any other podman call is bounded too, and none
// names a unit. Every call stages its image copies in the app's own store, not the host's /var/tmp. #926: each has what
// the app's part of RAM has left as its own limit, and is what the kernel ends first if the part fills up; but not ps,
// which makes the app's pause process.
func TestPodmanArgv(t *testing.T) {
	a := accounts.App{M: 7}
	got := strings.Join(podmanArgv(a, "agentbox-build-pnd_1", 50<<20, "build", "ctx"), " ")
	// on the VM, podman's default put each RUN in a scope in app.slice, which the unit's stop left running; and podman
	// stages its image copies in TMPDIR, the host's /var/tmp unless set
	tmp := "--setenv=TMPDIR=" + a.Storage()
	for _, w := range []string{"systemd-run --user -M app-7@ --pipe --wait --collect --quiet", "--unit=agentbox-build-pnd_1", "-p Delegate=yes",
		"-p DelegateSubgroup=build", "-p KillMode=mixed", "-p OOMPolicy=kill", "-p RuntimeMaxSec=3600", tmp, "-p MemoryMax=52428800 -p MemoryHigh=49152000 -p OOMScoreAdjust=1000 ",
		task.Podman + " --cgroup-manager=cgroupfs build ctx"} {
		if !strings.Contains(got, w) {
			t.Errorf("the build's argv %q lacks %q", got, w)
		}
	}
	got = strings.Join(podmanArgv(a, "", 0, "save", "x"), " ")
	if !strings.Contains(got, "-p RuntimeMaxSec=600") || !strings.Contains(got, tmp) || !strings.HasSuffix(got, " -p OOMScoreAdjust=1000 "+task.Podman+" save x") ||
		strings.Contains(got, "--unit") || strings.Contains(got, "Delegate") || strings.Contains(got, "cgroup") || strings.Contains(got, "Memory") {
		t.Errorf("a save's argv %q", got)
	}
	if got = strings.Join(podmanArgv(a, "", 1<<20, "ps", "-q"), " "); !strings.Contains(got, "-p MemoryMax=1048576 -p MemoryHigh=983040 ") || strings.Contains(got, "OOMScoreAdjust") {
		t.Errorf("a ps's argv %q", got)
	}
}

// setPart writes app a's slice's cgroup files, as the kernel has them: its part of RAM is part, of which it holds held
// bytes that can't be taken back, beside 64 MiB of page cache and 1 MiB of slab that can.
func setPart(t *testing.T, s *server, a accounts.App, part string, held uint64) {
	t.Helper()
	must(t, os.MkdirAll(s.appSlice(a), 0o755))
	stat := fmt.Sprintf("anon %d\nfile 68157440\nkernel 3145728\nshmem 1048576\nsock 0\nslab_reclaimable 1048576\nslab_unreclaimable 1048576\n", held-3<<20)
	for f, v := range map[string]string{"memory.max": part + "\n", "memory.high": "max\n", "memory.stat": stat} {
		must(t, os.WriteFile(filepath.Join(s.appSlice(a), f), []byte(v), 0o644))
	}
}

// oomEvent counts an OOM in app a's slice, as the kernel does: full, when the slice or a cgroup in it was at its limit,
// and killed, when the killer ended a process of it.
func oomEvent(t *testing.T, s *server, a accounts.App, full, killed bool) {
	t.Helper()
	m := cgroupKeys(s.appSlice(a), "memory.events")
	for k, on := range map[string]bool{"oom": full, "oom_kill": killed} {
		if on {
			m[k]++
		}
	}
	must(t, os.MkdirAll(s.appSlice(a), 0o755))
	must(t, os.WriteFile(filepath.Join(s.appSlice(a), "memory.events"), fmt.Appendf(nil, "low 0\nhigh 0\nmax 9\noom %d\noom_kill %d\noom_group_kill 0\n", m["oom"], m["oom_kill"]), 0o644))
}

// #926: what an app's part has left for a podman call is its limit less what the kernel can't take back, so not the page
// cache, and at least 1 MiB; with no slice yet, or no limit, a call has none.
func TestAppMem(t *testing.T) {
	s, a := &server{}, accounts.App{M: 7}
	s.cfg.Tasks.Cgroup = t.TempDir()
	if part, left := s.appMem(a); part != 0 || left != 0 {
		t.Errorf("no slice: a part of %d, %d left", part, left)
	}
	for _, c := range []struct {
		max              string
		held, part, left uint64
	}{{"max", 20 << 20, 0, 0}, {"75497472", 20 << 20, 72 << 20, 52 << 20}, {"75497472", 72<<20 - 1, 72 << 20, 1 << 20}, {"75497472", 80 << 20, 72 << 20, 1 << 20}} {
		setPart(t, s, a, c.max, c.held)
		if part, left := s.appMem(a); part != c.part || left != c.left {
			t.Errorf("a limit of %s with %d held: a part of %d, %d left; want %d and %d", c.max, c.held, part, left, c.part, c.left)
		}
	}
}

// #926: a step of an app that fails while the kernel ends a process of its slice because the app's part is full says so,
// for EFFECT_FAILED{memory}. A failure of its own doesn't, nor does one for which the whole box was out of RAM, and a
// step that works in spite of a kill is no failure.
func TestInPart(t *testing.T) {
	s, a := &server{}, accounts.App{M: 7}
	s.cfg.Tasks.Cgroup = t.TempDir()
	setPart(t, s, a, "75497472", 20<<20)
	oomEvent(t, s, a, true, true) // one before the step is not the step's
	own := errors.New("exit status 1")
	for _, c := range []struct {
		name         string
		full, killed bool
		err          error
		want         string
	}{
		{"the part is full", true, true, own, "exit status 1: the kernel ended it, as the app's part of RAM is full (72 MiB)"},
		{"a failure of its own", false, false, own, "exit status 1"},
		{"the whole box is out of RAM", false, true, own, "exit status 1"},
		{"a full part, but nothing ended", true, false, own, "exit status 1"},
		{"a kill the step outlived", true, true, nil, ""},
	} {
		err := s.inPart(a, func() error { oomEvent(t, s, a, c.full, c.killed); return c.err })
		got, what := "", map[bool]string{true: "memory"}[c.full && c.killed && c.err != nil]
		if err != nil {
			got = err.Error()
		}
		if got != c.want || failWhat(err) != what || c.err != nil && !errors.Is(err, own) {
			t.Errorf("%s: %q, what %q", c.name, got, failWhat(err))
		}
	}
}

// #926: podman runs as an app only while the app's part has at least 8 MiB left: the login session of the call would
// otherwise have the kernel end the app. A new app has no slice yet, and no limit.
func TestCallRoom(t *testing.T) {
	s, a, ran := &server{}, accounts.App{M: 7}, 0
	s.cfg.Tasks.Cgroup = t.TempDir()
	s.podman = func(context.Context, accounts.App, string, io.Writer, ...string) error { ran++; return nil }
	call := func() error { return s.podmanFn()(context.Background(), a, "", nil, "load") }
	must(t, call())
	setPart(t, s, a, "75497472", 64<<20)
	must(t, call())
	setPart(t, s, a, "75497472", 64<<20+1)
	if err := call(); err == nil || err.Error() != "podman load as app-7: not started, as the app's part of RAM is full (7 of 72 MiB left)" || failWhat(err) != "memory" || ran != 2 {
		t.Errorf("%v, what %q, %d calls ran", err, failWhat(err), ran)
	}
}

// #926: while a step runs in an app's part, the app's slice has a memory.high a sixteenth of the part below it, at
// most 64 MiB, so a podman call that writes faster than the disk waits for it. After the step the slice has none again, also
// when it failed. A slice with no part gets none. rootd never waits in the write.
func TestInPartHigh(t *testing.T) {
	s, a := &server{}, accounts.App{M: 7}
	s.cfg.Tasks.Cgroup = t.TempDir()
	high := func() string {
		b, _ := os.ReadFile(filepath.Join(s.appSlice(a), "memory.high"))
		return strings.TrimSpace(string(b))
	}
	for _, c := range []struct{ max, during string }{
		{"max", "max"}, {"75497472", "70778880"}, {"536870912", "503316480"}, {"2147483648", "2080374784"},
	} {
		setPart(t, s, a, c.max, 20<<20)
		for _, want := range []error{nil, errors.New("exit status 1")} {
			var during string
			if err := s.inPart(a, func() error { during = high(); return want }); err != want || during != c.during || high() != "max" {
				t.Errorf("a part of %s: memory.high %q during the step, %q after it (%v); want %q and max", c.max, during, high(), err, c.during)
			}
		}
	}
	// the write never waits: O_NONBLOCK, without which the open of a pipe that nobody reads would wait too
	p, done := filepath.Join(s.appSlice(a), "memory.high"), make(chan bool)
	must(t, os.Remove(p), syscall.Mkfifo(p, 0o600))
	go func() { s.partHigh(a, "max"); close(done) }()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("the write of a memory.high waits")
	}
}

// #748: a build's stdout and stderr reach its log through one pipe, so one goroutine writes the log. With two pipes
// os/exec copies each in a goroutine of its own, and a RUN that writes to both near the log's cap drove it below zero.
func TestRunPodmanOneWriter(t *testing.T) {
	bin := t.TempDir()
	// systemd-run's stand-in: 4 MiB on stdout and on stderr at once
	must(t, os.WriteFile(filepath.Join(bin, "systemd-run"), []byte("#!/bin/sh\nhead -c 4194304 /dev/zero >&2 &\nhead -c 4194304 /dev/zero\nwait\n"), 0o755))
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	var in atomic.Int32
	var n atomic.Int64
	var two atomic.Bool
	w := writeFunc(func(b []byte) (int, error) {
		if in.Add(1) > 1 {
			two.Store(true)
		}
		time.Sleep(100 * time.Microsecond)
		n.Add(int64(len(b)))
		in.Add(-1)
		return len(b), nil
	})
	s := &server{}
	s.cfg.Tasks.Cgroup = bin // no slice in it
	if err := s.runPodman(context.Background(), accounts.App{M: 7}, "agentbox-build-pnd_1", w, "build"); err != nil {
		t.Fatal(err)
	}
	if two.Load() || n.Load() != 8<<20 {
		t.Errorf("two writes at once %v, %d bytes", two.Load(), n.Load())
	}
}

// #926: a podman call has what the app's part has left as its own limit. The error of one that fails ends with its stderr,
// or with its exit status if that is empty, as a build's is: it goes to the build's log.
func TestRunPodmanLimit(t *testing.T) {
	s, a, bin := &server{}, accounts.App{M: 7}, t.TempDir()
	s.cfg.Tasks.Cgroup = t.TempDir()
	setPart(t, s, a, "75497472", 20<<20)
	must(t, os.WriteFile(filepath.Join(bin, "systemd-run"), []byte("#!/bin/sh\necho \"$*\"\nprintf %s \"$STDERR\" >&2\nexit 3\n"), 0o755))
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	for stderr, want := range map[string]string{"": "podman load as app-7: exit status 3", "Error: no room\n": "podman load as app-7: exit status 3: Error: no room"} {
		t.Setenv("STDERR", stderr)
		var out strings.Builder
		if err := s.runPodman(context.Background(), a, "", &out, "load"); err == nil || err.Error() != want || !strings.Contains(out.String(), " MemoryMax=54525952 ") {
			t.Errorf("%v, want %q: %s", err, want, out.String())
		}
	}
}

// #748: agent.remove's retire drops what its apps kept in CAS, the deployed context and the previous one: no app of a
// retired agent ever runs again, and a holder no row frees would keep its context for good.
func TestDeployRetireHolders(t *testing.T) {
	g := newBuildRig(t)
	_, b1, rep := g.approved(t, "web", "ctx")
	g.context(t, "v2", map[string]string{"run": "#!/bin/sh\necho v2\n"})
	_, b2, rep2 := g.approved(t, "web", "v2")
	if rep["ok"] != true || rep2["ok"] != true || len(g.holders(t, b1["casDigest"].(string))) != 1 || len(g.holders(t, b2["casDigest"].(string))) != 1 {
		t.Fatalf("two deploys: %v %v, holders %v %v", rep, rep2, g.holders(t, b1["casDigest"].(string)), g.holders(t, b2["casDigest"].(string)))
	}
	if _, err := accounts.Retire(g.s.db, "claude", time.Now(), retireRows("claude")); err != nil {
		t.Fatal(err)
	}
	if h1, h2 := g.holders(t, b1["casDigest"].(string)), g.holders(t, b2["casDigest"].(string)); len(h1)+len(h2) != 0 {
		t.Errorf("after agent.remove: holders %v and %v", h1, h2)
	}
}
