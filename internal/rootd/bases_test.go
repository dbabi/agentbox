package rootd

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"agentbox/internal/image"
	"agentbox/internal/image/pull"
	"agentbox/internal/ops"
	"agentbox/internal/task"
)

func shaOf(b []byte) string { h := sha256.Sum256(b); return "sha256:" + hex.EncodeToString(h[:]) }

// baseLayout writes into dir a small base's layout as a pull unit leaves it: image.Build's blobs, an OCI index that
// names its manifest for this box's architecture, and index.json naming it as BaseName does. It returns the ref that
// pins the index.
func baseLayout(t *testing.T, dir string, cfg image.Config, layers ...[]byte) image.Ref {
	t.Helper()
	if cfg.Architecture == "" {
		cfg.Architecture, cfg.OS = runtime.GOARCH, "linux"
	}
	tr := tar.NewReader(bytes.NewReader(image.Build(layers, cfg, "x")))
	os.MkdirAll(filepath.Join(dir, "blobs/sha256"), 0o755)
	for {
		h, err := tr.Next()
		if err != nil {
			break
		}
		var b bytes.Buffer
		b.ReadFrom(tr)
		os.WriteFile(filepath.Join(dir, h.Name), b.Bytes(), 0o644)
	}
	var x struct {
		Manifests []struct {
			Digest string
			Size   int64
		}
	}
	b, _ := os.ReadFile(filepath.Join(dir, "index.json"))
	if err := json.Unmarshal(b, &x); err != nil || len(x.Manifests) != 1 {
		t.Fatal(err)
	}
	m := x.Manifests[0]
	idx := fmt.Appendf(nil, `{"schemaVersion":2,"mediaType":"application/vnd.oci.image.index.v1+json","manifests":[{"mediaType":"application/vnd.oci.image.manifest.v1+json","digest":%q,"size":%d,"platform":{"architecture":%q,"os":"linux"}}]}`,
		m.Digest, m.Size, runtime.GOARCH)
	os.WriteFile(filepath.Join(dir, "blobs/sha256", strings.TrimPrefix(shaOf(idx), "sha256:")), idx, 0o644)
	r := image.Ref{Registry: "registry.example", Repo: "gate/base", Tag: "1", Digest: shaOf(idx)}
	os.WriteFile(filepath.Join(dir, "index.json"), image.LayoutIndex(r, m.Digest, m.Size), 0o644)
	return r
}

func baseLayer(names ...string) []byte {
	var b bytes.Buffer
	tw := tar.NewWriter(&b)
	for _, n := range names {
		tw.WriteHeader(&tar.Header{Name: n, Typeflag: tar.TypeReg, Mode: 0o644, Size: int64(len(n))})
		tw.Write([]byte(n))
	}
	tw.Close()
	return b.Bytes()
}

func copyDir(t *testing.T, from, to string) {
	t.Helper()
	filepath.WalkDir(from, func(p string, d os.DirEntry, err error) error {
		rel, _ := filepath.Rel(from, p)
		if d.IsDir() {
			return os.MkdirAll(filepath.Join(to, rel), 0o755)
		}
		b, _ := os.ReadFile(p)
		return os.WriteFile(filepath.Join(to, rel), b, 0o644)
	})
}

// baseRig is a gitRig whose rootd keeps its bases in the test's dirs. Its pull units are fakes: each copies the
// layout served[ref] into the unit's dir, or fails with fail[ref] after writing refused[ref] there, and units records
// each unit rootd started.
type baseRig struct {
	*gitRig
	list, dir, pulls string
	mu               sync.Mutex
	served           map[string]string // ref: a layout dir
	fail             map[string]error
	refused          map[string]string // ref: what the unit writes in refused.json
	units            []pull.Unit
	hold             chan struct{} // when set, a unit waits on it
}

func newBaseRig(t *testing.T) *baseRig {
	g := newGitRig(t)
	d := t.TempDir()
	os.MkdirAll(filepath.Join(d, "images"), 0o755)
	b := &baseRig{gitRig: g, list: filepath.Join(d, "control/apps/bases.list"), dir: filepath.Join(d, "images/bases"), pulls: filepath.Join(d, "images/pull"),
		served: map[string]string{}, fail: map[string]error{}, refused: map[string]string{}}
	g.s.cfg.BasesList, g.s.cfg.BasesDir, g.s.cfg.PullDir = b.list, b.dir, b.pulls
	g.s.basePull = func(ctx context.Context, u pull.Unit) error {
		b.mu.Lock()
		b.units = append(b.units, u)
		src, err, ref, hold := b.served[u.Ref.String()], b.fail[u.Ref.String()], b.refused[u.Ref.String()], b.hold
		b.mu.Unlock()
		if hold != nil {
			<-hold
		}
		if ref != "" {
			os.WriteFile(filepath.Join(u.Work, pull.Refusal), []byte(ref), 0o600)
		}
		if err != nil {
			return err
		}
		copyDir(t, src, u.Work)
		return nil
	}
	g.s.stopPulls = func() error { return nil }
	uid, gid := os.Getuid(), os.Getgid()
	old := pullUser
	pullUser = func() (int, int, error) { return uid, gid, nil }
	t.Cleanup(func() { pullUser = old })
	g.s.ensureBases()
	return b
}

// serve makes a base the fake registry serves, a layout of layers with cfg, and returns its ref.
func (b *baseRig) serve(t *testing.T, cfg image.Config, layers ...[]byte) image.Ref {
	d := t.TempDir()
	r := baseLayout(t, d, cfg, layers...)
	b.mu.Lock()
	b.served[r.String()] = d
	b.mu.Unlock()
	return r
}

func (b *baseRig) admin(op string, ref string) reply {
	args, _ := json.Marshal(map[string]any{"ref": ref})
	if ref == "" {
		args = nil
	}
	return b.s.admin(request{Op: op, Args: args}, peer{})
}

func (b *baseRig) listed() string { l, _ := os.ReadFile(b.list); return string(l) }

// leftovers are the files a pull may not leave: its dirs and half-written archives.
func (b *baseRig) leftovers() []string {
	var out []string
	for _, d := range []string{b.pulls, b.dir} {
		ents, _ := os.ReadDir(d)
		for _, e := range ents {
			if d == b.pulls || strings.HasPrefix(e.Name(), ".new-") {
				out = append(out, e.Name())
			}
		}
	}
	return out
}

// A start with no bases.list writes the release's own base, and the dirs root 0700; one with a list keeps it; with no
// data/images, a start makes no dir there.
func TestEnsureBases(t *testing.T) {
	b := newBaseRig(t)
	if b.listed() != task.Base+"\n" {
		t.Errorf("bases.list %q", b.listed())
	}
	for _, d := range []string{b.dir, b.pulls} {
		if fi, err := os.Stat(d); err != nil || fi.Mode().Perm() != 0o700 {
			t.Errorf("%s: %v %v", d, fi, err)
		}
	}
	os.WriteFile(b.list, []byte("r.example/a@sha256:"+strings.Repeat("a", 64)+"\n"), 0o600)
	b.s.ensureBases()
	if !strings.HasPrefix(b.listed(), "r.example/a@") {
		t.Errorf("a start replaced bases.list: %q", b.listed())
	}
	d := t.TempDir()
	s := &server{cfg: Config{BasesList: filepath.Join(d, "c/apps/bases.list"), BasesDir: filepath.Join(d, "images/bases"), PullDir: filepath.Join(d, "images/pull")}}
	s.ensureBases()
	if _, err := os.Stat(filepath.Join(d, "images")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("no data/images, but a start made %s: %v", filepath.Join(d, "images"), err)
	}
	if l, _ := os.ReadFile(s.cfg.BasesList); string(l) != task.Base+"\n" {
		t.Errorf("no data/images: bases.list %q", l)
	}
	// readBases refuses a list rootd did not write: unsorted, a repeat, a bad ref, over 16
	h := func(c string) string { return "r.example/a@sha256:" + strings.Repeat(c, 64) }
	for _, l := range []string{h("b") + "\n" + h("a") + "\n", h("a") + "\n" + h("a") + "\n", "x\n", "\n"} {
		os.WriteFile(b.list, []byte(l), 0o600)
		if _, err := readBases(b.list); err == nil {
			t.Errorf("bases.list %q read", l)
		}
	}
	var many []string
	for i := range maxBases + 1 {
		many = append(many, fmt.Sprintf("r.example/a%02d@sha256:%s", i, strings.Repeat("a", 64)))
	}
	os.WriteFile(b.list, []byte(strings.Join(many, "\n")+"\n"), 0o600)
	if _, err := readBases(b.list); err == nil {
		t.Errorf("%d bases read", maxBases+1)
	}
}

// #173's gate in a unit test: apps.base.add pulls in a unit, then rootd writes the archive itself and checks it before
// the base is listed: a good base is kept root 0444 under its pinned digest, with its config digest beside it, and
// system.info names it; other bytes under a pinned layer digest, layers that miss the config's diff_ids and an ONBUILD
// each give their IMAGE_* code, leave no archive, no pull dir and no list line, and podman loads nothing.
func TestBaseAdd(t *testing.T) {
	b := newBaseRig(t)
	good := b.serve(t, image.Config{}, baseLayer("etc/hostname"))
	before := b.chain()
	rep := b.admin("apps.base.add", good.String())
	if rep["ok"] != true || rep["state"] != "ready" || !strings.HasPrefix(fmt.Sprint(rep["config"]), "sha256:") {
		t.Fatalf("add: %v", rep)
	}
	recs := strings.TrimPrefix(b.chain(), before)
	if !strings.Contains(recs, `"type":"INTENT"`) || !strings.Contains(recs, `"name":"apps.base.add"`) || !strings.Contains(recs, `"status":"executed"`) ||
		!strings.Contains(recs, good.String()) {
		t.Errorf("audit records %s", recs)
	}
	if want := task.Base + "\n" + good.String() + "\n"; b.listed() != want && b.listed() != good.String()+"\n"+task.Base+"\n" {
		t.Errorf("bases.list %q", b.listed())
	}
	if l, _ := readBases(b.list); !slices.IsSortedFunc(l, cmpRef) || len(l) != 2 {
		t.Errorf("bases.list %q", b.listed())
	}
	fi, err := os.Stat(filepath.Join(b.dir, good.Hex()+".tar"))
	cfg, _ := os.ReadFile(filepath.Join(b.dir, good.Hex()+".config"))
	if err != nil || fi.Mode().Perm() != 0o444 || string(cfg) != fmt.Sprint(rep["config"])+"\n" {
		t.Errorf("the archive %v %v, its config %q", fi, err, cfg)
	}
	if got, err := image.ArchiveCheck(filepath.Join(b.dir, good.Hex()+".tar")); err != nil || got+"\n" != string(cfg) {
		t.Errorf("the kept archive: %s %v", got, err)
	}
	if l := b.leftovers(); len(l) != 0 {
		t.Errorf("left %q", l)
	}
	u := b.units[0]
	if exe, _ := os.Executable(); u.Ref != good || u.Arch != runtime.GOARCH || u.Exe != exe || filepath.Dir(u.Work) != b.pulls || u.Test != "" {
		t.Errorf("unit %+v", u)
	}
	if _, err := u.Argv(); err != nil {
		t.Errorf("the unit's argv: %v", err)
	}
	// the same base again: ready, and nothing runs or is audited
	n, chain := len(b.units), b.chain()
	if rep := b.admin("apps.base.add", good.String()); rep["ok"] != true || len(b.units) != n || b.chain() != chain {
		t.Errorf("a second add: %v, %d units", rep, len(b.units)-n)
	}
	info := b.op("system.info", map[string]any{})
	res, _ := info["result"].(map[string]any)
	if info["ok"] != true || res["arch"] != runtime.GOARCH || res["release"] != "0.6.0" || fmt.Sprint(res["appBases"]) != "["+good.String()+"]" {
		t.Errorf("system.info %v", info)
	}
	if line, _ := json.Marshal(map[string]any{"opId": "", "result": res}); !ops.KindBases.Valid(res["appBases"]) || !inTaskOK("system.info", line) {
		t.Errorf("system.info's result %s fails the in-task check", line)
	}

	// crafted bases from the gate registry: each refused with its code, and nothing kept
	for name, c := range map[string]struct {
		make func(dir string) image.Ref
		want string
	}{
		"other bytes under a pinned layer digest": {func(dir string) image.Ref {
			layer := baseLayer("etc/swapped")
			r := baseLayout(t, dir, image.Config{}, layer)
			os.WriteFile(filepath.Join(dir, "blobs/sha256", strings.TrimPrefix(shaOf(layer), "sha256:")), baseLayer("etc/shadow"), 0o644)
			return r
		}, image.BlobMismatch},
		"a manifest other than the pinned index's": {func(dir string) image.Ref {
			r := baseLayout(t, dir, image.Config{}, baseLayer("etc/pinned"))
			o := t.TempDir()
			baseLayout(t, o, image.Config{}, baseLayer("etc/other"))
			copyDir(t, filepath.Join(o, "blobs"), filepath.Join(dir, "blobs"))
			os.WriteFile(filepath.Join(dir, "index.json"), image.LayoutIndex(r, digestOfManifest(t, o), sizeOfManifest(t, o)), 0o644)
			return r
		}, image.BlobMismatch},
	} {
		d := t.TempDir()
		r := c.make(d)
		b.served[r.String()] = d
		chain := b.chain()
		rep := b.admin("apps.base.add", r.String())
		if rep["ok"] != false || rep["code"] != c.want {
			t.Errorf("%s: %v, want %s", name, rep, c.want)
		}
		if strings.Contains(b.listed(), r.String()) || b.s.baseReady(r) != "" || len(b.leftovers()) != 0 {
			t.Errorf("%s: listed %q, ready %q, left %q", name, b.listed(), b.s.baseReady(r), b.leftovers())
		}
		if _, err := os.Stat(filepath.Join(b.dir, r.Hex()+".tar")); err == nil {
			t.Errorf("%s: an archive is kept", name)
		}
		if recs := strings.TrimPrefix(b.chain(), chain); !strings.Contains(recs, `"status":"failed"`) {
			t.Errorf("%s: audit records %s", name, recs)
		}
	}
	// the unit's own typed refusal: its code in the reply; a code that is none of image's, or a refused.json that is a
	// symlink, is no code
	onbuild := image.Ref{Registry: "registry.example", Repo: "gate/onbuild", Digest: shaOf([]byte("onbuild"))}
	for refusal, want := range map[string]string{`{"code":"IMAGE_CONFIG","detail":"\"OnBuild\" in \"config\"\u001b[2J"}`: image.ConfigKey,
		`{"code":"ROOT_PLEASE","detail":"x"}`: "", `not json`: ""} {
		b.refused[onbuild.String()], b.fail[onbuild.String()] = refusal, errors.New("exit status 1")
		rep := b.admin("apps.base.add", onbuild.String())
		if rep["ok"] != false || (rep["code"] != nil) != (want != "") || want != "" && rep["code"] != want || strings.Contains(fmt.Sprint(rep["error"]), "\x1b") {
			t.Errorf("refused.json %s: %v", refusal, rep)
		}
	}
	// the cap
	os.WriteFile(b.list, nil, 0o600)
	var refs []image.Ref
	for i := range maxBases {
		refs = append(refs, image.Ref{Registry: "r.example", Repo: fmt.Sprintf("a%02d", i), Digest: good.Digest})
	}
	writeBases(b.list, refs)
	if rep := b.admin("apps.base.add", good.String()); rep["ok"] != false || !strings.Contains(fmt.Sprint(rep["error"]), "at most 16") {
		t.Errorf("a 17th base: %v", rep)
	}
	// a ref outside the grammar, and the fence
	if rep := b.admin("apps.base.add", "ubuntu:26.04"); rep["ok"] != false {
		t.Errorf("a bad ref: %v", rep)
	}
	b.s.fenced.Store(true)
	if rep := b.admin("apps.base.add", good.String()); rep["ok"] != false || rep["reason"] != "quota_fence" {
		t.Errorf("fenced: %v", rep)
	}
	b.s.fenced.Store(false)
}

func digestOfManifest(t *testing.T, dir string) string {
	var x struct{ Manifests []struct{ Digest string } }
	bs, _ := os.ReadFile(filepath.Join(dir, "index.json"))
	json.Unmarshal(bs, &x)
	return x.Manifests[0].Digest
}

func sizeOfManifest(t *testing.T, dir string) int64 {
	var x struct{ Manifests []struct{ Size int64 } }
	bs, _ := os.ReadFile(filepath.Join(dir, "index.json"))
	json.Unmarshal(bs, &x)
	return x.Manifests[0].Size
}

// The config refusals reach rootd's own check too: an ONBUILD, a label outside the allowlist, layers that miss the
// config's diff_ids, a name over the bound, a whiteout that names no entry (#816), a file at the layer's root (#873).
func TestBaseRefusals(t *testing.T) {
	b := newBaseRig(t)
	for name, c := range map[string]struct {
		cfg    image.Config
		layers [][]byte
		edit   func(dir string)
		want   string
	}{
		"a label outside the allowlist": {cfg: image.Config{Config: image.RunConfig{Labels: map[string]string{"io.containers.seccomp.profile": "x"}}},
			layers: [][]byte{baseLayer("etc/x")}, want: image.Label},
		"a name over 64 components":      {layers: [][]byte{baseLayer(strings.Repeat("a/", 64) + "a")}, want: image.LayerName},
		"a whiteout that names no entry": {layers: [][]byte{baseLayer("etc/x", "etc/.wh.")}, want: image.LayerName},
		"a file at the layer's root":     {layers: [][]byte{baseLayer("etc/x", ".")}, want: image.LayerName},
		"layers that miss the config's diff_ids": {layers: [][]byte{baseLayer("etc/x")}, edit: func(dir string) {
			// the config names another layer's diff_id, and the manifest, index and index.json follow it
			mutateConfig(t, dir, func(c map[string]any) { c["rootfs"].(map[string]any)["diff_ids"] = []any{shaOf([]byte("x"))} })
		}, want: image.BlobMismatch},
		"an ONBUILD": {layers: [][]byte{baseLayer("etc/x")}, edit: func(dir string) {
			mutateConfig(t, dir, func(c map[string]any) { c["config"].(map[string]any)["OnBuild"] = []any{"RUN id"} })
		}, want: image.ConfigKey},
	} {
		d := t.TempDir()
		r := baseLayout(t, d, c.cfg, c.layers...)
		if c.edit != nil {
			c.edit(d)
			r = repin(t, d)
		}
		b.served[r.String()] = d
		if rep := b.admin("apps.base.add", r.String()); rep["code"] != c.want {
			t.Errorf("%s: %v, want %s", name, rep, c.want)
		}
		if len(b.leftovers()) != 0 || b.s.baseReady(r) != "" {
			t.Errorf("%s: left %q", name, b.leftovers())
		}
	}
}

// mutateConfig edits the layout's config and rewrites its manifest, which names the config's new digest.
func mutateConfig(t *testing.T, dir string, f func(map[string]any)) {
	read := func(d string) []byte {
		bs, err := os.ReadFile(filepath.Join(dir, "blobs/sha256", strings.TrimPrefix(d, "sha256:")))
		if err != nil {
			t.Fatal(err)
		}
		return bs
	}
	put := func(bs []byte) string {
		os.WriteFile(filepath.Join(dir, "blobs/sha256", strings.TrimPrefix(shaOf(bs), "sha256:")), bs, 0o644)
		return shaOf(bs)
	}
	var m map[string]any
	json.Unmarshal(read(digestOfManifest(t, dir)), &m)
	var c map[string]any
	json.Unmarshal(read(m["config"].(map[string]any)["digest"].(string)), &c)
	f(c)
	cb, _ := json.Marshal(c)
	m["config"].(map[string]any)["digest"], m["config"].(map[string]any)["size"] = put(cb), len(cb)
	mb, _ := json.Marshal(m)
	os.WriteFile(filepath.Join(dir, "index.json"), image.LayoutIndex(image.Ref{Digest: shaOf([]byte("tmp"))}, put(mb), int64(len(mb))), 0o644)
}

// repin writes a new index naming the layout's manifest, and index.json naming it for that index's ref.
func repin(t *testing.T, dir string) image.Ref {
	md, ms := digestOfManifest(t, dir), sizeOfManifest(t, dir)
	idx := fmt.Appendf(nil, `{"schemaVersion":2,"mediaType":"application/vnd.oci.image.index.v1+json","manifests":[{"mediaType":"application/vnd.oci.image.manifest.v1+json","digest":%q,"size":%d,"platform":{"architecture":%q,"os":"linux"}}]}`,
		md, ms, runtime.GOARCH)
	os.WriteFile(filepath.Join(dir, "blobs/sha256", strings.TrimPrefix(shaOf(idx), "sha256:")), idx, 0o644)
	r := image.Ref{Registry: "registry.example", Repo: "gate/base", Digest: shaOf(idx)}
	os.WriteFile(filepath.Join(dir, "index.json"), image.LayoutIndex(r, md, ms), 0o644)
	return r
}

// apps.base.remove keeps the release's own base and unlists another, deleting its archive unless another line pins
// the same digest; apps.base.list shows each state.
func TestBaseRemoveList(t *testing.T) {
	b := newBaseRig(t)
	if rep := b.admin("apps.base.remove", task.Base); rep["ok"] != false || !strings.Contains(fmt.Sprint(rep["error"]), "release's own base") {
		t.Errorf("removing the release's base: %v", rep)
	}
	good := b.serve(t, image.Config{}, baseLayer("etc/hostname"))
	b.admin("apps.base.add", good.String())
	twin := good
	twin.Registry = "mirror.example"
	b.served[twin.String()] = b.served[good.String()]
	if rep := b.admin("apps.base.add", twin.String()); rep["ok"] != true {
		t.Fatal(rep)
	}
	b.fail[task.Base] = errors.New("no network")
	b.s.pullMissing(context.Background())
	l := b.s.baseList()
	bases, _ := l["bases"].([]map[string]any)
	states := map[string]string{}
	for _, x := range bases {
		states[fmt.Sprint(x["ref"])] = fmt.Sprint(x["state"])
		if x["ref"] == task.Base && (x["release"] != true || !strings.Contains(fmt.Sprint(x["error"]), "no network")) {
			t.Errorf("the release's base: %v", x)
		}
	}
	if states[good.String()] != "ready" || states[twin.String()] != "ready" || states[task.Base] != "failed" || len(states) != 3 {
		t.Errorf("list %v", l)
	}
	chain := b.chain()
	if rep := b.admin("apps.base.remove", good.String()); rep["ok"] != true || strings.Contains(b.listed(), good.String()) {
		t.Errorf("remove: %v, list %q", rep, b.listed())
	}
	if recs := strings.TrimPrefix(b.chain(), chain); !strings.Contains(recs, `"name":"apps.base.remove"`) || !strings.Contains(recs, `"status":"executed"`) {
		t.Errorf("audit records %s", recs)
	}
	if b.s.baseReady(twin) == "" {
		t.Error("the twin's archive went with the first line")
	}
	b.admin("apps.base.remove", twin.String())
	if _, err := os.Stat(filepath.Join(b.dir, good.Hex()+".tar")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the last line pinning the digest went, but its archive stays: %v", err)
	}
	if rep := b.admin("apps.base.remove", twin.String()); rep["reason"] != "not_found" {
		t.Errorf("not listed: %v", rep)
	}
	// a pull that runs shows as pulling, and system.info names no base it has not checked
	b.hold = make(chan struct{})
	slow := b.serve(t, image.Config{}, baseLayer("etc/slow"))
	done := make(chan reply)
	go func() { done <- b.admin("apps.base.add", slow.String()) }()
	pulling := func() string { b.s.bases.mu.Lock(); defer b.s.bases.mu.Unlock(); return b.s.bases.pulling }
	for pulling() == "" {
		time.Sleep(time.Millisecond)
	}
	if p := pulling(); p != slow.String() || slices.Contains(b.s.readyBases(), any(slow.String())) {
		t.Errorf("pulling %q, appBases %v", p, b.s.readyBases())
	}
	close(b.hold)
	if rep := <-done; rep["ok"] != true {
		t.Error(rep)
	}
}

// The hourly pass pulls only the listed bases with no archive, and tries a failed one again next time; a start's
// sweep stops an earlier rootd's units and drops what they left.
func TestPullMissing(t *testing.T) {
	b := newBaseRig(t)
	good := b.serve(t, image.Config{}, baseLayer("etc/hostname"))
	b.fail[task.Base] = errors.New("registry-1.docker.io: no route")
	writeBases(b.list, []image.Ref{good, mustRef(t, task.Base)})
	b.s.pullMissing(context.Background())
	if b.s.baseReady(good) == "" || len(b.units) != 2 {
		t.Fatalf("%d units, good ready %q", len(b.units), b.s.baseReady(good))
	}
	b.s.pullMissing(context.Background())
	if len(b.units) != 3 || b.units[2].Ref.String() != task.Base {
		t.Errorf("the second pass ran %q", b.units[2:])
	}
	os.MkdirAll(filepath.Join(b.pulls, "b0011223344556677/blobs"), 0o755)
	os.WriteFile(filepath.Join(b.dir, ".new-1.tar"), []byte("half"), 0o600)
	stopped := 0
	b.s.stopPulls = func() error { stopped++; return nil }
	b.s.sweepPulls()
	if stopped != 1 || len(b.leftovers()) != 0 || b.s.baseReady(good) == "" {
		t.Errorf("stopped %d, left %q", stopped, b.leftovers())
	}
	// rootd listens before the sweep: an add that came first keeps its unit and its dir, and the sweep runs after it
	var swept atomic.Int32
	b.s.stopPulls = func() error { swept.Add(1); return nil }
	late := b.serve(t, image.Config{}, baseLayer("etc/late"))
	b.hold = make(chan struct{})
	added := make(chan reply)
	go func() { added <- b.admin("apps.base.add", late.String()) }()
	for i := 0; len(b.leftovers()) == 0; i++ { // the add's pull dir
		if i == 500 {
			t.Fatal("the add made no pull dir")
		}
		time.Sleep(10 * time.Millisecond)
	}
	done := make(chan struct{})
	go func() { b.s.sweepPulls(); close(done) }()
	time.Sleep(100 * time.Millisecond)
	if swept.Load() != 0 || len(b.leftovers()) != 1 {
		t.Errorf("the sweep ran during an add: stopped %d, left %q", swept.Load(), b.leftovers())
	}
	b.mu.Lock()
	close(b.hold)
	b.hold = nil
	b.mu.Unlock()
	if rep := <-added; rep["ok"] != true {
		t.Errorf("the add: %v", rep)
	}
	<-done
	if swept.Load() != 1 || b.s.baseReady(late) == "" {
		t.Errorf("after the add: stopped %d, ready %q", swept.Load(), b.s.baseReady(late))
	}
	// the fence: no pull starts while it is up
	b.s.fenced.Store(true)
	n := len(b.units)
	b.s.pullMissing(context.Background())
	if len(b.units) != n {
		t.Error("a pull ran while the fence was up")
	}
	b.s.fenced.Store(false)
}

func mustRef(t *testing.T, s string) image.Ref {
	r, err := image.ParseRef(s)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

// The quota fence freezes the pull units' slice with the other writers inside 2/0.
func TestPullFreeze(t *testing.T) {
	g := newGitRig(t)
	g.s.cfg.Tasks.Cgroup = t.TempDir()
	d := filepath.Join(g.s.cfg.Tasks.Cgroup, "system.slice", pullSlice)
	os.MkdirAll(d, 0o755)
	os.WriteFile(filepath.Join(d, "cgroup.freeze"), []byte("0"), 0o644)
	g.s.freeze(true)
	if b, _ := os.ReadFile(filepath.Join(d, "cgroup.freeze")); string(b) != "1" {
		t.Errorf("the pull slice: %q", b)
	}
	if pullSlice != `system-osbuild\x2dpull.slice` {
		t.Error(pullSlice)
	}
}

// loadBase runs podman only on an archive ArchiveCheck passes with the config digest its pull kept, and checks that
// podman has the image under that digest after the load.
func TestLoadBase(t *testing.T) {
	d := t.TempDir()
	p := filepath.Join(d, "base.tar")
	os.WriteFile(p, image.Build([][]byte{baseLayer("etc/x")}, image.Config{Architecture: runtime.GOARCH, OS: "linux"}, "x"), 0o444)
	cfg, err := image.ArchiveCheck(p)
	if err != nil {
		t.Fatal(err)
	}
	var calls []string
	have := false
	podman := func(args ...string) error {
		calls = append(calls, strings.Join(args, " "))
		switch args[0] {
		case "load":
			have = true
		case "image":
			if !have {
				return errors.New("no such image")
			}
		}
		return nil
	}
	id := strings.TrimPrefix(cfg, "sha256:")
	if err := loadBase(p, cfg, podman); err != nil || strings.Join(calls, ";") != "image exists "+id+";load -q -i "+p+";image exists "+id {
		t.Errorf("%v: %q", err, calls)
	}
	calls = nil
	if err := loadBase(p, "sha256:"+strings.Repeat("0", 64), podman); err == nil || len(calls) != 0 {
		t.Errorf("another config digest: %v %q", err, calls)
	}
	os.WriteFile(filepath.Join(d, "bad.tar"), []byte("x"), 0o444)
	if err := loadBase(filepath.Join(d, "bad.tar"), cfg, podman); err == nil || len(calls) != 0 {
		t.Errorf("a bad archive: %v %q", err, calls)
	}
	ln := filepath.Join(d, "link.tar")
	os.Symlink(p, ln)
	if err := loadBase(ln, cfg, podman); err == nil || len(calls) != 0 {
		t.Errorf("a symlink: %v %q", err, calls)
	}
	have = false
	failing := func(args ...string) error {
		if args[0] == "load" {
			return nil // a load that puts no image there
		}
		return errors.New("no such image")
	}
	if err := loadBase(p, cfg, failing); err == nil {
		t.Error("a load that gave no image passed")
	}
}

// system.info is rootd's own read, with no INTENT: an empty appBases before any base is kept; Cedar's Deny and another
// policy set refuse it as they refuse app.status.
func TestSystemInfo(t *testing.T) {
	b := newBaseRig(t)
	chain := b.chain()
	rep := b.op("system.info", map[string]any{})
	res, _ := rep["result"].(map[string]any)
	if rep["ok"] != true || fmt.Sprint(res["appBases"]) != "[]" || b.chain() != chain {
		t.Errorf("%v, audit records %q", rep, strings.TrimPrefix(b.chain(), chain))
	}
	if line, _ := json.Marshal(map[string]any{"opId": "", "result": res}); !inTaskOK("system.info", line) {
		t.Errorf("the in-task check refuses %s", line)
	}
	den := ops.Deny(ops.DeniedPolicy, "", ops.Slots{Op: "system.info", By: "cedar", Rule: "cedar.custom"})
	dig := b.s.policy.Load().Digest()
	if d := denialOf(t, "system.info", map[string]any{}, b.cedarOp("system.info", map[string]any{}, "deny", "", &den, dig)); d.Code != ops.DeniedPolicy.String() {
		t.Errorf("Cedar's Deny: %+v", d)
	}
	if d := denialOf(t, "system.info", map[string]any{}, b.cedarOp("system.info", map[string]any{}, "run", "", nil, strings.Repeat("0", 64))); d.Code != ops.Busy.String() {
		t.Errorf("another policy set: %+v", d)
	}
	// Cedar never asks about a read: an Ask is refused as an op rootd can't run
	before := b.chain()
	if d := denialOf(t, "system.info", map[string]any{}, b.cedarOp("system.info", map[string]any{}, "ask", "review", nil, dig)); d.Code != ops.FloorNever.String() ||
		strings.Contains(strings.TrimPrefix(b.chain(), before), `"type":"INTENT"`) {
		t.Errorf("Cedar's Ask: %+v", d)
	}
}

func inTaskOK(op string, line []byte) bool { _, _, _, ok := ops.CheckResult(op, line); return ok }
