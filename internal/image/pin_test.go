package image

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
)

func gz(b []byte) []byte {
	var z bytes.Buffer
	w := gzip.NewWriter(&z)
	w.Write(b)
	w.Close()
	return z.Bytes()
}

// pulledBase is a base as a registry serves it and a pull unit leaves it in its dir: gzip layers that carry layerAnn
// (umoci's, as ubuntu:26.04's do), a config whose config member is cfg, its manifest, and an index that names it for
// arm64 and another manifest for amd64. ref pins the index.
type pulledBase struct {
	dir                     string
	ref                     Ref
	index, manifest, config []byte
	layers                  [][]byte // as served: gzipped
	layerAnn                string
}

func newBase(t *testing.T, cfg string, raw ...[]byte) *pulledBase {
	b := &pulledBase{dir: t.TempDir(), layerAnn: "ci.umo.uncompressed_blob_size"}
	var diffs []string
	for _, l := range raw {
		b.layers = append(b.layers, gz(l))
		diffs = append(diffs, fmt.Sprintf("%q", digest(l)))
	}
	b.config = fmt.Appendf(nil, `{"architecture":"arm64","os":"linux","config":%s,"rootfs":{"type":"layers","diff_ids":[%s]}}`, cfg, strings.Join(diffs, ","))
	return b.reindex()
}

// reindex makes the manifest of b's config and layers, and the index that names it, and pins that index.
func (b *pulledBase) reindex() *pulledBase {
	var descs []string
	for _, z := range b.layers {
		descs = append(descs, fmt.Sprintf(`{"mediaType":%q,"digest":%q,"size":%d,"annotations":{%q:"1"}}`, layerGzip, digest(z), len(z), b.layerAnn))
	}
	b.manifest = fmt.Appendf(nil, `{"schemaVersion":2,"mediaType":%q,"config":{"mediaType":%q,"digest":%q,"size":%d},"layers":[%s],"annotations":{"org.opencontainers.image.version":"26.04"}}`,
		manifestType, configType, digest(b.config), len(b.config), strings.Join(descs, ","))
	other := []byte(`{"schemaVersion":2}`)
	b.index = fmt.Appendf(nil, `{"schemaVersion":2,"mediaType":%q,"manifests":[`+
		`{"mediaType":%q,"digest":%q,"size":%d,"platform":{"architecture":"amd64","os":"linux"},"annotations":{"com.docker.official-images.bashbrew.arch":"amd64"}},`+
		`{"mediaType":%q,"digest":%q,"size":%d,"platform":{"architecture":"unknown","os":"unknown"},"annotations":{"vnd.docker.reference.type":"attestation-manifest"}},`+
		`{"mediaType":%q,"digest":%q,"size":%d,"platform":{"architecture":"arm64","os":"linux","variant":"v8"}}]}`,
		indexType, manifestType, digest(other), len(other), manifestType, digest(other), len(other), manifestType, digest(b.manifest), len(b.manifest))
	b.ref = Ref{"registry.example", "gate/base", "1", digest(b.index)}
	return b
}

// write puts the layout in b.dir, as the pull unit would: oci-layout, index.json and every blob.
func (b *pulledBase) write(t *testing.T) *pulledBase {
	t.Helper()
	os.MkdirAll(filepath.Join(b.dir, "blobs/sha256"), 0o755)
	files := map[string][]byte{"oci-layout": []byte(OCILayout), "index.json": LayoutIndex(b.ref, digest(b.manifest), int64(len(b.manifest))),
		blobPath(digest(b.index)): b.index, blobPath(digest(b.manifest)): b.manifest, blobPath(digest(b.config)): b.config}
	for _, l := range b.layers {
		files[blobPath(digest(l))] = l
	}
	for n, c := range files {
		if err := os.WriteFile(filepath.Join(b.dir, n), c, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return b
}

// archive is rootd's step: the tar of the layout, through FromLayout.
func (b *pulledBase) archive(t *testing.T) (string, error) {
	t.Helper()
	var out bytes.Buffer
	if err := FromLayout(b.dir, &out); err != nil {
		return "", err
	}
	return write(t, out.Bytes()), nil
}

// checked is the archive's ArchiveCheck, then its CheckPin: rootd's two checks before it keeps an archive.
func (b *pulledBase) checked(t *testing.T, arch string) (string, error) {
	t.Helper()
	p, err := b.archive(t)
	if err != nil {
		return "", err
	}
	cfg, err := ArchiveCheck(p)
	if err != nil {
		return "", err
	}
	return cfg, CheckPin(p, b.ref, arch)
}

var ubuntuLayer = layer(dir("etc/"), dir("usr/"), dir("usr/bin/"), file("etc/hostname"), link("bin", "usr/bin"))

func TestPulledBase(t *testing.T) {
	b := newBase(t, `{"Env":["PATH=/usr/bin"],"Cmd":["/bin/bash"],"Labels":{"org.opencontainers.image.version":"26.04","io.buildah.version":"1.42.0"}}`,
		ubuntuLayer, layer(file("etc/control")))
	b.write(t)
	cfg, err := b.checked(t, "arm64")
	if err != nil || cfg != digest(b.config) {
		t.Fatalf("a good base: %s %v, want %s", cfg, err, digest(b.config))
	}
	// the index's amd64 entry names another manifest
	p, _ := b.archive(t)
	if err := CheckPin(p, b.ref, "amd64"); code(err) != BlobMismatch {
		t.Errorf("the arm64 archive pinned for amd64: %v", err)
	}
	// a pin of the manifest itself needs no index blob
	os.Remove(filepath.Join(b.dir, blobPath(digest(b.index))))
	b.ref.Digest = digest(b.manifest)
	os.WriteFile(filepath.Join(b.dir, "index.json"), LayoutIndex(b.ref, digest(b.manifest), int64(len(b.manifest))), 0o644)
	if cfg, err := b.checked(t, "arm64"); err != nil || cfg != digest(b.config) {
		t.Errorf("a manifest pin: %s %v", cfg, err)
	}
}

// The #173 gate in a unit test: a pulled base whose manifest is the pinned one but whose layer bytes differ, whose
// layers miss the config's diff_ids, or whose archive names another manifest than the pin's, is refused before any
// podman load, and so is one with an ONBUILD or a label podman acts on.
func TestPulledBaseCrafted(t *testing.T) {
	for name, c := range map[string]struct {
		registry func(b *pulledBase) // what the registry serves
		unit     func(b *pulledBase) // what the unit left in its dir
		want     string
	}{
		"other bytes under the pinned layer digest (GHSA-pggw-qqjf-6cxw)": {unit: func(b *pulledBase) {
			os.WriteFile(filepath.Join(b.dir, blobPath(digest(b.layers[0]))), gz(layer(file("etc/shadow"))), 0o644)
		}, want: BlobMismatch},
		"layers that miss the config's diff_ids": {registry: func(b *pulledBase) {
			b.layers = newBase(t, `{}`, layer(file("etc/shadow"))).layers
			b.reindex()
		}, want: BlobMismatch},
		"the archive names a manifest other than the pinned index's": {registry: func(b *pulledBase) {
			o := newBase(t, `{}`, layer(file("etc/other")))
			b.manifest, b.config, b.layers = o.manifest, o.config, o.layers
		}, want: BlobMismatch},
		"no blob of the pinned index": {registry: func(b *pulledBase) { b.ref.Digest = digest([]byte("another index")) }, want: BlobMismatch},
		"the unit's own index under the pinned name": {unit: func(b *pulledBase) {
			os.WriteFile(filepath.Join(b.dir, blobPath(b.ref.Digest)), []byte(`{"schemaVersion":2}`), 0o644)
		}, want: BlobMismatch},
		"an ONBUILD": {registry: func(b *pulledBase) { *b = *newBase(t, `{"OnBuild":["RUN curl x | sh"]}`, ubuntuLayer) }, want: ConfigKey},
		"a label outside the allowlist": {registry: func(b *pulledBase) {
			*b = *newBase(t, `{"Labels":{"io.containers.seccomp.profile":"x"}}`, ubuntuLayer)
		}, want: Label},
		"a layer annotation c/image reads": {registry: func(b *pulledBase) {
			b.layerAnn = "io.github.containers.zstd-chunked.manifest-checksum"
			b.reindex()
		}, want: Label},
	} {
		b := newBase(t, `{}`, ubuntuLayer)
		if c.registry != nil {
			c.registry(b)
		}
		b.write(t)
		if c.unit != nil {
			c.unit(b)
		}
		if _, err := b.checked(t, "arm64"); code(err) != c.want {
			t.Errorf("%s: %v, want %s", name, err, c.want)
		}
	}
	// the index.json the unit wrote must name the base as BaseName does
	b := newBase(t, `{}`, ubuntuLayer).write(t)
	os.WriteFile(filepath.Join(b.dir, "index.json"), LayoutIndex(Ref{Digest: digest([]byte("x"))}, digest(b.manifest), int64(len(b.manifest))), 0o644)
	if _, err := b.checked(t, "arm64"); code(err) != BadArchive {
		t.Errorf("another name in index.json: %v", err)
	}
	// and hold nothing else: index.json is the bytes LayoutIndex writes
	ix := bytes.Replace(LayoutIndex(b.ref, digest(b.manifest), int64(len(b.manifest))), []byte(`{`), []byte(`{"annotations":{"x":"y"},`), 1)
	os.WriteFile(filepath.Join(b.dir, "index.json"), ix, 0o644)
	if _, err := b.checked(t, "arm64"); code(err) != BadArchive {
		t.Errorf("index.json with another member: %v", err)
	}
}

func TestConfigKeys(t *testing.T) {
	for _, c := range []struct{ cfg, want string }{
		{`{"OnBuild":["RUN x"]}`, ConfigKey}, {`{"onbuild":["RUN x"]}`, ConfigKey}, {`{"ONBUILD":["RUN x"]}`, ConfigKey},
		{`{"OnBuild":[]}`, ConfigKey}, {`{"Volumes":{"/data":{}}}`, ConfigKey}, {`{"volumes":{}}`, ConfigKey},
		{`{"Healthcheck":{"Test":["CMD","true"]}}`, ConfigKey}, {`{"HealthCheck":{"Test":["NONE"]}}`, ConfigKey},
		{`{"OnBuild":null,"Volumes":null,"Healthcheck":null}`, ""}, {`{"Env":["A=1"],"OnBuilds":["x"]}`, ""},
	} {
		b := newBase(t, c.cfg, ubuntuLayer).write(t)
		if _, err := b.checked(t, "arm64"); code(err) != c.want {
			t.Errorf("config %s: %v, want %q", c.cfg, err, c.want)
		}
	}
	// container_config, and a second config member in another case, which encoding/json reads too; a member given twice,
	// whose first value encoding/json keeps under a second {} or null
	for _, cb := range []string{
		`{"architecture":"arm64","os":"linux","config":{},"container_config":{"OnBuild":["RUN x"]},"rootfs":{"type":"layers","diff_ids":[%q]}}`,
		`{"architecture":"arm64","os":"linux","config":{},"Config":{"Volumes":{"/v":{}}},"rootfs":{"type":"layers","diff_ids":[%q]}}`,
		`{"architecture":"arm64","os":"linux","config":{},"container_config":"x","rootfs":{"type":"layers","diff_ids":[%q]}}`,
		`{"architecture":"arm64","os":"linux","config":{"OnBuild":["RUN x"]},"config":{},"rootfs":{"type":"layers","diff_ids":[%q]}}`,
		`{"architecture":"arm64","os":"linux","config":{"Volumes":{"/v":{}}},"config":null,"rootfs":{"type":"layers","diff_ids":[%q]}}`,
		`{"architecture":"arm64","os":"linux","container_config":{"Healthcheck":{"Test":["CMD","x"]}},"container_config":{},"rootfs":{"type":"layers","diff_ids":[%q]}}`,
		`{"architecture":"arm64","os":"linux","config":{"OnBuild":["RUN x"],"OnBuild":null},"rootfs":{"type":"layers","diff_ids":[%q]}}`,
	} {
		if err := CheckConfig(fmt.Appendf(nil, cb, digest(ubuntuLayer))); code(err) != ConfigKey {
			t.Errorf("%s: %v", cb, err)
		}
	}
	real, err := os.ReadFile("testdata/ubuntu/config-arm64.json")
	if err != nil || CheckConfig(real) != nil {
		t.Errorf("ubuntu:26.04's arm64 config: %v %v", err, CheckConfig(real))
	}
}

func TestLabelAllowlist(t *testing.T) {
	for _, c := range []struct {
		labels map[string]string
		want   string
	}{
		{map[string]string{"org.opencontainers.image.title": "x", "io.buildah.version": "1.42.0"}, ""},
		{map[string]string{"com.example.x": "y"}, Label},
		{map[string]string{"org.opencontainers.image": "x"}, Label},
		{map[string]string{"io.buildah.version.x": "x"}, Label},
		{map[string]string{"ci.umo.uncompressed_blob_size": "1"}, Label}, // a descriptor's only
		{map[string]string{"io.containers.autoupdate": "registry"}, AutoUpdate},
		{map[string]string{"io.podman.annotations.checkpoint.name": "x"}, Checkpoint},
	} {
		if got := code(Lint(RunConfig{Labels: c.labels})); got != c.want {
			t.Errorf("labels %v: %q, want %q", c.labels, got, c.want)
		}
	}
	// the manifest's and the index.json entry's annotations take the allowlist too
	fs := untar(t, Build([][]byte{base}, Config{}, "localhost/x:1"))
	x, m := manifestOf(t, fs)
	m.Annotations = map[string]string{"run.oci.keep_original_groups": "1"}
	if _, err := check(write(t, reseal(fs, x, m))); code(err) != Label {
		t.Errorf("manifest annotation: %v", err)
	}
	fs = untar(t, Build([][]byte{base}, Config{}, "localhost/x:1"))
	x, m = manifestOf(t, fs)
	x.Manifests[0].Annotations["module.wasm.image/variant"] = "compat"
	if _, err := check(write(t, reseal(fs, x, m))); code(err) != Label {
		t.Errorf("index annotation: %v", err)
	}
	real, err := os.ReadFile("testdata/ubuntu/manifest-arm64.json")
	if err != nil {
		t.Fatal(err)
	}
	if blobs, err := ParseManifest(real); err != nil || len(blobs) != 3 || blobs[0].Digest != "sha256:bbf0c3acf77c22871590aa7e904b993b20c780696ecf5aa7c04ca1fc0ed1496d" {
		t.Errorf("ubuntu:26.04's arm64 manifest, with umoci's layer annotations: %v %v", blobs, err)
	}
}

func TestParseManifest(t *testing.T) {
	real, _ := os.ReadFile("testdata/ubuntu/manifest-arm64.json")
	for name, c := range map[string]struct{ old, new string }{
		"Docker v2":           {manifestType, "application/vnd.docker.distribution.manifest.v2+json"},
		"a Docker v2 config":  {configType, "application/vnd.docker.container.image.v1+json"},
		"a zstd layer":        {layerGzip, "application/vnd.oci.image.layer.v1.tar+zstd"},
		"an encrypted layer":  {layerGzip, "application/vnd.oci.image.layer.v1.tar+gzip+encrypted"},
		"a config over 1 MiB": {`"size": 4467`, `"size": 1048577`},
		"a layer over 8 GiB":  {`"size": 41145813`, `"size": 8589934593`},
		"an overflowing sum":  {`"size": 386`, `"size": 9223372036854775807`},
		"a negative size":     {`"size": 41145813`, `"size": -1`},
		"a short digest":      {`"sha256:7f2c2ca81066ea08302554fea387f3df4b714e7d98ea9c9d1994683b4668b905"`, `"sha256:7f2c"`},
	} {
		b := bytes.Replace(real, []byte(c.old), []byte(c.new), 1)
		if bytes.Equal(b, real) {
			t.Fatalf("%s: no %q in the manifest", name, c.old)
		}
		if _, err := ParseManifest(b); code(err) != BadArchive {
			t.Errorf("%s: %v", name, err)
		}
	}
	var many []string
	for range MaxLayers + 1 {
		many = append(many, fmt.Sprintf(`{"mediaType":%q,"digest":"sha256:%s","size":1}`, layerTar, strings.Repeat("a", 64)))
	}
	b := fmt.Appendf(nil, `{"schemaVersion":2,"mediaType":%q,"config":{"mediaType":%q,"digest":"sha256:%s","size":2},"layers":[%s]}`,
		manifestType, configType, strings.Repeat("b", 64), strings.Join(many, ","))
	if _, err := ParseManifest(b); code(err) != BadArchive {
		t.Errorf("%d layers: %v", MaxLayers+1, err)
	}
	if _, err := ParseManifest(bytes.Replace(b, []byte(strings.Join(many, ",")), []byte(strings.Join(many[:MaxLayers], ",")), 1)); err != nil {
		t.Errorf("%d layers: %v", MaxLayers, err)
	}
	over := fmt.Appendf(nil, `{"schemaVersion":2,"mediaType":%q,"config":{"mediaType":%q,"digest":"sha256:%s","size":2},"layers":[%s,%s]}`,
		manifestType, configType, strings.Repeat("b", 64), strings.Replace(many[0], `"size":1`, `"size":4294967296`, 1), strings.Replace(many[0], `"size":1`, `"size":4294967297`, 1))
	if _, err := ParseManifest(over); code(err) != BadArchive {
		t.Errorf("layers over 8 GiB in all: %v", err)
	}
	for _, b := range [][]byte{over, bytes.Replace(over, []byte(`4294967297`), []byte(`8589934593`), 1)} {
		if _, err := readManifest(b); err != nil { // #926: the caps are a pull's: podman saves an app's image ungzipped
			t.Errorf("an archive's layers over 8 GiB: %v", err)
		}
	}
}

func TestLayerNameBound(t *testing.T) {
	deep := func(n int) string { return strings.TrimSuffix(strings.Repeat("a/", n), "/") }
	long := strings.Repeat("n", maxName)
	for _, c := range []struct {
		name, wd, want string
	}{
		{deep(maxDepth), "", ""}, {deep(maxDepth + 1), "", LayerName}, {deep(maxDepth + 1), "/work", LayerName},
		{long, "", ""}, {long + "n", "", LayerName}, {"./" + deep(maxDepth), "", ""},
	} {
		_, err := check(write(t, Build([][]byte{layer(file(c.name))}, Config{Config: RunConfig{WorkingDir: c.wd}}, "x")))
		if got := code(err); got != c.want {
			t.Errorf("an entry of %d bytes, WORKDIR %q: %q, want %q", len(c.name), c.wd, got, c.want)
		}
	}
}

func TestUnpackedCap(t *testing.T) {
	defer func(n int64) { maxUnpacked = n }(maxUnpacked)
	maxUnpacked = 64 << 10
	if _, err := newBase(t, `{}`, ubuntuLayer).write(t).checked(t, "arm64"); err != nil {
		t.Fatalf("a layer under the cap: %v", err)
	}
	var w bytes.Buffer
	tw := tar.NewWriter(&w)
	tw.WriteHeader(&tar.Header{Name: "zeros", Typeflag: tar.TypeReg, Size: 1 << 20, Mode: 0o644})
	tw.Write(make([]byte, 1<<20))
	tw.Close()
	b := newBase(t, `{}`, w.Bytes()).write(t)
	if _, err := b.checked(t, "arm64"); code(err) != BadArchive || !strings.Contains(err.Error(), "ungzipped") {
		t.Errorf("1 MiB ungzipped from %d bytes, the cap 64 KiB: %v", len(b.layers[0]), err)
	}
	// the cap is for all the layers: two of 40 KiB, each under it
	half := func(name string) []byte {
		var w bytes.Buffer
		tw := tar.NewWriter(&w)
		tw.WriteHeader(&tar.Header{Name: name, Typeflag: tar.TypeReg, Size: 40 << 10, Mode: 0o644})
		tw.Write(make([]byte, 40<<10))
		tw.Close()
		return w.Bytes()
	}
	if _, err := newBase(t, `{}`, half("a")).write(t).checked(t, "arm64"); err != nil {
		t.Fatalf("one layer of 40 KiB: %v", err)
	}
	if _, err := newBase(t, `{}`, half("a"), half("b")).write(t).checked(t, "arm64"); code(err) != BadArchive || !strings.Contains(err.Error(), "ungzipped") {
		t.Errorf("two layers of 40 KiB, the cap 64 KiB: %v", err)
	}
}

func TestArchiveCheckOpen(t *testing.T) {
	good := write(t, Build([][]byte{base}, Config{}, "x"))
	if cfg, err := ArchiveCheck(good); err != nil || !reDigest.MatchString(cfg) {
		t.Fatalf("%s %v", cfg, err)
	}
	d := t.TempDir()
	ln := filepath.Join(d, "link.tar")
	os.Symlink(good, ln)
	if _, err := ArchiveCheck(ln); code(err) != BadArchive {
		t.Errorf("a symlink: %v", err)
	}
	fifo := filepath.Join(d, "fifo.tar")
	if err := syscall.Mkfifo(fifo, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ArchiveCheck(fifo); code(err) != BadArchive { // and returns: no writer ever opens it
		t.Errorf("a FIFO: %v", err)
	}
	if _, err := ArchiveCheck(d); code(err) != BadArchive {
		t.Errorf("a dir: %v", err)
	}
}

func TestFromLayout(t *testing.T) {
	for name, edit := range map[string]func(b *pulledBase){
		"a blob that is a symlink in the layout": func(b *pulledBase) {
			p := filepath.Join(b.dir, blobPath(digest(b.config)))
			os.Remove(p)
			os.Symlink("../../oci-layout", p)
		},
		"a blob that is a symlink out of it": func(b *pulledBase) {
			p := filepath.Join(b.dir, blobPath(digest(b.config)))
			os.Remove(p)
			os.Symlink("/etc/passwd", p)
		},
		"a FIFO": func(b *pulledBase) {
			p := filepath.Join(b.dir, blobPath(digest(b.config)))
			os.Remove(p)
			syscall.Mkfifo(p, 0o600)
		},
		"blobs/ a symlink out of the layout": func(b *pulledBase) {
			os.RemoveAll(filepath.Join(b.dir, "blobs"))
			os.Symlink(filepath.Dir(b.dir), filepath.Join(b.dir, "blobs"))
		},
		"a blob not named by a sha256": func(b *pulledBase) { os.WriteFile(filepath.Join(b.dir, "blobs/sha256/x"), nil, 0o644) },
		"a dir among the blobs":        func(b *pulledBase) { os.Mkdir(filepath.Join(b.dir, blobPath(digest([]byte("d")))), 0o755) },
		"no index.json":                func(b *pulledBase) { os.Remove(filepath.Join(b.dir, "index.json")) },
		"too many blobs": func(b *pulledBase) {
			for i := range MaxLayers + 1 {
				os.WriteFile(filepath.Join(b.dir, blobPath(digest(fmt.Append(nil, i)))), fmt.Append(nil, i), 0o644)
			}
		},
	} {
		b := newBase(t, `{}`, ubuntuLayer).write(t)
		edit(b)
		if _, err := b.archive(t); err == nil {
			t.Errorf("%s: FromLayout took it", name)
		}
	}
	// what FromLayout writes is in name order, read-only and root's
	b := newBase(t, `{}`, ubuntuLayer).write(t)
	p, err := b.archive(t)
	if err != nil {
		t.Fatal(err)
	}
	a, _ := os.ReadFile(p)
	var names []string
	for tr := tar.NewReader(bytes.NewReader(a)); ; {
		h, err := tr.Next()
		if err != nil {
			break
		}
		if h.Mode != 0o444 || h.Uname != "root" || h.Typeflag != tar.TypeReg {
			t.Errorf("%s: %+v", h.Name, h)
		}
		names = append(names, h.Name)
	}
	if !slices.IsSorted(names) || len(names) != 5+len(b.layers) { // the index, the manifest, the config, index.json, oci-layout
		t.Errorf("entries %q", names)
	}
}

func TestPlatform(t *testing.T) {
	real, err := os.ReadFile("testdata/ubuntu/index.json")
	if err != nil || digest(real) != "sha256:d66b366dac61b575bee2aef07e9c26e8070096fbe84a3d4d3eb0da069b5d76db" {
		t.Fatalf("testdata/ubuntu/index.json is not the pinned index: %v", err)
	}
	for arch, want := range map[string]string{"arm64": "sha256:7e7957462d7b6db141de67623f46135d82a6bc131bc2ff369aedfccfa91c0a1b",
		"amd64": "sha256:0d5255be560e2d2ddcfbfda88549e9e815ef29e7cd7fc62183d5709e6e2963c6", "riscv64": "sha256:9ecc88efd992ba2cb3781428105898585c4482517acd0dded695eafe8618f77f",
		"mips64le": "", "arm": "", "unknown": ""} {
		d, size, err := Platform(real, arch)
		if d != want || (err == nil) != (want != "") || want != "" && size != 1392 {
			t.Errorf("%s: %s %d %v, want %s", arch, d, size, err, want)
		}
		checkPlatform(t, real, arch)
	}
	// the arm64 manifest, served under the platform entry's digest and size, is the one CheckPin and the pull take
	m, _ := os.ReadFile("testdata/ubuntu/manifest-arm64.json")
	if d, size, _ := Platform(real, "arm64"); digest(m) != d || int64(len(m)) != size {
		t.Errorf("testdata/ubuntu/manifest-arm64.json is not the index's arm64 entry")
	}
	for name, c := range platformCases(real) {
		if _, _, err := Platform(c, "arm64"); code(err) != BadArchive {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// platformCases are indexes Platform refuses for arm64, made from the real one.
func platformCases(real []byte) map[string][]byte {
	var x map[string]any
	json.Unmarshal(real, &x)
	edit := func(f func(ms []any) []any, top ...string) []byte {
		var y map[string]any
		json.Unmarshal(real, &y)
		y["manifests"] = f(y["manifests"].([]any))
		if len(top) == 2 {
			y[top[0]] = top[1]
		}
		b, _ := json.Marshal(y)
		return b
	}
	arm := func(ms []any) map[string]any { return ms[4].(map[string]any) }
	return map[string][]byte{
		"two arm64 entries":      edit(func(ms []any) []any { return append(ms, ms[4]) }),
		"no arm64 entry":         edit(func(ms []any) []any { return append(ms[:4], ms[5:]...) }),
		"a Docker manifest list": edit(func(ms []any) []any { return ms }, "mediaType", "application/vnd.docker.distribution.manifest.list.v2+json"),
		"no mediaType":           edit(func(ms []any) []any { return ms }, "mediaType", ""),
		"a Docker manifest for arm64": edit(func(ms []any) []any {
			arm(ms)["mediaType"] = "application/vnd.docker.distribution.manifest.v2+json"
			return ms
		}),
		"a nested index for arm64":      edit(func(ms []any) []any { arm(ms)["mediaType"] = indexType; return ms }),
		"an arm64 entry over 1 MiB":     edit(func(ms []any) []any { arm(ms)["size"] = 1<<20 + 1; return ms }),
		"an arm64 entry of size 0":      edit(func(ms []any) []any { arm(ms)["size"] = 0; return ms }),
		"an arm64 entry with no sha256": edit(func(ms []any) []any { arm(ms)["digest"] = "sha512:00"; return ms }),
		"only variant v7 for arm64": edit(func(ms []any) []any {
			arm(ms)["platform"].(map[string]any)["variant"] = "v7"
			return ms
		}),
		"not JSON": []byte("{"), "schemaVersion 1": bytes.Replace(real, []byte(`"schemaVersion":2`), []byte(`"schemaVersion":1`), 1),
	}
}

// checkPlatform is FuzzPlatform's body: Platform never panics and returns a typed refusal, or the one OCI image manifest
// entry of the index for linux/<arch>, within the caps.
func checkPlatform(t *testing.T, b []byte, arch string) {
	d, size, err := Platform(b, arch)
	if err != nil {
		if _, ok := IsRefused(err); !ok {
			t.Fatalf("untyped error: %v", err)
		}
		return
	}
	var x struct {
		MediaType string
		Manifests []struct {
			MediaType, Digest string
			Size              int64
			Platform          *struct{ Architecture, OS, Variant string }
		}
	}
	if json.Unmarshal(b, &x) != nil || x.MediaType != indexType {
		t.Fatalf("%q passed, but is no OCI index", b)
	}
	n := 0
	for _, m := range x.Manifests {
		if p := m.Platform; p != nil && p.OS == "linux" && p.Architecture == arch && (p.Variant == "" || arch == "arm64" && p.Variant == "v8") {
			n++
			if m.Digest != d || m.Size != size || m.MediaType != manifestType {
				t.Fatalf("%q: %s %d, but its linux/%s entry is %+v", b, d, size, arch, m)
			}
		}
	}
	if n != 1 || !reDigest.MatchString(d) || size <= 0 || size > maxJSON {
		t.Fatalf("%q: %s %d with %d linux/%s entries", b, d, size, n, arch)
	}
}

// platformSeeds are FuzzPlatform's seeds: the pinned ubuntu:26.04 index and the indexes made from it.
func platformSeeds(t testing.TB) [][]byte {
	real, err := os.ReadFile("testdata/ubuntu/index.json")
	if err != nil {
		t.Fatal(err)
	}
	out := [][]byte{real, []byte(`{"schemaVersion":2,"mediaType":"` + indexType + `","manifests":[]}`), []byte("null"), []byte(`[]`)}
	for _, b := range platformCases(real) {
		out = append(out, b)
	}
	return out
}

func FuzzPlatform(f *testing.F) {
	for _, b := range platformSeeds(f) {
		f.Add(b, "arm64")
		f.Add(b, "amd64")
	}
	f.Fuzz(checkPlatform)
}
