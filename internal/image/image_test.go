package image

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

type ent struct {
	name string
	typ  byte
	link string
}

func layer(es ...ent) []byte {
	var b bytes.Buffer
	tw := tar.NewWriter(&b)
	for _, e := range es {
		h := &tar.Header{Name: e.name, Typeflag: e.typ, Linkname: e.link, Mode: 0o755}
		if e.typ == tar.TypeXGlobalHeader { // a PAX global header holds only records: the reader takes its name from "path"
			h = &tar.Header{Typeflag: e.typ, PAXRecords: map[string]string{"path": e.name}}
		}
		tw.WriteHeader(h)
	}
	tw.Close()
	return b.Bytes()
}

func dir(n string) ent          { return ent{n, tar.TypeDir, ""} }
func link(n, to string) ent     { return ent{n, tar.TypeSymlink, to} }
func hardlink(n, to string) ent { return ent{n, tar.TypeLink, to} }
func file(n string) ent         { return ent{n, tar.TypeReg, ""} }
func write(t *testing.T, b []byte) string {
	p := filepath.Join(t.TempDir(), "a.tar")
	if err := os.WriteFile(p, b, 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

func code(err error) string {
	var r *Refused
	if errors.As(err, &r) {
		return r.Code
	}
	if err == nil {
		return ""
	}
	return "untyped: " + err.Error()
}

// untar and retar let a test rewrite one archive entry, as a crafted image would.
func untar(t *testing.T, b []byte) map[string][]byte {
	out := map[string][]byte{}
	tr := tar.NewReader(bytes.NewReader(b))
	for {
		h, err := tr.Next()
		if err != nil {
			return out
		}
		var c bytes.Buffer
		c.ReadFrom(tr)
		out[h.Name] = c.Bytes()
	}
}

func blobPath(d string) string { return "blobs/sha256/" + strings.TrimPrefix(d, "sha256:") }

func digest(b []byte) string { h := sha256.Sum256(b); return "sha256:" + hex.EncodeToString(h[:]) }

// manifestOf and reseal let a test change the manifest and fix the index above it, so only the change under test is
// wrong.
func manifestOf(t *testing.T, fs map[string][]byte) (index, manifest) {
	var x index
	var m manifest
	if err := json.Unmarshal(fs["index.json"], &x); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(fs[blobPath(x.Manifests[0].Digest)], &m); err != nil {
		t.Fatal(err)
	}
	return x, m
}

func reseal(fs map[string][]byte, x index, m manifest) []byte {
	mb, _ := json.Marshal(m)
	delete(fs, blobPath(x.Manifests[0].Digest))
	fs[blobPath(digest(mb))] = mb
	x.Manifests[0].Digest, x.Manifests[0].Size = digest(mb), int64(len(mb))
	fs["index.json"], _ = json.Marshal(x)
	return Tar(fs)
}

var base = layer(dir("etc/"), dir("usr/"), dir("usr/bin/"), file("etc/hostname"), link("bin", "usr/bin"))

func TestBuildCheck(t *testing.T) {
	a := Build([][]byte{base}, Config{Architecture: "arm64", OS: "linux", Config: RunConfig{Env: []string{"PATH=/usr/bin"}, WorkingDir: "/usr/bin"}}, "localhost/x:1")
	if !bytes.Equal(a, Build([][]byte{base}, Config{Architecture: "arm64", OS: "linux", Config: RunConfig{Env: []string{"PATH=/usr/bin"}, WorkingDir: "/usr/bin"}}, "localhost/x:1")) {
		t.Fatal("Build is not reproducible")
	}
	img, err := check(write(t, a))
	if err != nil {
		t.Fatal(err)
	}
	fs := untar(t, a)
	_, m := manifestOf(t, fs)
	if "sha256:"+img.ID != m.Config.Digest || img.Config.RootFS.DiffIDs[0] != digest(base) {
		t.Errorf("image %+v, manifest %+v", img, m)
	}
	// gzip layers are checked against their uncompressed diff_id
	var z bytes.Buffer
	zw := gzip.NewWriter(&z)
	zw.Write(base)
	zw.Close()
	x, m := manifestOf(t, fs)
	delete(fs, blobPath(m.Layers[0].Digest))
	fs[blobPath(digest(z.Bytes()))] = z.Bytes()
	m.Layers[0] = descriptor{MediaType: layerGzip, Digest: digest(z.Bytes()), Size: int64(z.Len())}
	if _, err := check(write(t, reseal(fs, x, m))); err != nil {
		t.Errorf("gzip layer: %v", err)
	}
}

// The #102 gate in a unit test: an archive whose index and manifest are the pinned ones but whose layer bytes, config
// or diff_id differ is refused, and so is every malformed layout.
func TestCheckRefusesCrafted(t *testing.T) {
	good := Build([][]byte{base}, Config{Architecture: "arm64", OS: "linux"}, "localhost/x:1")
	other := layer(dir("etc/"), file("etc/shadow"))
	cases := map[string]struct {
		edit func(fs map[string][]byte) []byte
		want string
	}{
		"same manifest, other layer bytes under the pinned name": {func(fs map[string][]byte) []byte {
			_, m := manifestOf(t, fs)
			fs[blobPath(m.Layers[0].Digest)] = other
			return Tar(fs)
		}, BlobMismatch},
		"same manifest, other config bytes under the pinned name": {func(fs map[string][]byte) []byte {
			_, m := manifestOf(t, fs)
			fs[blobPath(m.Config.Digest)] = []byte(`{"architecture":"arm64","os":"linux","config":{},"rootfs":{"type":"layers","diff_ids":["` + digest(other) + `"]}}`)
			return Tar(fs)
		}, BlobMismatch},
		"same index, other manifest bytes under the pinned name": {func(fs map[string][]byte) []byte {
			x, _ := manifestOf(t, fs)
			fs[blobPath(x.Manifests[0].Digest)] = []byte(`{"schemaVersion":2}`)
			return Tar(fs)
		}, BlobMismatch},
		"a consistent layer whose diff_id the config does not list": {func(fs map[string][]byte) []byte {
			x, m := manifestOf(t, fs)
			fs[blobPath(digest(other))] = other
			m.Layers[0] = descriptor{MediaType: layerTar, Digest: digest(other), Size: int64(len(other))}
			return reseal(fs, x, m)
		}, BlobMismatch},
		"a descriptor size that is not the blob's": {func(fs map[string][]byte) []byte {
			x, m := manifestOf(t, fs)
			m.Layers[0].Size++
			return reseal(fs, x, m)
		}, BlobMismatch},
		"a missing layer blob": {func(fs map[string][]byte) []byte {
			_, m := manifestOf(t, fs)
			delete(fs, blobPath(m.Layers[0].Digest))
			return Tar(fs)
		}, BlobMismatch},
		"two manifests in the index": {func(fs map[string][]byte) []byte {
			x, _ := manifestOf(t, fs)
			x.Manifests = append(x.Manifests, x.Manifests[0])
			fs["index.json"], _ = json.Marshal(x)
			return Tar(fs)
		}, BadArchive},
		"a nested index": {func(fs map[string][]byte) []byte {
			x, _ := manifestOf(t, fs)
			x.Manifests[0].MediaType = "application/vnd.oci.image.index.v1+json"
			fs["index.json"], _ = json.Marshal(x)
			return Tar(fs)
		}, BadArchive},
		"a zstd layer": {func(fs map[string][]byte) []byte {
			x, m := manifestOf(t, fs)
			m.Layers[0].MediaType = "application/vnd.oci.image.layer.v1.tar+zstd"
			return reseal(fs, x, m)
		}, BadArchive},
		"a stray entry": {func(fs map[string][]byte) []byte { fs["manifest.json"] = []byte("[]"); return Tar(fs) }, BadArchive},
		"data after index.json": {func(fs map[string][]byte) []byte {
			fs["index.json"] = append(fs["index.json"], "{}"...)
			return Tar(fs)
		}, BadArchive},
		// json.Decoder.More is false at a '}' or ']', so these passed (#217)
		"a '}' after index.json": {func(fs map[string][]byte) []byte {
			fs["index.json"] = append(fs["index.json"], '}')
			return Tar(fs)
		}, BadArchive},
		"a ']' and more after index.json": {func(fs map[string][]byte) []byte {
			fs["index.json"] = append(fs["index.json"], "]}junk"...)
			return Tar(fs)
		}, BadArchive},
		"an archive that ends inside an entry": {func(fs map[string][]byte) []byte { return Tar(fs)[:512] }, BadArchive},
	}
	for name, c := range cases {
		if got := code(func() error { _, err := check(write(t, c.edit(untar(t, good)))); return err }()); got != c.want {
			t.Errorf("%s: %s, want %s", name, got, c.want)
		}
	}
	// a repeated entry: podman would read one copy, the check the other
	var b bytes.Buffer
	b.Write(good[:len(good)-1024])
	tw := tar.NewWriter(&b)
	tw.WriteHeader(&tar.Header{Name: "index.json", Typeflag: tar.TypeReg, Size: 2, Mode: 0o644})
	tw.Write([]byte("{}"))
	tw.Close()
	if _, err := check(write(t, b.Bytes())); code(err) != BadArchive {
		t.Errorf("repeated entry: %v", err)
	}
	if _, err := check(write(t, good)); err != nil {
		t.Fatal(err)
	}
}

// The #109 gate in a unit test: each config a podman image can use against the host is refused with its own code, and
// a plain one passes.
func TestLint(t *testing.T) {
	for _, c := range []struct {
		rc   RunConfig
		want string
	}{
		{RunConfig{Env: []string{"PATH=/usr/bin", "HOME"}}, BadEnv},
		{RunConfig{Env: []string{"AWS_*=x"}}, BadEnv},
		{RunConfig{Env: []string{"*"}}, BadEnv},
		{RunConfig{Env: []string{"=x"}}, BadEnv},
		{RunConfig{Labels: map[string]string{"io.containers.autoupdate": "registry"}}, AutoUpdate},
		{RunConfig{Labels: map[string]string{"io.containers.autoupdate.authfile": "/root/auth.json"}}, AutoUpdate},
		{RunConfig{Labels: map[string]string{"io.podman.annotations.checkpoint.name": "x"}}, Checkpoint},
		{RunConfig{User: "0"}, User},
		{RunConfig{User: "agent"}, User},
		{RunConfig{WorkingDir: "work"}, Workdir},
		{RunConfig{WorkingDir: "/l/../w"}, Workdir},
		{RunConfig{WorkingDir: "/work/."}, Workdir},
		{RunConfig{WorkingDir: "/work/"}, Workdir},
		{RunConfig{WorkingDir: "//work"}, Workdir},
		{RunConfig{WorkingDir: "/"}, ""},
		{RunConfig{Env: []string{"A=*", "B=", "PATH=/usr/bin"}, Labels: map[string]string{"org.opencontainers.image.version": "26.04"}, WorkingDir: "/workspace"}, ""},
	} {
		if got := code(Lint(c.rc)); got != c.want {
			t.Errorf("%+v: %q, want %q", c.rc, got, c.want)
		}
	}
	// a checkpoint annotation on the manifest or its index entry
	fs := untar(t, Build([][]byte{base}, Config{}, "localhost/x:1"))
	x, m := manifestOf(t, fs)
	m.Annotations = map[string]string{"io.podman.annotations.checkpoint.rootfsImageID": "x"}
	if _, err := check(write(t, reseal(fs, x, m))); code(err) != Checkpoint {
		t.Errorf("manifest annotation: %v", err)
	}
	fs = untar(t, Build([][]byte{base}, Config{}, "localhost/x:1"))
	x, m = manifestOf(t, fs)
	x.Manifests[0].Annotations["io.podman.annotations.checkpoint.name"] = "x"
	if _, err := check(write(t, reseal(fs, x, m))); code(err) != Checkpoint {
		t.Errorf("index annotation: %v", err)
	}
	if _, err := check(write(t, Build([][]byte{base}, Config{Config: RunConfig{Env: []string{"HOME"}}}, "x"))); code(err) != BadEnv {
		t.Errorf("Check does not lint the config: %v", err)
	}
}

// WORKDIR is checked against the merged layers: a symlink or hard link anywhere on its path, in any layer, unless a
// later layer whites it out or makes its dir opaque, and any entry a layer writes below its own links.
func TestWorkdirSymlink(t *testing.T) {
	for _, c := range []struct {
		name   string
		layers [][]byte
		wd     string
		want   string
	}{
		{"the dir itself", [][]byte{layer(link("work", "/etc"))}, "/work", Workdir},
		{"a dir above it", [][]byte{layer(link("work", "/etc"))}, "/work/x/y", Workdir},
		{"through bin", [][]byte{base}, "/bin", Workdir},
		{"from a lower layer", [][]byte{layer(link("work", "/etc")), layer(file("etc/x"))}, "/work/x", Workdir},
		{"./-prefixed names", [][]byte{layer(link("./work", "/etc"))}, "/work", Workdir},
		{"replaced by a dir above", [][]byte{layer(link("work", "/etc")), layer(file(".wh.work"), dir("work/"))}, "/work", ""},
		{"an opaque parent", [][]byte{layer(dir("a/"), link("a/work", "/etc")), layer(dir("a/"), file("a/.wh..wh..opq"))}, "/a/work", ""},
		{"a symlink next to it", [][]byte{layer(dir("work/"), link("worker", "/etc"))}, "/work", ""},
		{"a link elsewhere", [][]byte{base}, "/usr/bin", ""},
		{"a symlink added in a later layer", [][]byte{layer(dir("work/")), layer(file(".wh.work"), link("work", "/etc"))}, "/work", Workdir},
		// link(2) does not follow a symlink, so a hard link to one is a symlink too
		{"a hard link to a symlink", [][]byte{layer(link("evil", "/etc"), hardlink("work", "evil"))}, "/work", Workdir},
		{"a hard link above it", [][]byte{layer(link("evil", "/etc"), hardlink("work", "evil"))}, "/work/x", Workdir},
		// the unpacker follows a layer's own symlinks: s/x lands on /w/x
		{"written through a symlink of its layer", [][]byte{layer(dir("w/"), link("s", "/w"), link("s/x", "/etc"))}, "/w/x", Workdir},
		{"written through a dir under one", [][]byte{layer(dir("w/"), link("s", "/w"), dir("s/x/"), link("s/x/y", "/etc"))}, "/w/x/y", Workdir},
		{"written through a hard link to one", [][]byte{layer(dir("w/"), link("evil", "/w"), hardlink("h", "evil"), link("h/x", "/etc"))}, "/w/x", Workdir},
		// overlay unpacks each layer into a dir of its own, so s/x lands on /s/x, a dir that hides the symlink
		{"under a lower layer's symlink", [][]byte{layer(dir("w/"), link("s", "/w")), layer(link("s/x", "/etc"))}, "/w/x", ""},
		// overlay: a dir after its whiteout replaces it and merges with the dir below, so a/b/c is still there
		{"a whiteout its layer's dir replaces", [][]byte{layer(dir("a/"), dir("a/b/"), link("a/b/c", "/etc")), layer(file("a/.wh.b"), dir("a/b/"))}, "/a/b/c", Workdir},
		// the kernel follows l before it applies '..': /l/../w is /x/w, a symlink
		{"'..' after a symlink", [][]byte{layer(dir("x/"), dir("x/y/"), link("l", "/x/y"), link("x/w", "/etc"))}, "/l/../w", Workdir},
		// rootless podman makes nothing for a device or a PAX global header, so the lower symlink stays (#217)
		{"a char device over a lower symlink", [][]byte{layer(link("work", "/etc")), layer(ent{"work", tar.TypeChar, ""})}, "/work", Workdir},
		{"a block device over a lower symlink", [][]byte{layer(link("work", "/etc")), layer(ent{"work", tar.TypeBlock, ""})}, "/work", Workdir},
		{"a PAX global header over a lower symlink", [][]byte{layer(link("work", "/etc")), layer(ent{"work", tar.TypeXGlobalHeader, ""})}, "/work", Workdir},
		{"a char device over a lower symlink above it", [][]byte{layer(link("a", "/etc")), layer(ent{"a", tar.TypeChar, ""})}, "/a/x", Workdir},
		{"a device elsewhere", [][]byte{layer(dir("dev/"), ent{"dev/null", tar.TypeChar, ""})}, "/work", ""},
	} {
		_, err := check(write(t, Build(c.layers, Config{Config: RunConfig{WorkingDir: c.wd}}, "x")))
		if got := code(err); got != c.want {
			t.Errorf("%s: %q, want %q", c.name, got, c.want)
		}
	}
}

// A whiteout must name an entry of its dir (#816, CVE-2026-79699): with "", "." or ".." after .wh., its target is the
// dir itself or the one above it, and containers/storage 1.61.0 acts on that dir. The opaque marker is no such
// whiteout.
func TestWhiteoutNames(t *testing.T) {
	for _, c := range []struct {
		name   string
		layers [][]byte
		wd     string
		want   string
	}{
		{"victim/.wh.", [][]byte{layer(dir("victim/"), file("victim/.wh."))}, "", LayerName},
		{"victim/.wh..", [][]byte{layer(dir("victim/"), file("victim/.wh.."))}, "", LayerName},
		{"victim/.wh...", [][]byte{layer(dir("victim/"), file("victim/.wh..."))}, "", LayerName},
		{"the root's .wh.", [][]byte{layer(file(".wh."))}, "", LayerName},
		{"the root's .wh...", [][]byte{layer(file("./.wh..."))}, "", LayerName},
		{"a dir named victim/.wh.", [][]byte{layer(dir("victim/"), dir("victim/.wh./"), file("victim/.wh./x"))}, "", LayerName},
		{"a symlink named victim/.wh.", [][]byte{layer(dir("victim/"), link("victim/.wh.", "/etc"))}, "", LayerName},
		{"in a later layer", [][]byte{base, layer(dir("etc/"), file("etc/.wh."))}, "", LayerName},
		{"with WORKDIR on its dir", [][]byte{layer(link("work", "/etc")), layer(dir("work/"), file("work/.wh."))}, "/work", LayerName},
		{"with WORKDIR elsewhere", [][]byte{layer(dir("work/"), dir("victim/"), file("victim/.wh."))}, "/work", LayerName},
		// whiteouts that name an entry, and the opaque marker, still pass
		{"victim/.wh.x", [][]byte{base, layer(dir("victim/"), file("victim/.wh.x"))}, "", ""},
		{"a name of dots", [][]byte{layer(dir("victim/"), file("victim/.wh..x"), file("victim/.wh...."))}, "", ""},
		{"the root's opaque marker", [][]byte{base, layer(file(".wh..wh..opq"))}, "", ""},
		{"victim's opaque marker", [][]byte{layer(dir("victim/"), file("victim/.wh..wh..opq"))}, "/victim", ""},
	} {
		_, err := check(write(t, Build(c.layers, Config{Config: RunConfig{WorkingDir: c.wd}}, "x")))
		if got := code(err); got != c.want {
			t.Errorf("%s: %q, want %q", c.name, got, c.want)
		}
	}
}

// The layer's root can only be a dir (#873): podman 5.7 fails on any other entry there, or skips it and then can't save
// the image again if the entry holds bytes.
func TestRootEntry(t *testing.T) {
	run := func(what, wd, want string, layers ...[]byte) {
		t.Helper()
		_, err := check(write(t, Build(layers, Config{Config: RunConfig{WorkingDir: wd}}, "x")))
		if got := code(err); got != want {
			t.Errorf("%s: %q, want %q", what, got, want)
		}
	}
	for _, n := range []string{".", "/.", "..", "a/..", "/a/../.."} {
		for _, typ := range []byte{tar.TypeReg, tar.TypeLink, tar.TypeSymlink, tar.TypeChar, tar.TypeFifo, tar.TypeXGlobalHeader} {
			run(fmt.Sprintf("%q of type %q", n, typ), "", LayerName, layer(dir("etc/"), ent{n, typ, "etc"}, file("etc/x")))
		}
	}
	run("a file with an empty name", "", LayerName, layer(file("")))
	run("a symlink named /", "", LayerName, layer(link("/", "etc")))
	run("in a later layer, with WORKDIR", "/work", LayerName, layer(dir("work/")), layer(dir("./"), file(".")))
	for _, n := range []string{"./", "/", ".", ""} {
		run(fmt.Sprintf("a dir named %q", n), "/etc", "", layer(dir(n), dir("etc/")))
	}
}

func TestCheckRelease(t *testing.T) {
	d := t.TempDir()
	a := Build([][]byte{base}, Config{}, "x")
	p, sums := filepath.Join(d, "task.oci.tar"), filepath.Join(d, "SHA256SUMS")
	must := func(err error) {
		if err != nil {
			t.Fatal(err)
		}
	}
	must(os.WriteFile(p, a, 0o644))
	must(os.WriteFile(sums, Sums(map[string][]byte{"image/linux-arm64/task.oci.tar": a, "install.sh": []byte("x")}), 0o644))
	if err := CheckRelease(sums, "image/linux-arm64/task.oci.tar", p); err != nil {
		t.Fatal(err)
	}
	if err := CheckRelease(sums, "image/linux-amd64/task.oci.tar", p); code(err) != ReleaseSha256 {
		t.Errorf("unlisted name: %v", err)
	}
	must(os.WriteFile(p, append(a, 0), 0o644))
	if err := CheckRelease(sums, "image/linux-arm64/task.oci.tar", p); code(err) != ReleaseSha256 {
		t.Errorf("a changed file: %v", err)
	}
}

// The check keeps no blob's bytes from its first read: an archive with 100 small blobs of 512 KiB, which the manifest
// names none of, allocates far less than they hold, and one with more blobs than a manifest of MaxLayers layers can
// name, with its config and manifest and a pulled base's index, is refused as it is read.
func TestCheckBounds(t *testing.T) {
	fs := untar(t, Build([][]byte{base}, Config{Architecture: "arm64", OS: "linux"}, "x"))
	for i := range 100 {
		b := bytes.Repeat([]byte{byte(i)}, 512<<10)
		fs[blobPath(digest(b))] = b
	}
	p := write(t, Tar(fs))
	var m0, m1 runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&m0)
	_, err := check(p)
	runtime.ReadMemStats(&m1)
	t.Logf("100 small blobs: %d KiB allocated", (m1.TotalAlloc-m0.TotalAlloc)>>10)
	if err != nil || m1.TotalAlloc-m0.TotalAlloc > 16<<20 {
		t.Errorf("100 small blobs: %v, %d MiB allocated", err, (m1.TotalAlloc-m0.TotalAlloc)>>20)
	}
	for i := range MaxLayers + 5 - 100 {
		b := []byte{byte(i), 1}
		fs[blobPath(digest(b))] = b
	}
	if _, err := check(write(t, Tar(fs))); code(err) != BadArchive {
		t.Errorf("%d blobs: %v", len(fs)-2, err)
	}
}

// scanLayer keeps what WORKDIR's check reads, and no more (#748): a whiteout or opaque marker off WORKDIR's path keeps
// nothing, one on it is kept, and past maxLinks a layer's links refuse WORKDIR's check, which needs all of them.
func TestScanBounds(t *testing.T) {
	var es []ent
	for i := range 10000 {
		es = append(es, file(fmt.Sprintf("d%d/.wh.f", i)), file(fmt.Sprintf("d%d/.wh..wh..opq", i)))
	}
	es = append(es, file(".wh.work"), file(".wh..wh..opq"), file("srv/.wh..wh..opq"))
	left := int64(1 << 30)
	f, err := scanLayer(bytes.NewReader(layer(es...)), false, "/srv/work", &left)
	if err != nil || len(f.deleted) != 0 || len(f.opaque) != 2 {
		t.Errorf("off the path: %v, %d whiteouts, %d opaque dirs kept", err, len(f.deleted), len(f.opaque))
	}
	if f, err = scanLayer(bytes.NewReader(layer(es...)), false, "/work", &left); err != nil || len(f.deleted) != 1 || !f.deleted["/work"] {
		t.Errorf("on the path: %v, whiteouts %v", err, f.deleted)
	}
	defer func(n int) { maxLinks = n }(maxLinks)
	maxLinks = 4
	links := layer(link("a", "x"), link("b", "x"), link("c", "x"), link("d", "x"), link("e", "x"))
	if _, err := scanLayer(bytes.NewReader(links), false, "/work", &left); code(err) != Workdir {
		t.Errorf("5 links, WORKDIR set: %v", err)
	}
	if _, err := scanLayer(bytes.NewReader(links), false, "", &left); err != nil {
		t.Errorf("5 links, no WORKDIR: %v", err)
	}
}
