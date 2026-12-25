package image

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type entry struct {
	name, body string
	typ        byte
}

// filled is a layer of dirs and files with bytes: layer's have none.
func filled(t *testing.T, es ...entry) []byte {
	t.Helper()
	var b bytes.Buffer
	tw := tar.NewWriter(&b)
	for _, e := range es {
		h := &tar.Header{Name: e.name, Typeflag: e.typ, Mode: 0o755, Size: int64(len(e.body))}
		if e.typ == tar.TypeSymlink || e.typ == tar.TypeLink {
			h.Linkname, h.Size = e.body, 0
		}
		if err := tw.WriteHeader(h); err != nil {
			t.Fatal(err)
		}
		if h.Size > 0 {
			tw.Write([]byte(e.body))
		}
	}
	tw.Close()
	return b.Bytes()
}

// ReadFile gives the file the image's merged layers hold (#757): the top layer that has it wins, a whiteout or an opaque
// dir above hides it, and nothing but a regular file under real dirs is read, so the dpkg status rootd plans a closure
// on is the one a container of the image sees.
func TestReadFile(t *testing.T) {
	const name = "var/lib/dpkg/status"
	reg := func(n, b string) entry { return entry{n, b, tar.TypeReg} }
	d := func(n string) entry { return entry{n, "", tar.TypeDir} }
	under := filled(t, d("var/"), d("var/lib/"), d("var/lib/dpkg/"), reg(name, "one"), reg("etc/x", "x"))
	for _, c := range []struct {
		what   string
		layers [][]byte
		want   string // "" for none
		absent bool   // fs.ErrNotExist
	}{
		{"one layer", [][]byte{under}, "one", false},
		{"the top layer wins", [][]byte{under, filled(t, reg("./"+name, "two")), filled(t, reg("etc/y", "y"))}, "two", false},
		{"a file's last entry in a layer wins", [][]byte{filled(t, reg(name, "a"), reg(name, "b"))}, "b", false},
		{"no layer has it", [][]byte{filled(t, reg("etc/x", "x"))}, "", true},
		{"a whiteout hides it", [][]byte{under, filled(t, reg("var/lib/dpkg/.wh.status", ""))}, "", true},
		{"a parent's whiteout hides it", [][]byte{under, filled(t, reg("var/.wh.lib", ""))}, "", true},
		{"an opaque dir hides it", [][]byte{under, filled(t, d("var/lib/dpkg/"), reg("var/lib/dpkg/.wh..wh..opq", ""))}, "", true},
		{"an opaque dir with the file again", [][]byte{under, filled(t, reg("var/lib/dpkg/.wh..wh..opq", ""), reg(name, "new"))}, "new", false},
		{"another file's whiteout", [][]byte{under, filled(t, reg("var/lib/dpkg/.wh.status-old", ""))}, "one", false},
		{"a symlink there", [][]byte{under, filled(t, entry{name, "/etc/x", tar.TypeSymlink})}, "", false},
		{"a hard link there", [][]byte{under, filled(t, entry{name, "etc/x", tar.TypeLink})}, "", false},
		{"a dir there", [][]byte{under, filled(t, d(name+"/"))}, "", false},
		{"a symlink above it", [][]byte{under, filled(t, entry{"var/lib", "/etc", tar.TypeSymlink})}, "", false},
		{"over the limit", [][]byte{filled(t, reg(name, strings.Repeat("x", 65)))}, "", false},
	} {
		p := write(t, Build(c.layers, Config{Architecture: "arm64", OS: "linux"}, "x"))
		if _, err := ArchiveCheck(p); err != nil {
			t.Fatalf("%s: %v", c.what, err)
		}
		b, err := ReadFile(p, name, 64)
		if string(b) != c.want || (err == nil) != (c.want != "") || errors.Is(err, fs.ErrNotExist) != c.absent {
			t.Errorf("%s: %q %v", c.what, b, err)
		}
	}
	// several at once, each from its own layer, or none when one is missing (#758)
	p := write(t, Build([][]byte{under, filled(t, reg("etc/y", "y")), filled(t, reg("etc/.wh.x", ""))}, Config{Architecture: "arm64", OS: "linux"}, "x"))
	if bs, err := ReadFiles(p, 64, name, "etc/y"); err != nil || len(bs) != 2 || string(bs[name]) != "one" || string(bs["etc/y"]) != "y" {
		t.Errorf("two files: %q %v", bs, err)
	}
	for _, gone := range []string{"etc/x", "etc/z"} { // one a layer hides, one no layer has
		if bs, err := ReadFiles(p, 64, "etc/y", gone, name); bs != nil || !errors.Is(err, fs.ErrNotExist) || !strings.Contains(err.Error(), gone) {
			t.Errorf("with %s: %q %v", gone, bs, err)
		}
	}
	// a gzip layer, as a pulled base has
	var z bytes.Buffer
	zw := gzip.NewWriter(&z)
	zw.Write(under)
	zw.Close()
	fsys := untar(t, Build([][]byte{under}, Config{Architecture: "arm64", OS: "linux"}, "x"))
	x, m := manifestOf(t, fsys)
	delete(fsys, blobPath(m.Layers[0].Digest))
	fsys[blobPath(digest(z.Bytes()))] = z.Bytes()
	m.Layers[0] = descriptor{MediaType: layerGzip, Digest: digest(z.Bytes()), Size: int64(z.Len())}
	p = write(t, reseal(fsys, x, m))
	if b, err := ReadFile(p, name, 64); err != nil || string(b) != "one" {
		t.Errorf("a gzip layer: %q %v", b, err)
	}
	ln := filepath.Join(t.TempDir(), "l")
	os.Symlink(p, ln)
	if _, err := ReadFile(ln, name, 64); err == nil {
		t.Error("ReadFile followed a symlink")
	}
	for _, bad := range []string{"", "/etc/passwd", "../x", "a//b", "a/./b", "a/"} {
		if _, err := ReadFile(p, bad, 64); err == nil || errors.Is(err, fs.ErrNotExist) {
			t.Errorf("name %q: %v", bad, err)
		}
	}
}

// Load runs podman only on an archive ArchiveCheck passes with the config digest its maker kept, and checks that podman
// has the image under that digest after the load.
func TestLoad(t *testing.T) {
	d := t.TempDir()
	p := filepath.Join(d, "base.tar")
	os.WriteFile(p, Build([][]byte{base}, Config{Architecture: "arm64", OS: "linux"}, "x"), 0o444)
	cfg, err := ArchiveCheck(p)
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
	if err := Load(p, cfg, podman); err != nil || strings.Join(calls, ";") != "image exists "+id+";load -q -i "+p+";image exists "+id {
		t.Errorf("%v: %q", err, calls)
	}
	calls = nil
	if err := Load(p, "sha256:"+strings.Repeat("0", 64), podman); err == nil || len(calls) != 0 {
		t.Errorf("another config digest: %v %q", err, calls)
	}
	os.WriteFile(filepath.Join(d, "bad.tar"), []byte("x"), 0o444)
	if err := Load(filepath.Join(d, "bad.tar"), cfg, podman); err == nil || len(calls) != 0 {
		t.Errorf("a bad archive: %v %q", err, calls)
	}
	ln := filepath.Join(d, "link.tar")
	os.Symlink(p, ln)
	if err := Load(ln, cfg, podman); err == nil || len(calls) != 0 {
		t.Errorf("a symlink: %v %q", err, calls)
	}
	failing := func(args ...string) error {
		if args[0] == "load" {
			return nil // a load that puts no image there
		}
		return errors.New("no such image")
	}
	if err := Load(p, cfg, failing); err == nil {
		t.Error("a load that gave no image passed")
	}
}
