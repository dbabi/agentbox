package image

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"os"
	"path"
	"path/filepath"
	"strings"
	"testing"
)

// Fuzz targets for the checks rootd runs on the release's task image before podman load (#270): the archive's tar,
// its index, manifest, config and layers, and the release's SHA256SUMS.

// refused reports whether err is a refusal, and fails t on an untyped error: rootd's reply names the code.
func refused(t *testing.T, err error) bool {
	var r *Refused
	if err != nil && !errors.As(err, &r) {
		t.Fatalf("untyped error: %v", err)
	}
	return err != nil
}

// put writes b to name in dir and returns its path. The inputs of one fuzz process take turns on the files of one dir:
// a temp dir per input made file I/O most of a run.
func put(t *testing.T, dir, name string, b []byte) string {
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, b, 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

// FuzzCheck checks raw archive bytes: the outer tar's headers and entry names, and index.json.
func FuzzCheck(f *testing.F) {
	a := Build([][]byte{base, layer(dir("work/"), file("work/x"))}, Config{Config: RunConfig{WorkingDir: "/work"}}, "localhost/x:1")
	f.Add(a)
	// the same entries under ./ names, after dir entries for blobs/ and blobs/sha256/
	var b bytes.Buffer
	tw := tar.NewWriter(&b)
	tw.WriteHeader(&tar.Header{Typeflag: tar.TypeDir, Name: "./blobs/", Mode: 0o755})
	tw.WriteHeader(&tar.Header{Typeflag: tar.TypeDir, Name: "./blobs/sha256/", Mode: 0o755})
	for tr := tar.NewReader(bytes.NewReader(a)); ; {
		h, err := tr.Next()
		if err != nil {
			break
		}
		h.Name = "./" + h.Name
		tw.WriteHeader(h)
		io.Copy(tw, tr)
	}
	tw.Close()
	f.Add(b.Bytes())
	tmp := f.TempDir()
	f.Fuzz(func(t *testing.T, b []byte) {
		_, err := check(put(t, tmp, "a.tar", b))
		refused(t, err)
	})
}

// FuzzCheckParts checks an archive built from its parts, so a mutation reaches the parsers past the digests. In ix, m
// and c, @m, @c, @0 and @1 stand for the digest and size of the manifest, the config and each layer, and @d0 and @d1
// for each layer's diff_id. A layer is one entry a line: its typeflag byte, its name, then a space and its link
// target; gz gzips both layers. A passing image must have no link on WORKDIR's path that no whiteout could remove.
func FuzzCheckParts(f *testing.F) {
	add := func(cfg string, gz bool, l0, l1 string) {
		lt := layerTar
		if gz {
			lt = layerGzip
		}
		f.Add([]byte(`{"schemaVersion":2,"manifests":[{"mediaType":"`+manifestType+`",@m,"annotations":{"`+refName+`":"x"}}]}`),
			[]byte(`{"schemaVersion":2,"mediaType":"`+manifestType+`","config":{"mediaType":"`+configType+`",@c},"layers":[{"mediaType":"`+lt+`",@0},{"mediaType":"`+lt+`",@1}]}`),
			[]byte(`{"architecture":"arm64","os":"linux","config":`+cfg+`,"rootfs":{"type":"layers","diff_ids":[@d0,@d1]}}`), l0, l1, gz)
	}
	add(`{"Env":["PATH=/usr/bin"],"WorkingDir":"/usr/bin"}`, false, "5etc/\n5usr/\n5usr/bin/\n0etc/hostname\n2bin usr/bin", "5work/\n0work/x")
	add(`{"WorkingDir":"/work"}`, true, "2work /etc", "0.wh.work\n5work/")
	add(`{"WorkingDir":"/a/work"}`, false, "5a/\n2a/work /etc", "5a/\n0a/.wh..wh..opq")
	add(`{"WorkingDir":"/w/x"}`, false, "5w/\n2s /w", "2s/x /etc\n2evil /etc\n1h evil")
	add(`{"WorkingDir":"/work/x"}`, false, "2work /etc", "0etc/x")
	add(`{"WorkingDir":"/work"}`, false, "2work /etc", "3work")
	add(`{"WorkingDir":"/work/x"}`, false, "2work /etc", "gwork")
	add(`{"User":"0","Labels":{"io.containers.autoupdate":"registry"}}`, false, "5etc/", "")
	tmp := f.TempDir()
	f.Fuzz(func(t *testing.T, ix, m, c []byte, l0, l1 string, gz bool) {
		desc := func(b []byte) []byte { return fmt.Appendf(nil, `"digest":%q,"size":%d`, digest(b), len(b)) }
		fs := map[string][]byte{"oci-layout": []byte(`{"imageLayoutVersion":"1.0.0"}`)}
		var raw [2][]byte
		for i, s := range []string{l0, l1} {
			var es []ent
			for _, l := range strings.Split(s, "\n") {
				if l != "" {
					n, to, _ := strings.Cut(l[1:], " ")
					es = append(es, ent{n, l[0], to})
				}
			}
			raw[i] = layer(es...)
			b := raw[i]
			if gz {
				var z bytes.Buffer
				zw := gzip.NewWriter(&z)
				zw.Write(b)
				zw.Close()
				b = z.Bytes()
			}
			fs[blobPath(digest(b))] = b
			c = bytes.ReplaceAll(c, fmt.Appendf(nil, "@d%d", i), fmt.Appendf(nil, "%q", digest(raw[i])))
			m = bytes.ReplaceAll(m, fmt.Appendf(nil, "@%d", i), desc(b))
		}
		m = bytes.ReplaceAll(m, []byte("@c"), desc(c))
		fs[blobPath(digest(c))], fs[blobPath(digest(m))] = c, m
		fs["index.json"] = bytes.ReplaceAll(ix, []byte("@m"), desc(m))
		img, err := check(put(t, tmp, "a.tar", Tar(fs)))
		if refused(t, err) {
			return
		}
		// what the layers leave on each path, in the order the config lists them; a layer with a whiteout, or one that
		// is not l0 or l1, may remove what is below it, so the paths known so far are forgotten
		known := map[string]byte{}
		for _, d := range img.Config.RootFS.DiffIDs {
			var l []byte
			for _, r := range raw {
				if digest(r) == d {
					l = r
				}
			}
			set, wh := map[string]byte{}, l == nil
			for tr := tar.NewReader(bytes.NewReader(l)); ; {
				h, err := tr.Next()
				if err != nil {
					break
				}
				switch p := path.Clean("/" + h.Name); {
				case strings.HasPrefix(path.Base(p), ".wh."):
					wh = true
				case h.Typeflag == tar.TypeChar || h.Typeflag == tar.TypeBlock || h.Typeflag == tar.TypeXGlobalHeader:
					// rootless podman makes nothing for these, so what is below stays (#217)
				default:
					set[p] = h.Typeflag
				}
			}
			if wh {
				clear(known)
			}
			maps.Copy(known, set)
		}
		for q := img.Config.Config.WorkingDir; q != "" && q != "/"; q = path.Dir(q) {
			if known[q] == tar.TypeSymlink || known[q] == tar.TypeLink {
				t.Fatalf("WORKDIR %q passed with a link at %q", img.Config.Config.WorkingDir, q)
			}
		}
	})
}

// FuzzCheckRelease: a file passes only if SHA256SUMS has the line "<its sha256>  <name>".
func FuzzCheckRelease(f *testing.F) {
	a := []byte("task image")
	f.Add(Sums(map[string][]byte{"image/linux-arm64/task.oci.tar": a, "install.sh": []byte("x")}), "image/linux-arm64/task.oci.tar", a)
	f.Add(Sums(map[string][]byte{"image/linux-arm64/task.oci.tar": a}), "image/linux-amd64/task.oci.tar", a)
	tmp := f.TempDir()
	f.Fuzz(func(t *testing.T, sums []byte, name string, b []byte) {
		if refused(t, CheckRelease(put(t, tmp, "SHA256SUMS", sums), name, put(t, tmp, "a", b))) {
			return
		}
		if line := "\n" + strings.TrimPrefix(digest(b), "sha256:") + "  " + name + "\n"; !strings.Contains("\n"+string(sums)+"\n", line) {
			t.Fatalf("passed: SHA256SUMS %q has no line %q", sums, line)
		}
	})
}

// line is one entry of a fuzzed layer: its clean absolute path, its type, and its link target or its bytes.
type line struct {
	p    string
	typ  byte
	rest string
}

// fuzzLayer is the layer s describes, one entry a line: its typeflag byte, its name, then a space and its link target or
// its bytes. It leaves out a line the tar writer refuses.
func fuzzLayer(s string) (raw []byte, es []line) {
	var b bytes.Buffer
	tw := tar.NewWriter(&b)
	for _, l := range strings.Split(s, "\n") {
		if l == "" {
			continue
		}
		n, rest, _ := strings.Cut(l[1:], " ")
		h := tar.Header{Typeflag: l[0], Name: n, Mode: 0o755}
		if h.Typeflag == 0 { // the reader gives the old regular file's type as this one
			h.Typeflag = tar.TypeReg
		}
		switch h.Typeflag {
		case tar.TypeReg:
			h.Size = int64(len(rest))
		case tar.TypeSymlink, tar.TypeLink:
			h.Linkname = rest
		default:
			rest = ""
		}
		if tw.WriteHeader(&h) != nil {
			continue
		}
		if h.Typeflag == tar.TypeReg {
			io.WriteString(tw, rest)
		}
		es = append(es, line{path.Clean("/" + n), h.Typeflag, rest})
	}
	tw.Close()
	return b.Bytes(), es
}

// FuzzReadFile: what ReadFile gives of an image of two layers (fuzzLayer) is what they leave at that path, each applied
// to the one below.
func FuzzReadFile(f *testing.F) {
	const name = "var/lib/dpkg/status"
	f.Add("5var/\n0var/lib/dpkg/status one", "0etc/x y", name)
	f.Add("0var/lib/dpkg/status one", "0var/lib/dpkg/status two", name)
	f.Add("0var/lib/dpkg/status one", "0var/lib/dpkg/.wh.status", name)
	f.Add("0var/lib/dpkg/status one", "0var/.wh..wh..opq\n0var/lib/dpkg/status two", name)
	f.Add("0var/lib/dpkg/status one", "2var/lib /etc", name)
	f.Add("0a one", "1a b", "a")
	tmp := f.TempDir()
	f.Fuzz(func(t *testing.T, l0, l1, name string) {
		at := map[string]string{} // the files the layers leave, by path; a link or a dir is no file
		var layers [][]byte
		for _, s := range []string{l0, l1} {
			raw, es := fuzzLayer(s)
			layers = append(layers, raw)
			set := map[string]string{}
			for _, e := range es {
				d, base := path.Split(e.p)
				w, wh := strings.CutPrefix(base, ".wh.")
				switch gone := path.Join(d, w); {
				case wh:
					if w == ".wh..opq" {
						gone = path.Clean(d)
					}
					maps.DeleteFunc(at, func(q, _ string) bool {
						return q == gone || strings.HasPrefix(q, strings.TrimSuffix(gone, "/")+"/")
					})
				case e.typ == tar.TypeReg:
					set[e.p] = e.rest
				}
			}
			maps.Copy(at, set)
		}
		p := put(t, tmp, "a.tar", Build(layers, Config{}, "x"))
		if _, err := check(p); refused(t, err) {
			return
		}
		b, err := ReadFile(p, name, 64)
		want, ok := at["/"+name]
		if err == nil && (!ok || string(b) != want) || errors.Is(err, fs.ErrNotExist) && ok {
			t.Fatalf("%q: %q %v, the layers leave %q %v", name, b, err, want, ok)
		}
	})
}

// FuzzCheckOn: an image that passes against its base, each of one layer (fuzzLayer), has each of agentbox's own paths as
// the base has it.
func FuzzCheckOn(f *testing.F) {
	const from = "5usr/\n5usr/local/\n5usr/local/bin/\n0usr/local/bin/claude x\n2usr/local/bin/go /opt/go/bin/go\n5workspace/"
	f.Add(from, from+"\n0usr/bin/hello y")
	f.Add(from, from+"\n0usr/local/bin/claude y")
	f.Add(from, from+"\n2x usr/local\n0x/bin/claude y")
	f.Add(from, from+"\n1y usr/local/bin/claude")
	f.Add(from, from+"\n0usr/local/bin/.wh.claude")
	f.Add(from, from+"\n2usr/local etc")
	f.Add(from, "5usr/\n5usr/local/")
	tmp := f.TempDir()
	f.Fuzz(func(t *testing.T, from, to string) {
		// arch writes the archive, and gives what its layer's last entry at each own path is
		arch := func(name, s string) (p string, last map[string]line, odd bool) {
			raw, es := fuzzLayer(s)
			last = map[string]line{}
			for _, e := range es {
				is, above := ownPath(e.p)
				if is {
					last[e.p] = e
				}
				odd = odd || above && e.typ != tar.TypeDir || strings.HasPrefix(path.Base(e.p), ".wh.")
			}
			return put(t, tmp, name, Build([][]byte{raw}, Config{}, "x")), last, odd
		}
		base, want, _ := arch("base.tar", from)
		p, got, odd := arch("a.tar", to)
		for _, a := range []string{base, p} {
			if _, err := check(a); refused(t, err) {
				return
			}
		}
		if refused(t, CheckOn(p, base)) {
			return
		}
		if odd || !maps.Equal(want, got) {
			t.Fatalf("passed: the base has %v, the image %v, odd %v", want, got, odd)
		}
	})
}
