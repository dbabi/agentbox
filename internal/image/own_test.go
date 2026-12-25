package image

import (
	"archive/tar"
	"bytes"
	"os"
	"path"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"
)

// TestOwnPaths: own names each path the task image's Containerfile writes, so a new one there can't go unchecked in a
// workbench image.
func TestOwnPaths(t *testing.T) {
	b, err := os.ReadFile("../../image/task/Containerfile")
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for l := range strings.Lines(string(b)) {
		if strings.HasPrefix(l, "#") {
			continue
		}
		for _, p := range regexp.MustCompile(`/(?:etc|home|opt|srv|usr/local|var|workspace)\b[^ ;"\n*]*`).FindAllString(l, -1) {
			n++
			if is, above := ownPath(path.Clean(p)); !is && !above {
				t.Errorf("own lacks %s, which the Containerfile writes", p)
			}
		}
	}
	if n < 20 {
		t.Errorf("only %d paths found in the Containerfile", n)
	}
	for p, want := range map[string][2]bool{"/usr/local/bin/claude": {true, false}, "/usr/local/bin": {true, false}, "/usr/local": {false, true},
		"/usr": {false, true}, "/": {false, false}, "/usr/local/binx": {false, false}, "/usr/bin/git": {false, false}} {
		if is, above := ownPath(p); [2]bool{is, above} != want {
			t.Errorf("ownPath(%s) = %v %v", p, is, above)
		}
	}
}

type hdr struct {
	tar.Header
	body string
}

func layerOfHdrs(t *testing.T, hs ...hdr) []byte {
	t.Helper()
	var b bytes.Buffer
	tw := tar.NewWriter(&b)
	for _, h := range hs {
		if h.Typeflag == 0 {
			h.Typeflag = tar.TypeReg
		}
		if h.Typeflag == tar.TypeReg {
			h.Size = int64(len(h.body))
		}
		if h.Mode == 0 {
			h.Mode = 0o755
		}
		if err := tw.WriteHeader(&h.Header); err != nil {
			t.Fatal(err)
		}
		tw.Write([]byte(h.body))
	}
	tw.Close()
	return b.Bytes()
}

// A workbench image keeps agentbox's own paths as its base has them, whatever else a package's install changed.
func TestCheckOn(t *testing.T) {
	d := func(n string) hdr { return hdr{Header: tar.Header{Name: n, Typeflag: tar.TypeDir}} }
	f := func(n, body string) hdr { return hdr{Header: tar.Header{Name: n}, body: body} }
	l := func(n, to string, typ byte) hdr { return hdr{Header: tar.Header{Name: n, Linkname: to, Typeflag: typ}} }
	with := func(h hdr, f func(*tar.Header)) hdr { f(&h.Header); return h }
	base := []hdr{d("bin/"), f("bin/git", "git"), d("usr/"), d("usr/local/"), d("usr/local/bin/"), f("usr/local/bin/claude", "claude"),
		l("usr/local/bin/uvx", "usr/local/bin/claude", tar.TypeLink), l("usr/local/bin/go", "/opt/go/bin/go", tar.TypeSymlink), d("workspace/")}
	arch := func(ls ...[]hdr) string {
		var bs [][]byte
		for _, hs := range ls {
			bs = append(bs, layerOfHdrs(t, hs...))
		}
		p := write(t, Build(bs, Config{Architecture: "arm64", OS: "linux"}, "x"))
		if _, err := ArchiveCheck(p); err != nil {
			t.Fatal(err)
		}
		return p
	}
	from := arch(base)
	// edit is base with the entry named n in place of its own, or without it
	edit := func(n string, hs ...hdr) []hdr {
		i := slices.IndexFunc(base, func(h hdr) bool { return h.Name == n })
		return slices.Concat(base[:i], hs, base[i+1:])
	}
	and := func(hs ...hdr) []hdr { return slices.Concat(base, hs) }
	claude := f("usr/local/bin/claude", "claude")
	for _, c := range []struct {
		what   string
		layers [][]hdr
		want   string
	}{
		{"the base itself", [][]hdr{base}, ""},
		{"a package's files, and another git", [][]hdr{slices.Concat(edit("bin/git", f("bin/git", "git 2")), []hdr{f("usr/bin/hello", "hello"), l("usr/lib/x", "/etc/y", tar.TypeSymlink)})}, ""},
		{"another time on claude", [][]hdr{edit("usr/local/bin/claude", with(claude, func(h *tar.Header) { h.ModTime = time.Unix(9, 0) }))}, ""},
		{"other bytes", [][]hdr{edit("usr/local/bin/claude", f("usr/local/bin/claude", "other!"))}, OwnPath},
		{"other bytes, later in the layer", [][]hdr{and(f("./usr/local/bin/claude", "other!"))}, OwnPath},
		{"another mode", [][]hdr{edit("usr/local/bin/claude", with(claude, func(h *tar.Header) { h.Mode = 0o4755 }))}, OwnPath},
		{"another owner", [][]hdr{edit("usr/local/bin/claude", with(claude, func(h *tar.Header) { h.Uid = 1000 }))}, OwnPath},
		{"another group", [][]hdr{edit("usr/local/bin/claude", with(claude, func(h *tar.Header) { h.Gid = 1000 }))}, OwnPath},
		{"another dir mode", [][]hdr{edit("usr/local/bin/", with(d("usr/local/bin/"), func(h *tar.Header) { h.Mode = 0o777 }))}, OwnPath},
		{"a capability", [][]hdr{edit("usr/local/bin/claude", with(claude, func(h *tar.Header) { h.PAXRecords = map[string]string{"SCHILY.xattr.security.capability": "x"} }))}, OwnPath},
		{"another link target", [][]hdr{edit("usr/local/bin/go", l("usr/local/bin/go", "/usr/bin/go", tar.TypeSymlink))}, OwnPath},
		{"an empty file in place of a dir", [][]hdr{edit("workspace/", f("workspace", ""))}, OwnPath},
		{"one gone", [][]hdr{edit("workspace/")}, OwnPath},
		{"one more", [][]hdr{and(f("usr/local/bin/hello", "hello"))}, OwnPath},
		{"a link in place of a dir above", [][]hdr{and(l("usr/local", "/etc", tar.TypeSymlink))}, OwnPath},
		{"an entry below a link", [][]hdr{and(l("x", "usr/local/bin", tar.TypeSymlink), f("x/claude", "other!"))}, OwnPath},
		{"a hard link to one", [][]hdr{and(l("usr/bin/x", "usr/local/bin/claude", tar.TypeLink))}, OwnPath},
		{"a hard link to one, through a link", [][]hdr{and(l("x", "usr/local/bin", tar.TypeSymlink), l("usr/bin/x", "x/claude", tar.TypeLink))}, OwnPath},
		{"one a hard link to another path", [][]hdr{edit("usr/local/bin/claude", l("usr/local/bin/claude", "bin/git", tar.TypeLink))}, OwnPath},
		{"a whiteout", [][]hdr{and(f("usr/local/bin/.wh.claude", ""))}, OwnPath},
		{"an opaque dir", [][]hdr{and(f("usr/.wh..wh..opq", ""))}, OwnPath},
		{"a second layer", [][]hdr{base, {f("usr/bin/hello", "hello")}}, OwnPath},
	} {
		if err := CheckOn(arch(c.layers...), from); code(err) != c.want {
			t.Errorf("%s: %v, want %q", c.what, err, c.want)
		}
	}
	if err := CheckOn(from, arch(base, base)); code(err) != OwnPath {
		t.Errorf("a base of two layers: %v", err)
	}
	old := maxLinks
	defer func() { maxLinks = old }()
	maxLinks = 2
	if err := CheckOn(from, from); err != nil {
		t.Errorf("two links of two: %v", err)
	}
	maxLinks = 1
	if err := CheckOn(from, from); code(err) != OwnPath {
		t.Errorf("two links of one: %v", err)
	}
}
