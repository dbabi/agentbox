package image

import (
	"archive/tar"
	"compress/gzip"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"os"
	"path"
	"slices"
	"strings"
	"syscall"
)

// ReadFile is the regular file name (a clean relative path, such as var/lib/dpkg/status) of the image in the archive at
// p, at most max bytes, as a container of the image would see it (#757): from the top layer that has it, unless a
// layer above hides it, which is fs.ErrNotExist. A link there, or a parent that is no dir, is an error. ArchiveCheck
// passed p, and only root can write it: ReadFile hashes nothing again but the manifest.
func ReadFile(p, name string, max int64) ([]byte, error) {
	bs, err := ReadFiles(p, max, name)
	return bs[name], err
}

// ReadFiles is ReadFile of each of names, in one pass (#758): to unpack a real image's layers takes ten seconds or more.
func ReadFiles(p string, max int64, names ...string) (map[string][]byte, error) {
	for _, n := range names {
		if !fs.ValidPath(n) || n == "." {
			return nil, fmt.Errorf("image file %.80q: want a clean relative path", n)
		}
	}
	fh, layers, err := openLayers(p)
	if err != nil {
		return nil, err
	}
	defer fh.Close()
	bs, left := map[string][]byte{}, slices.Clone(names)
	for i := len(layers) - 1; i >= 0 && len(left) > 0; i-- {
		r, err := layerOf(fh, layers[i])
		if err != nil {
			return nil, err
		}
		got, hidden, err := layerFiles(r, left, max)
		if err != nil {
			return nil, err
		}
		maps.Copy(bs, got)
		left = slices.DeleteFunc(left, func(n string) bool { _, ok := got[n]; return ok })
		if i := slices.IndexFunc(left, func(n string) bool { return hidden[n] }); i >= 0 {
			left = left[i:]
			break
		}
	}
	if len(left) > 0 {
		return nil, fmt.Errorf("the image has no %s: %w", left[0], fs.ErrNotExist)
	}
	return bs, nil
}

// openLayers opens the archive at p, which ArchiveCheck passed, and reads which layers its manifest names, in order.
func openLayers(p string) (fh *os.File, layers []descriptor, err error) {
	if fh, err = os.OpenFile(p, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0); err != nil {
		return nil, nil, err
	}
	defer func() {
		if err != nil {
			fh.Close()
		}
	}()
	r, err := entryOf(fh, "index.json")
	if err != nil {
		return nil, nil, err
	}
	ix, err := io.ReadAll(io.LimitReader(r, maxJSON+1))
	if err != nil {
		return nil, nil, err
	}
	var x index
	if err := strict(ix, &x); err != nil || len(x.Manifests) != 1 {
		return nil, nil, refuse(BadArchive, "index.json must name exactly one manifest (%v)", err)
	}
	mb, err := smallBlob(fh, x.Manifests[0])
	if err != nil {
		return nil, nil, err
	}
	m, err := readManifest(mb)
	return fh, m.Layers, err
}

// layerOf is layer d's tar, ungzipped, its bytes next in fh.
func layerOf(fh *os.File, d descriptor) (io.Reader, error) {
	r, err := entryOf(fh, "blobs/sha256/"+strings.TrimPrefix(d.Digest, "sha256:"))
	if err == nil && d.MediaType == layerGzip {
		return gzip.NewReader(r)
	}
	return r, err
}

// entryOf is the archive's entry name, its bytes next in fh.
func entryOf(fh *os.File, name string) (io.Reader, error) {
	if _, err := fh.Seek(0, io.SeekStart); err != nil {
		return nil, err
	}
	for tr := tar.NewReader(fh); ; {
		h, err := tr.Next()
		if err != nil {
			return nil, refuse(BadArchive, "no %s (%v)", name, err)
		}
		if strings.TrimPrefix(path.Clean(h.Name), "./") == name {
			return tr, nil
		}
	}
}

// layerFiles are the bytes of each of names (relative, clean) that one layer has, and which of them the layer hides in
// the layers below it (by a whiteout of it or of a dir above it, or an opaque dir above it).
func layerFiles(r io.Reader, names []string, max int64) (got map[string][]byte, hidden map[string]bool, err error) {
	got, hidden = map[string][]byte{}, map[string]bool{}
	for tr := tar.NewReader(r); ; {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			return got, hidden, nil
		}
		if err != nil {
			return nil, nil, err
		}
		n := path.Clean("/" + h.Name)
		dir, base := path.Split(n)
		dir = path.Clean(dir)
		gone, wh := strings.CutPrefix(base, ".wh.")
		for _, name := range names {
			switch p := "/" + name; {
			case base == ".wh..wh..opq":
				hidden[name] = hidden[name] || dir == "/" || on(dir, p)
			case wh:
				hidden[name] = hidden[name] || on(path.Join(dir, gone), p)
			case n == p && h.Typeflag == tar.TypeReg:
				if h.Size > max {
					return nil, nil, fmt.Errorf("%s is %d bytes: at most %d", p, h.Size, max)
				}
				if got[name], err = io.ReadAll(tr); err != nil {
					return nil, nil, err
				}
			case n == p, n != "/" && h.Typeflag != tar.TypeDir && on(n, p):
				return nil, nil, fmt.Errorf("%s is no regular file under real dirs: %s has type %q", p, n, h.Typeflag)
			}
		}
	}
}

// Load loads a checked archive into a podman (#173): the task image's base into its build's (#757), or any image whose
// config digest rootd kept. ArchiveCheck on it must give cfg; only then does podman load read it, and the image must be
// there under that digest.
func Load(archive, cfg string, podman func(args ...string) error) error {
	got, err := ArchiveCheck(archive)
	if err != nil {
		return err
	}
	if got != cfg {
		return refuse(BlobMismatch, "the archive's config is %s, its maker kept %s", got, cfg)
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
