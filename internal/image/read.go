package image

import (
	"archive/tar"
	"compress/gzip"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"strings"
	"syscall"
)

// ReadFile is the regular file name (a clean relative path, such as var/lib/dpkg/status) of the image in the archive at
// p, at most max bytes, as a container of the image would see it (#757): from the top layer that has it, unless a
// layer above hides it, which is fs.ErrNotExist. A link there, or a parent that is no dir, is an error. ArchiveCheck
// passed p, and only root can write it: ReadFile hashes nothing again but the manifest.
func ReadFile(p, name string, max int64) ([]byte, error) {
	if !fs.ValidPath(name) || name == "." {
		return nil, fmt.Errorf("image file %.80q: want a clean relative path", name)
	}
	fh, err := os.OpenFile(p, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	defer fh.Close()
	r, err := entryOf(fh, "index.json")
	if err != nil {
		return nil, err
	}
	ix, err := io.ReadAll(io.LimitReader(r, maxJSON+1))
	if err != nil {
		return nil, err
	}
	var x index
	if err := strict(ix, &x); err != nil || len(x.Manifests) != 1 {
		return nil, refuse(BadArchive, "index.json must name exactly one manifest (%v)", err)
	}
	mb, err := smallBlob(fh, x.Manifests[0])
	if err != nil {
		return nil, err
	}
	m, err := readManifest(mb)
	if err != nil {
		return nil, err
	}
	for i := len(m.Layers) - 1; i >= 0; i-- {
		r, err := entryOf(fh, "blobs/sha256/"+strings.TrimPrefix(m.Layers[i].Digest, "sha256:"))
		if err == nil && m.Layers[i].MediaType == layerGzip {
			r, err = gzip.NewReader(r)
		}
		if err != nil {
			return nil, err
		}
		b, hidden, err := layerFile(r, "/"+name, max)
		if b != nil || err != nil {
			return b, err
		}
		if hidden {
			break
		}
	}
	return nil, fmt.Errorf("the image has no %s: %w", name, fs.ErrNotExist)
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

// layerFile is file p (absolute, clean) of one layer: its bytes, nil when the layer has none, and whether the layer
// hides the p of the layers below it (a whiteout of p or of a dir above it, or an opaque dir above it).
func layerFile(r io.Reader, p string, max int64) (b []byte, hidden bool, err error) {
	for tr := tar.NewReader(r); ; {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			return b, hidden, nil
		}
		if err != nil {
			return nil, false, err
		}
		n := path.Clean("/" + h.Name)
		dir, base := path.Split(n)
		dir = path.Clean(dir)
		switch gone, wh := strings.CutPrefix(base, ".wh."); {
		case base == ".wh..wh..opq":
			hidden = hidden || dir == "/" || on(dir, p)
		case wh:
			hidden = hidden || on(path.Join(dir, gone), p)
		case n == p && h.Typeflag == tar.TypeReg:
			if h.Size > max {
				return nil, false, fmt.Errorf("%s is %d bytes: at most %d", p, h.Size, max)
			}
			if b, err = io.ReadAll(tr); err != nil {
				return nil, false, err
			}
			if b == nil {
				b = []byte{}
			}
		case n == p, n != "/" && h.Typeflag != tar.TypeDir && on(n, p):
			return nil, false, fmt.Errorf("%s is no regular file under real dirs: %s has type %q", p, n, h.Typeflag)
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
