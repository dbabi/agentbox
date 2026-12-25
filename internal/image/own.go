package image

import (
	"archive/tar"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"maps"
	"path"
	"slices"
	"strings"
)

// own are agentbox's own paths in the task image (image/task/Containerfile): the agents' CLIs and what they run on, the
// policy files, the apt source that names the image's snapshot, and what rootd mounts over in a task.
var own = []string{"/etc/apt/sources.list.d/ubuntu.sources", "/etc/claude-code", "/etc/codex", "/etc/opencode", "/etc/resolv.conf",
	"/home/agent", "/opt/agentbox", "/opt/go", "/opt/markitdown", "/opt/playwright", "/usr/local/bin", "/usr/local/lib/node_modules",
	"/workspace"}

// ownPath reports whether p is one of agentbox's own paths or below one, and whether it is a dir above one.
func ownPath(p string) (is, above bool) {
	for _, o := range own {
		is = is || p == o || strings.HasPrefix(p, o+"/")
		above = above || on(p, o) && p != o
	}
	return is, above
}

// CheckOn refuses the workbench image in archive when one of agentbox's own paths there is not as in base, the archive
// of the image it was built from (#758): each entry must have the same type, mode, owner, link target, extended
// attributes and bytes, with none added and none gone. ArchiveCheck passed both, and only root can write them.
func CheckOn(archive, base string) error {
	want, got := map[string][32]byte{}, map[string]bool{}
	if err := eachOwn(base, func(p string, fact [32]byte) error { want[p] = fact; return nil }); err != nil {
		return fmt.Errorf("the base: %w", err)
	}
	err := eachOwn(archive, func(p string, fact [32]byte) error {
		if w, ok := want[p]; !ok || w != fact {
			return refuse(OwnPath, "%.80q is not as the base has it", p)
		}
		got[p] = true
		return nil
	})
	for _, p := range slices.Sorted(maps.Keys(want)) {
		if err == nil && !got[p] {
			err = refuse(OwnPath, "%.80q of the base is gone", p)
		}
	}
	return err
}

// eachOwn calls f with each entry at one of agentbox's own paths in the archive at p, and a hash of what it holds. The
// archive has one layer, as a build writes it (build.Run). eachOwn refuses a layer that could change such a path from
// elsewhere: with a whiteout, with a link in place of a dir above one or with an entry below a link, or by a hard link
// between one and another path, as its owner and mode are both paths'.
func eachOwn(p string, f func(p string, fact [32]byte) error) error {
	fh, layers, err := openLayers(p)
	if err != nil {
		return err
	}
	defer fh.Close()
	if len(layers) != 1 {
		return refuse(OwnPath, "%d layers: a build writes one", len(layers))
	}
	r, err := layerOf(fh, layers[0])
	if err != nil {
		return err
	}
	links := newLinkSet()
	for tr := tar.NewReader(r); ; {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return refuse(BadArchive, "layer tar: %v", err)
		}
		n, to := path.Clean("/"+h.Name), path.Clean("/"+h.Linkname)
		is, above := ownPath(n)
		hard := h.Typeflag == tar.TypeLink
		toOwn, _ := ownPath(to)
		switch {
		case strings.HasPrefix(path.Base(n), ".wh."):
			return refuse(OwnPath, "%.80q is a whiteout, which no build of one layer writes", h.Name)
		case above && h.Typeflag != tar.TypeDir:
			return refuse(OwnPath, "%.80q has type %q: want a dir", n, h.Typeflag)
		case links.above(n) || hard && links.above(to):
			return refuse(OwnPath, "%.80q or its target lies below a link of the layer", n)
		case hard && is != toOwn:
			return refuse(OwnPath, "a hard link joins %.80q and %.80q", n, to)
		case (hard || h.Typeflag == tar.TypeSymlink) && !links.add(n):
			return refuse(OwnPath, "a layer of more than %d links: the check keeps each", maxLinks)
		}
		if !is {
			continue
		}
		s := sha256.New()
		fmt.Fprintf(s, "%q %o %d %d %q %d %d\n", h.Typeflag, h.Mode&0o7777, h.Uid, h.Gid, h.Linkname, h.Devmajor, h.Devminor)
		for _, k := range slices.Sorted(maps.Keys(h.PAXRecords)) {
			if strings.HasPrefix(k, "SCHILY.xattr.") {
				fmt.Fprintf(s, "%q=%q\n", k, h.PAXRecords[k])
			}
		}
		if _, err := io.Copy(s, tr); err != nil {
			return refuse(BadArchive, "layer entry %.80q: %v", h.Name, err)
		}
		if err := f(n, [32]byte(s.Sum(nil))); err != nil {
			return err
		}
	}
}
