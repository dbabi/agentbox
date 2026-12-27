package depdiff

import (
	"archive/zip"
	"encoding/binary"
	"errors"
	"io"
	"io/fs"
	"os"
	"path"
	"strings"

	"golang.org/x/mod/sumdb/dirhash"

	"agentbox/internal/treediff"
	"agentbox/internal/wsfs"
)

// zipState is what the zip of its module says of a vendored file.
type zipState int

const (
	noZip    zipState = iota // there is none, or nobody looked
	sameZip                  // it has the same bytes, and the file has nothing that it can't have from there
	oddFile                  // it has the same bytes, but the file has another link, an attribute or a bit that lets it run
	otherZip                 // it has other bytes there, or no such file
)

// zips are the module zips that the proxy keeps for the agent. No task writes there. Yet a zip counts only by its hash, which is go's.
type zips struct {
	dir string
	at  map[string][]string // the files by the module and the version, as "path@version"; nil until the first is needed
}

// find is the zip of a module, "path version", with the hash that a go.sum has for it, or nil if there is none that is whole.
func (z *zips) find(module, hash string) (*zip.ReadCloser, error) {
	if z.at == nil {
		if err := z.scan(); err != nil {
			return nil, err
		}
	}
	for _, name := range z.at[strings.Replace(module, " ", "@", 1)] {
		if h, err := dirhash.HashZip(path.Join(z.dir, name), dirhash.Hash1); err == nil && h == hash {
			return zip.OpenReader(path.Join(z.dir, name))
		}
	}
	return nil, nil
}

// scan finds the zips by the name of their first entry, which starts with "path@version/". The proxy has a database of them, but it is
// open in the running proxy.
func (z *zips) scan() error {
	z.at = map[string][]string{}
	files, err := os.ReadDir(z.dir)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	for _, e := range files {
		name := first(path.Join(z.dir, e.Name()))
		if at := strings.Index(name, "@"); at > 0 {
			version, _, _ := strings.Cut(name[at:], "/")
			z.at[name[:at]+version] = append(z.at[name[:at]+version], e.Name())
		}
	}
	return err
}

// first is the name of the first entry of the zip at name, "" for another file or one that is gone.
func first(name string) string {
	f, err := os.Open(name)
	if err != nil {
		return ""
	}
	defer f.Close()
	var head [30]byte
	if _, err := io.ReadFull(f, head[:]); err != nil || string(head[:4]) != "PK\x03\x04" {
		return ""
	}
	b := make([]byte, binary.LittleEndian.Uint16(head[26:]))
	if _, err := io.ReadFull(f, b); err != nil {
		return ""
	}
	return string(b)
}

// compare says of each file of g that S has, all below dir, what the zip of its module has at the same path. found is whether there is a
// zip.
func (d *diff) compare(g *pkg, dir string, p pin) (found bool, err error) {
	z, err := d.zips.find(module(p), p.hash)
	if z == nil || err != nil {
		return false, err
	}
	defer z.Close()
	entries := make(map[string]*zip.File, len(z.File))
	for _, f := range z.File {
		entries[f.Name] = f
	}
	for i := range g.files {
		c := &g.files[i]
		if c.verb == deleted {
			continue
		}
		c.zip = otherZip
		if e := entries[strings.Replace(module(p), " ", "@", 1)+"/"+below(dir, c.path)]; e != nil && c.now.IsRegular() {
			if c.zip, err = d.sameAs(e, c); err != nil {
				return true, err
			}
		}
	}
	return true, nil
}

// sameAs compares the file of S in c with the entry e of a zip.
func (d *diff) sameAs(e *zip.File, c *change) (zipState, error) {
	f, err := wsfs.Open(d.trees[1], c.path)
	if err != nil {
		return 0, err
	}
	defer f.Close()
	r, err := e.Open()
	if err != nil {
		return 0, err
	}
	defer r.Close()
	if same, err := treediff.Equal(d.l, d.trees[1], c.path, f, r); err != nil || !same {
		return otherZip, err
	}
	state := sameZip
	if f.Links != 1 || c.now&^c.was&(0o111|fs.ModeSetuid|fs.ModeSetgid) != 0 {
		state = oddFile
	}
	return state, f.Attrs(d.trees[1], c.path, func(string, []byte) error {
		state = oddFile
		return nil
	})
}
