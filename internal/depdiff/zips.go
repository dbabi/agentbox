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

	"agentbox/internal/depcheck"
)

// zipState is what the zip of its module says of a vendored file.
type zipState int

const (
	noZip    zipState = iota // there is none, or nobody looked
	sameZip                  // it has the same bytes, and the file has nothing that it can't have from there
	oddFile                  // it has the same bytes, but the file has another link, an attribute or a bit that lets it run
	otherZip                 // it has other bytes there, or no such file
)

// zips are the module zips that the proxy keeps for the agent. No task writes there, so this file opens them by name, and nothing in it
// opens a file of a tree. Yet a zip counts only by its hash, which is go's.
type zips struct {
	dir    string
	at     map[string][]string // the files by the module and the version, as "path@version"; nil until the first is needed
	hashes map[string]string   // of the files that were read: many a vendor/ can have one module, and the hash of a large one takes seconds
	goes   map[string]string   // the Go versions of the modules in those that find gave
}

// find is the zip of a module, "path version", with the hash that a go.sum has for it, and the module's Go version, or nil if there is
// none that is whole.
func (z *zips) find(module, hash string) (*zip.ReadCloser, string, error) {
	if hash == "" {
		return nil, "", nil // a broken zip has none either
	}
	if z.at == nil {
		if err := z.scan(); err != nil {
			return nil, "", err
		}
	}
	module = strings.Replace(module, " ", "@", 1)
	for _, name := range z.at[module] {
		at := path.Join(z.dir, name)
		if _, ok := z.hashes[name]; !ok {
			z.hashes[name], _ = dirhash.HashZip(at, dirhash.Hash1) // "" for a broken one
		}
		if z.hashes[name] == hash {
			if f, err := zip.OpenReader(at); err == nil { // else the proxy has dropped it since
				if _, ok := z.goes[name]; !ok {
					z.goes[name] = goVersion(f, module+"/go.mod")
				}
				return f, z.goes[name], nil
			}
		}
	}
	return nil, "", nil
}

// goVersion is the Go version of the module in z, whose go.mod has the name at, "" if that can't be read.
func goVersion(z *zip.ReadCloser, at string) string {
	for _, e := range z.File {
		if e.Name != at {
			continue
		}
		r, err := e.Open()
		if err != nil {
			return ""
		}
		defer r.Close()
		b, err := io.ReadAll(io.LimitReader(r, depcheck.MaxFile))
		if err != nil {
			return ""
		}
		return depcheck.GoVersion(b)
	}
	return depcheck.DefaultGo
}

// scan finds the zips by the name of their first entry, which starts with "path@version/". The proxy has a database of them, but it is
// open in the running proxy.
func (z *zips) scan() error {
	z.at, z.hashes, z.goes = map[string][]string{}, map[string]string{}, map[string]string{}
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
