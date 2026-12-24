package image

import (
	"archive/tar"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"syscall"
	"time"
)

// Platform is the one linux/<arch> image manifest an OCI index names (#173): arm64 takes variant v8 or none, amd64
// none. An index that is not OCI, an entry for the platform of another type or past the caps, and none or two entries
// for it are refused.
func Platform(b []byte, arch string) (digest string, size int64, err error) {
	var x struct {
		SchemaVersion int    `json:"schemaVersion"`
		MediaType     string `json:"mediaType"`
		Manifests     []struct {
			MediaType string `json:"mediaType"`
			Digest    string `json:"digest"`
			Size      int64  `json:"size"`
			Platform  *struct {
				Architecture string `json:"architecture"`
				OS           string `json:"os"`
				Variant      string `json:"variant"`
			} `json:"platform"`
		} `json:"manifests"`
	}
	if err := strict(b, &x); err != nil || x.SchemaVersion != 2 || x.MediaType != indexType {
		return "", 0, refuse(BadArchive, "not an OCI image index (%v)", err)
	}
	n := 0
	for _, m := range x.Manifests {
		p := m.Platform
		if p == nil || p.OS != "linux" || p.Architecture != arch || !(p.Variant == "" || arch == "arm64" && p.Variant == "v8") {
			continue
		}
		if n++; m.MediaType != manifestType || !reDigest.MatchString(m.Digest) || m.Size <= 0 || m.Size > maxJSON {
			return "", 0, refuse(BadArchive, "the index's linux/%s entry %.80s, %.80q of %d bytes: want an OCI image manifest of at most %d bytes",
				arch, m.Digest, m.MediaType, m.Size, maxJSON)
		}
		digest, size = m.Digest, m.Size
	}
	if n != 1 {
		return "", 0, refuse(BadArchive, "the index has %d linux/%s image manifests: want one", n, arch)
	}
	return digest, size, nil
}

// LayoutIndex is a pulled base's index.json: its one manifest, named BaseName(r).
func LayoutIndex(r Ref, digest string, size int64) []byte {
	b, _ := json.Marshal(index{SchemaVersion: 2, Manifests: []descriptor{{MediaType: manifestType, Digest: digest, Size: size,
		Annotations: map[string]string{refName: BaseName(r)}}}})
	return b
}

// OCILayout is an OCI layout's oci-layout file.
const OCILayout = `{"imageLayoutVersion":"1.0.0"}`

// CheckPin checks that the archive at p, which ArchiveCheck passed, is r's image for linux/<arch> (#173): its one
// manifest is the one r pins, itself or as the linux/<arch> entry of the pinned index, whose blob the archive holds,
// and its name is BaseName(r).
func CheckPin(p string, r Ref, arch string) error {
	fh, err := os.OpenFile(p, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return err
	}
	defer fh.Close()
	var ix, pin []byte
	err = walk(fh, func(name string, rd io.Reader) error {
		var dst *[]byte
		switch name {
		case "index.json":
			dst = &ix
		case "blobs/sha256/" + r.Hex():
			dst = &pin
		default:
			_, err := io.Copy(io.Discard, rd)
			return err
		}
		b, err := io.ReadAll(io.LimitReader(rd, maxJSON+1))
		if err == nil && len(b) > maxJSON {
			return refuse(BlobMismatch, "%s is over %d bytes: no index or manifest", name, maxJSON)
		}
		*dst = b
		return err
	})
	if err != nil {
		return err
	}
	var x index
	if err := strict(ix, &x); err != nil || len(x.Manifests) != 1 {
		return refuse(BadArchive, "index.json must name exactly one manifest (%v)", err)
	}
	d := x.Manifests[0]
	if len(d.Annotations) != 1 || d.Annotations[refName] != BaseName(r) {
		return refuse(BadArchive, "index.json's manifest is not named %s", BaseName(r))
	}
	if !bytes.Equal(ix, LayoutIndex(r, d.Digest, d.Size)) { // the one file podman reads first: nothing else the unit chose
		return refuse(BadArchive, "index.json is not the one LayoutIndex writes for %s", BaseName(r))
	}
	if d.Digest == r.Digest {
		return nil // a manifest pin
	}
	if pin == nil || digestOf(pin) != r.Digest {
		return refuse(BlobMismatch, "the archive holds no blob of the pinned digest %s, and its manifest %.80s is not it", r.Digest, d.Digest)
	}
	dg, size, err := Platform(pin, arch)
	if err != nil {
		return err
	}
	if dg != d.Digest || size != d.Size {
		return refuse(BlobMismatch, "the archive's manifest is %.80s of %d bytes; the pinned index's linux/%s entry is %s of %d", d.Digest, d.Size, arch, dg, size)
	}
	return nil
}

// FromLayout writes the OCI archive of the layout a pull unit left in dir (#173): its oci-layout, index.json and
// blobs/sha256/*, each a regular file beneath dir, at most MaxLayers+4 blobs and MaxTotal+4*maxJSON bytes, in name
// order. Only the tar is rootd's: the caller runs ArchiveCheck and CheckPin on what this wrote, so no byte the unit
// chose passes unhashed.
func FromLayout(dir string, w io.Writer) error {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return err
	}
	defer root.Close()
	var ents []string
	d, err := root.Open("blobs/sha256")
	if err == nil {
		ents, err = d.Readdirnames(MaxLayers + 5) // not all: the unit can leave any number (#914)
		d.Close()
	}
	if err != nil {
		return refuse(BadArchive, "the layout has no blobs/sha256, or none in it (%v)", err)
	}
	if len(ents) > MaxLayers+4 { // the index, the manifest, the config and the layers
		return refuse(BadArchive, "the layout has more than %d blobs", MaxLayers+4)
	}
	slices.Sort(ents)
	var names []string
	for _, n := range ents { // blobs/ sorts before index.json and oci-layout
		if !blobName.MatchString("blobs/sha256/" + n) {
			return refuse(BadArchive, "the layout's blob %.80q is not named by its sha256", n)
		}
		names = append(names, "blobs/sha256/"+n)
	}
	names = append(names, "index.json", "oci-layout")
	tw := tar.NewWriter(w)
	mt := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	var total int64
	for _, n := range names {
		if err := func() error {
			if fi, err := root.Lstat(n); err != nil || !fi.Mode().IsRegular() {
				return refuse(BadArchive, "the layout's %s is not a regular file (%v)", n, err)
			}
			f, err := root.OpenFile(n, os.O_RDONLY|syscall.O_NONBLOCK, 0) // a FIFO swapped in opens and fails Stat's check
			if err != nil {
				return err
			}
			defer f.Close()
			st, err := f.Stat()
			if err != nil || !st.Mode().IsRegular() {
				return refuse(BadArchive, "the layout's %s is not a regular file (%v)", n, err)
			}
			if total += st.Size(); total > MaxTotal+4*maxJSON {
				return refuse(BadArchive, "the layout is over %d bytes", int64(MaxTotal+4*maxJSON))
			}
			if err := tw.WriteHeader(&tar.Header{Typeflag: tar.TypeReg, Name: n, Mode: 0o444, Size: st.Size(), ModTime: mt, Uname: "root", Gname: "root"}); err != nil {
				return err
			}
			if _, err := io.CopyN(tw, f, st.Size()); err != nil {
				return fmt.Errorf("the layout's %s: %w", n, err)
			}
			return nil
		}(); err != nil {
			return err
		}
	}
	return tw.Close()
}

// IsRefused reports whether err is a typed refusal, and its code.
func IsRefused(err error) (string, bool) {
	var r *Refused
	if errors.As(err, &r) {
		return r.Code, true
	}
	return "", false
}
