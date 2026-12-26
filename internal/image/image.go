// Package image checks an OCI image archive before rootd hands it to `podman load` (issues #102, #109 and #173): every
// blob against its own sha256, the manifest, config and layer graph, each layer's diff_id, and the config fields,
// labels and annotations that let a podman image drive host behavior. A digest pin alone is not enough:
// GHSA-pggw-qqjf-6cxw (fixed in podman 5.8.10, not in Ubuntu's 5.7) let a crafted image match another image's digest
// with other layers and config. It also reads image refs pinned by digest and the platform entry of an OCI index, and
// writes the archive of a pulled layout (pin.go).
package image

import (
	"archive/tar"
	"bufio"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash/maphash"
	"io"
	"os"
	"path"
	"regexp"
	"sort"
	"strings"
	"syscall"
	"time"
)

// Refusal codes, in the reply rootd's task.start gives and in its log.
const (
	ReleaseSha256  = "IMAGE_RELEASE_SHA256"   // the archive is not the bytes the signed release's SHA256SUMS names
	BadArchive     = "IMAGE_BAD_ARCHIVE"      // not a single-manifest OCI archive in the layout below
	BlobMismatch   = "IMAGE_BLOB_MISMATCH"    // a blob, size or diff_id differs from what the manifest or config says
	BadEnv         = "IMAGE_ENV"              // an Env entry with no '=' or a '*' in its name (CVE-2026-57231)
	AutoUpdate     = "IMAGE_AUTOUPDATE_LABEL" // io.containers.autoupdate* (CVE-2026-121885)
	Workdir        = "IMAGE_WORKDIR"          // a WORKDIR not a clean absolute path, or one that can resolve through a symlink (CVE-2026-55686)
	User           = "IMAGE_USER"             // a USER: tasks run --userns=keep-id, which podman 5.7 lets the image USER override
	Checkpoint     = "IMAGE_CHECKPOINT"       // a checkpoint annotation or label (CVE-2026-94603)
	maxJSON        = 1 << 20
	manifestType   = "application/vnd.oci.image.manifest.v1+json"
	configType     = "application/vnd.oci.image.config.v1+json"
	layerTar       = "application/vnd.oci.image.layer.v1.tar"
	layerGzip      = "application/vnd.oci.image.layer.v1.tar+gzip"
	indexType      = "application/vnd.oci.image.index.v1+json"
	refName        = "org.opencontainers.image.ref.name"
	checkpointKeys = "io.podman.annotations.checkpoint"
	autoUpdateKey  = "io.containers.autoupdate"
)

// Milestone 7's refusal codes (#736), each checked by its issue: a layer entry name over 4096 bytes or 64 components
// (#173), a whiteout that names no entry (#816) or an entry at the root that is no directory (#873), a box-built image
// whose archive is not the bytes its rootd.db record names (#757), an OnBuild, Volumes or Healthcheck in any key case
// (#173), and a label or annotation outside org.opencontainers.image.* and io.buildah.version (#173).
const (
	LayerName    = "IMAGE_LAYER_NAME"
	RecordSha256 = "IMAGE_RECORD_SHA256"
	ConfigKey    = "IMAGE_CONFIG"
	Label        = "IMAGE_LABEL"
	OwnPath      = "IMAGE_OWN_PATH" // a workbench image that changes one of agentbox's own paths in its base (#758, CheckOn)
)

// The caps on what an archive or a pull may hold (#173): a JSON blob is at most maxJSON, a layer entry's name at most
// maxName bytes and maxDepth components, the layers at most maxUnpacked bytes in all once ungzipped; a manifest names
// at most MaxLayers layers, and a pull's are at most MaxBlob bytes each and MaxTotal in all.
const (
	maxName   = 4096
	maxDepth  = 64
	MaxLayers = 128
	MaxBlob   = 8 << 30
	MaxTotal  = 8 << 30
	MaxJSON   = maxJSON
)

var maxUnpacked int64 = 64 << 30 // a var: tests lower it

// maxBlobs is how many blobs an archive may hold: a manifest's MaxLayers layers, its config and itself, and a pulled
// base's index (FromLayout writes no more). maxLinks is how many links one layer may hold while WORKDIR is set: its
// check keeps each one (scanLayer), and an app's build output is the agent's to fill (#748). A var: tests lower it.
const maxBlobs = MaxLayers + 4

var maxLinks = 1 << 20

// Refused is a typed refusal: Code is one of the constants above.
type Refused struct{ Code, Detail string }

func (r *Refused) Error() string { return r.Code + ": " + r.Detail }

func refuse(code, f string, a ...any) error { return &Refused{code, fmt.Sprintf(f, a...)} }

// Config is the part of the OCI image config this package writes and reads.
type Config struct {
	Architecture string    `json:"architecture"`
	OS           string    `json:"os"`
	Config       RunConfig `json:"config"`
	RootFS       RootFS    `json:"rootfs"`
}

type RunConfig struct {
	User       string            `json:"User,omitempty"`
	Env        []string          `json:"Env,omitempty"`
	WorkingDir string            `json:"WorkingDir,omitempty"`
	Labels     map[string]string `json:"Labels,omitempty"`
}

type RootFS struct {
	Type    string   `json:"type"`
	DiffIDs []string `json:"diff_ids"`
}

type descriptor struct {
	MediaType   string            `json:"mediaType"`
	Digest      string            `json:"digest"`
	Size        int64             `json:"size"`
	Annotations map[string]string `json:"annotations,omitempty"`
}

type manifest struct {
	SchemaVersion int               `json:"schemaVersion"`
	MediaType     string            `json:"mediaType"`
	Config        descriptor        `json:"config"`
	Layers        []descriptor      `json:"layers"`
	Annotations   map[string]string `json:"annotations,omitempty"`
}

type index struct {
	SchemaVersion int          `json:"schemaVersion"`
	Manifests     []descriptor `json:"manifests"`
}

// Image is a checked archive: ID is the image ID podman gives it (the config digest's hex), Manifest its manifest
// digest.
type Image struct {
	ID, Manifest string
	Config       Config
}

func digestOf(b []byte) string { h := sha256.Sum256(b); return "sha256:" + hex.EncodeToString(h[:]) }

// Build writes an OCI archive of uncompressed layers with config c (its rootfs is filled in), named ref. The same
// inputs give the same bytes, so a release can rebuild and pin it.
func Build(layers [][]byte, c Config, ref string) []byte {
	blobs := map[string][]byte{}
	put := func(b []byte) string { d := digestOf(b); blobs[d] = b; return d }
	c.RootFS = RootFS{Type: "layers"}
	var ld []descriptor
	for _, l := range layers {
		d := put(l)
		c.RootFS.DiffIDs = append(c.RootFS.DiffIDs, d)
		ld = append(ld, descriptor{MediaType: layerTar, Digest: d, Size: int64(len(l))})
	}
	cb, _ := json.Marshal(c)
	m, _ := json.Marshal(manifest{SchemaVersion: 2, MediaType: manifestType, Config: descriptor{MediaType: configType, Digest: put(cb), Size: int64(len(cb))}, Layers: ld})
	ix, _ := json.Marshal(index{SchemaVersion: 2, Manifests: []descriptor{{MediaType: manifestType, Digest: put(m), Size: int64(len(m)),
		Annotations: map[string]string{refName: ref}}}})
	files := map[string][]byte{"oci-layout": []byte(`{"imageLayoutVersion":"1.0.0"}`), "index.json": ix}
	for d, b := range blobs {
		files["blobs/sha256/"+strings.TrimPrefix(d, "sha256:")] = b
	}
	return Tar(files)
}

// Tar writes files as a tar in name order, root-owned, with a fixed mtime.
func Tar(files map[string][]byte) []byte {
	names := make([]string, 0, len(files))
	for n := range files {
		names = append(names, n)
	}
	sort.Strings(names)
	var b bytes.Buffer
	tw := tar.NewWriter(&b)
	mt := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	for _, n := range names {
		tw.WriteHeader(&tar.Header{Typeflag: tar.TypeReg, Name: n, Mode: 0o644, Size: int64(len(files[n])), ModTime: mt, Uname: "root", Gname: "root"})
		tw.Write(files[n])
	}
	tw.Close()
	return b.Bytes()
}

var blobName = regexp.MustCompile(`^blobs/sha256/[0-9a-f]{64}$`)

type blob struct {
	size int64
	ok   bool // its bytes hash to its name
}

// ArchiveCheck opens the archive at p once, with O_NOFOLLOW, and checks it (#173): the one check of every archive
// rootd hands to podman load, whether a base, an app build, the task image or a workbench image. It returns the config
// digest, which podman takes as the image ID.
func ArchiveCheck(p string) (string, error) {
	img, err := check(p)
	if err != nil {
		return "", err
	}
	return "sha256:" + img.ID, nil
}

// check is ArchiveCheck with all it read: in order, the layout, every blob's sha256 and size, the
// manifest-config-layers graph, each layer's diff_id, then the config (configOf) and WORKDIR against the layers. It
// reads the one file it opened twice, and the manifest and the config a third time each (smallBlob): the first read
// keeps no blob's bytes, so no number of small blobs costs memory (#748).
func check(p string) (Image, error) {
	fh, err := os.OpenFile(p, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if errors.Is(err, syscall.ELOOP) {
		return Image{}, refuse(BadArchive, "%.80q is a symlink", p)
	}
	if err != nil {
		return Image{}, err
	}
	defer fh.Close()
	if st, err := fh.Stat(); err != nil {
		return Image{}, err
	} else if !st.Mode().IsRegular() {
		return Image{}, refuse(BadArchive, "%.80q is not a regular file", p)
	}
	var ix []byte
	blobs := map[string]*blob{}
	err = walk(fh, func(name string, r io.Reader) error {
		switch {
		case name == "oci-layout":
			_, err := io.Copy(io.Discard, r)
			return err
		case name == "index.json":
			var err error
			ix, err = io.ReadAll(io.LimitReader(r, maxJSON+1))
			if err == nil && len(ix) > maxJSON {
				err = refuse(BadArchive, "index.json over %d bytes", maxJSON)
			}
			return err
		case blobName.MatchString(name):
			if len(blobs) == maxBlobs {
				return refuse(BadArchive, "more than %d blobs", maxBlobs)
			}
			h := sha256.New()
			n, err := io.Copy(h, r)
			if err != nil {
				return err
			}
			blobs["sha256:"+name[len("blobs/sha256/"):]] = &blob{size: n, ok: hex.EncodeToString(h.Sum(nil)) == name[len("blobs/sha256/"):]}
			return nil
		}
		return refuse(BadArchive, "unexpected entry %.80q", name)
	})
	if err != nil {
		return Image{}, err
	}
	var x index
	if err := strict(ix, &x); err != nil || x.SchemaVersion != 2 || len(x.Manifests) != 1 || x.Manifests[0].MediaType != manifestType {
		return Image{}, refuse(BadArchive, "index.json must name exactly one OCI image manifest (%v)", err)
	}
	if err := annotations(x.Manifests[0].Annotations, allowed); err != nil {
		return Image{}, err
	}
	mb, err := content(fh, blobs, x.Manifests[0], true)
	if err != nil {
		return Image{}, err
	}
	m, err := readManifest(mb)
	if err != nil {
		return Image{}, err
	}
	cb, err := content(fh, blobs, m.Config, true)
	if err != nil {
		return Image{}, err
	}
	c, err := configOf(cb)
	if err != nil {
		return Image{}, err
	}
	if c.RootFS.Type != "layers" || len(c.RootFS.DiffIDs) != len(m.Layers) {
		return Image{}, refuse(BadArchive, "the config's rootfs does not list one diff_id per layer")
	}
	for _, l := range m.Layers {
		if _, err := content(fh, blobs, l, false); err != nil {
			return Image{}, err
		}
	}
	wd := c.Config.WorkingDir // clean: Lint refused it otherwise
	// pass 2: each layer's diff_id, and what it does to WORKDIR and the dirs above it
	layers := map[string]*layerFacts{}
	left := maxUnpacked // for all the layers: 128 small gzips under a cap each would still take hours
	err = walk(fh, func(name string, r io.Reader) error {
		d := "sha256:" + strings.TrimPrefix(name, "blobs/sha256/")
		for _, l := range m.Layers {
			if l.Digest == d && layers[d] == nil {
				f, err := scanLayer(r, l.MediaType == layerGzip, wd, &left)
				layers[d] = f
				return err
			}
		}
		_, err := io.Copy(io.Discard, r)
		return err
	})
	if err != nil {
		return Image{}, err
	}
	var fs map[string]byte // the merged type of WORKDIR and each dir above it: '2' a symlink, '1' a hard link, '5' a dir, '0' a file
	for i, l := range m.Layers {
		f := layers[l.Digest]
		if f == nil {
			return Image{}, refuse(BlobMismatch, "layer %d changed between the two reads", i)
		}
		if f.diffID != c.RootFS.DiffIDs[i] {
			return Image{}, refuse(BlobMismatch, "layer %d: diff_id %s, the config says %.80s", i, f.diffID, c.RootFS.DiffIDs[i])
		}
		if f.through != "" {
			return Image{}, refuse(Workdir, "layer %d writes %.80q below its own symlink or hard link, so it can put a symlink on WORKDIR %.80q", i, f.through, wd)
		}
		fs = f.apply(fs)
	}
	if wd != "" {
		for q := wd; q != "/"; q = path.Dir(q) {
			if t := fs[q]; t == tar.TypeSymlink || t == tar.TypeLink { // link(2) does not follow a symlink: a hard link can be one
				return Image{}, refuse(Workdir, "WORKDIR %.80q resolves through the symlink or hard link %.80q", wd, q)
			}
		}
	}
	return Image{ID: strings.TrimPrefix(m.Config.Digest, "sha256:"), Manifest: x.Manifests[0].Digest, Config: c}, nil
}

// readManifest reads an OCI image manifest's own bytes (#173): OCI types only, a config of at most maxJSON bytes and 1
// to MaxLayers layers of tar or gzip, and annotations in the allowlist.
func readManifest(mb []byte) (manifest, error) {
	var m manifest
	if err := strict(mb, &m); err != nil || m.SchemaVersion != 2 || m.MediaType != manifestType || m.Config.MediaType != configType ||
		len(m.Layers) == 0 || len(m.Layers) > MaxLayers {
		return manifest{}, refuse(BadArchive, "not an OCI image manifest with a config and 1 to %d layers (%v)", MaxLayers, err)
	}
	if err := annotations(m.Annotations, allowed); err != nil {
		return manifest{}, err
	}
	if !reDigest.MatchString(m.Config.Digest) || m.Config.Size < 0 || m.Config.Size > maxJSON {
		return manifest{}, refuse(BadArchive, "config descriptor %.80s of %d bytes: want a sha256 digest and at most %d bytes", m.Config.Digest, m.Config.Size, maxJSON)
	}
	if err := annotations(m.Config.Annotations, allowedBlob); err != nil {
		return manifest{}, err
	}
	for i, l := range m.Layers {
		if l.MediaType != layerTar && l.MediaType != layerGzip {
			return manifest{}, refuse(BadArchive, "layer %d media type %.80q: want an OCI tar or tar+gzip layer", i, l.MediaType)
		}
		if !reDigest.MatchString(l.Digest) || l.Size < 0 {
			return manifest{}, refuse(BadArchive, "layer %d descriptor %.80s of %d bytes: want a sha256 digest and a size", i, l.Digest, l.Size)
		}
		if err := annotations(l.Annotations, allowedBlob); err != nil {
			return manifest{}, err
		}
	}
	return m, nil
}

// configOf reads an image config's bytes: its strict parse, the three keys (configKeys), then Lint.
func configOf(cb []byte) (Config, error) {
	var c Config
	if err := strict(cb, &c); err != nil {
		return Config{}, refuse(BadArchive, "the config does not parse (%v)", err)
	}
	if err := configKeys(cb); err != nil {
		return Config{}, err
	}
	if err := Lint(c.Config); err != nil {
		return Config{}, err
	}
	return c, nil
}

// Blob is a descriptor's digest and size: what a fetch of it must get.
type Blob struct {
	Digest string
	Size   int64
}

// ParseManifest checks an OCI image manifest's bytes as ArchiveCheck does (readManifest), so a pull refuses it before
// any blob, and returns its config's blob, then each layer's. The layers are within MaxBlob each and MaxTotal in all: an
// app's saved image, whose layers are not gzipped (#926), may be larger, up to maxUnpacked.
func ParseManifest(mb []byte) ([]Blob, error) {
	m, err := readManifest(mb)
	if err != nil {
		return nil, err
	}
	out := []Blob{{m.Config.Digest, m.Config.Size}}
	var total int64
	for i, l := range m.Layers {
		if total += l.Size; l.Size > MaxBlob || total > MaxTotal {
			return nil, refuse(BadArchive, "layer %d of %d bytes: at most %d a layer and %d in all", i, l.Size, int64(MaxBlob), int64(MaxTotal))
		}
		out = append(out, Blob{l.Digest, l.Size})
	}
	return out, nil
}

// CheckConfig checks an image config's bytes as ArchiveCheck does (configOf), but for WORKDIR against the layers, so a
// pull refuses a base before its layers.
func CheckConfig(cb []byte) error { _, err := configOf(cb); return err }

// Lint refuses the config fields that let an image drive host behavior through podman (#109), then any label outside
// the allowlist (#173). WORKDIR's symlinks need the layers, so ArchiveCheck tests those.
func Lint(c RunConfig) error {
	for _, e := range c.Env {
		k, _, ok := strings.Cut(e, "=")
		if !ok || k == "" || strings.Contains(k, "*") {
			return refuse(BadEnv, "Env entry %.80q: want NAME=value with no '*' in NAME", e)
		}
	}
	for k := range c.Labels {
		if k == autoUpdateKey || strings.HasPrefix(k, autoUpdateKey+".") {
			return refuse(AutoUpdate, "label %.80q", k)
		}
	}
	if err := annotations(c.Labels, allowed); err != nil {
		return err
	}
	if c.User != "" {
		return refuse(User, "USER %.80q: tasks run as the agent uid under keep-id", c.User)
	}
	// Check walks WORKDIR by its text, and the kernel follows a symlink before it applies '..'
	if c.WorkingDir != "" && (!path.IsAbs(c.WorkingDir) || path.Clean(c.WorkingDir) != c.WorkingDir) {
		return refuse(Workdir, "WORKDIR %.80q: want an absolute path with no '.', '..', '//' or trailing '/'", c.WorkingDir)
	}
	return nil
}

// allowed is the label and annotation allowlist (#173): podman acts on some labels and annotations, and every podman
// build adds io.buildah.version.
func allowed(k string) bool {
	return strings.HasPrefix(k, "org.opencontainers.image.") || k == "io.buildah.version"
}

// allowedBlob is the allowlist of a config or layer descriptor's annotations, which podman applies to no container:
// also umoci's uncompressed size, which it writes on every layer of ubuntu:26.04, the release's own base.
func allowedBlob(k string) bool { return allowed(k) || k == "ci.umo.uncompressed_blob_size" }

// annotations refuses a checkpoint key with its own code (#109), then any key ok refuses (IMAGE_LABEL).
func annotations(m map[string]string, ok func(string) bool) error {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys) // the same refusal each time
	for _, k := range keys {
		if strings.HasPrefix(k, checkpointKeys) {
			return refuse(Checkpoint, "%.80q", k)
		}
	}
	for _, k := range keys {
		if !ok(k) {
			return refuse(Label, "%.80q: labels and annotations take only org.opencontainers.image.* and io.buildah.version", k)
		}
	}
	return nil
}

// configKeys refuses OnBuild, Volumes and Healthcheck in any key case in the config's config and container_config
// (#173): encoding/json, which podman and buildah parse with, takes a key in any case, and a key given twice merges
// into what the first one set, so each member counts every time it appears. Buildah runs an image's ONBUILD triggers
// in a build FROM it, and podman makes a volume of each VOLUME and a timer of a HEALTHCHECK. A null is unset.
func configKeys(cb []byte) error {
	top, err := members(cb)
	if err != nil {
		return refuse(BadArchive, "the config is not a JSON object (%v)", err)
	}
	for _, t := range top {
		if !strings.EqualFold(t.k, "config") && !strings.EqualFold(t.k, "container_config") || string(t.v) == "null" {
			continue
		}
		rc, err := members(t.v)
		if err != nil {
			return refuse(ConfigKey, "%.80q is not an object", t.k)
		}
		for _, f := range rc {
			for _, bad := range []string{"OnBuild", "Volumes", "Healthcheck"} {
				if strings.EqualFold(f.k, bad) && string(f.v) != "null" {
					return refuse(ConfigKey, "%.80q in %.80q: no %s", f.k, t.k, bad)
				}
			}
		}
	}
	return nil
}

type member struct {
	k string
	v json.RawMessage
}

// members reads a JSON object's members in order, a repeated key each time: a map would keep only its last value.
func members(b []byte) ([]member, error) {
	d := json.NewDecoder(bytes.NewReader(b))
	if t, err := d.Token(); err != nil || t != json.Delim('{') {
		return nil, fmt.Errorf("not an object (%v)", err)
	}
	var out []member
	for d.More() {
		t, err := d.Token()
		if err != nil {
			return nil, err
		}
		k, _ := t.(string) // a key: Token refuses anything else there
		var v json.RawMessage
		if err := d.Decode(&v); err != nil {
			return nil, err
		}
		out = append(out, member{k, v})
	}
	return out, nil
}

// content is the checked blob of d: present once, its bytes hashing to its name, of d's size; with small, its bytes,
// at most maxJSON, read again from fh (smallBlob).
func content(fh *os.File, blobs map[string]*blob, d descriptor, small bool) ([]byte, error) {
	b := blobs[d.Digest]
	switch {
	case b == nil:
		return nil, refuse(BlobMismatch, "no blob %.80s", d.Digest)
	case !b.ok:
		return nil, refuse(BlobMismatch, "blob %.80s does not hash to its name", d.Digest)
	case b.size != d.Size:
		return nil, refuse(BlobMismatch, "blob %.80s is %d bytes, its descriptor says %d", d.Digest, b.size, d.Size)
	case !small:
		return nil, nil
	case b.size > maxJSON:
		return nil, refuse(BadArchive, "blob %.80s over %d bytes", d.Digest, maxJSON)
	}
	return smallBlob(fh, d)
}

// smallBlob reads blob d again from the archive in fh: the first entry of its name, which the first read found once
// and regular, past every other entry by a seek of the file (archive/tar seeks an io.Seeker), and its bytes must hash
// to d's digest and be d's size again.
func smallBlob(fh *os.File, d descriptor) ([]byte, error) {
	if _, err := fh.Seek(0, io.SeekStart); err != nil {
		return nil, err
	}
	want := "blobs/sha256/" + strings.TrimPrefix(d.Digest, "sha256:")
	for tr := tar.NewReader(fh); ; {
		h, err := tr.Next()
		if err != nil {
			return nil, refuse(BlobMismatch, "blob %.80s changed between the reads (%v)", d.Digest, err)
		}
		if strings.TrimPrefix(path.Clean(h.Name), "./") != want {
			continue
		}
		b, err := io.ReadAll(io.LimitReader(tr, maxJSON+1))
		if err != nil || digestOf(b) != d.Digest || int64(len(b)) != d.Size {
			return nil, refuse(BlobMismatch, "blob %.80s changed between the reads (%v)", d.Digest, err)
		}
		return b, nil
	}
}

var reDigest = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)

// strict decodes one JSON value with nothing after it but white space: json.Unmarshal, the parser podman reads the
// manifest and config with. It matches keys as podman does, so both read the same Env, User, WorkingDir and Labels.
func strict(b []byte, v any) error { return json.Unmarshal(b, v) }

// walk calls f for each regular entry of the tar in fh, from its start, refusing links, devices and a repeated name. A
// read error inside an entry is a refusal too, so rootd's reply names its code.
func walk(fh *os.File, f func(name string, r io.Reader) error) error {
	if _, err := fh.Seek(0, io.SeekStart); err != nil {
		return err
	}
	seen := map[string]bool{}
	tr := tar.NewReader(bufio.NewReader(fh))
	for {
		h, err := tr.Next()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return refuse(BadArchive, "tar: %v", err)
		}
		n := strings.TrimPrefix(path.Clean(h.Name), "./")
		if h.Typeflag == tar.TypeDir && (n == "blobs" || n == "blobs/sha256") {
			continue
		}
		if h.Typeflag != tar.TypeReg || seen[n] {
			return refuse(BadArchive, "entry %.80q: want each a regular file, once", h.Name)
		}
		seen[n] = true
		if err := f(n, tr); err != nil {
			var r *Refused
			if !errors.As(err, &r) { // a read error, as when the tar ends inside the entry
				err = refuse(BadArchive, "entry %.80q: %v", h.Name, err)
			}
			return err
		}
	}
}

// layerFacts is one layer's diff_id and what it does to WORKDIR's path: entries set a type, whiteouts delete unless a
// dir of the same layer replaces them, an opaque marker empties a dir of what the layers below put in it. through is an
// entry the layer writes below one of its own symlinks or hard links, if WORKDIR is set. Each map holds only paths on
// WORKDIR's path, the only ones apply reads, so a layer of any number of entries keeps at most maxDepth+1 in each.
type layerFacts struct {
	diffID  string
	set     map[string]byte
	deleted map[string]bool
	opaque  map[string]bool
	through string
}

func scanLayer(r io.Reader, gz bool, wd string, left *int64) (*layerFacts, error) {
	h := sha256.New()
	src := r
	if gz {
		z, err := gzip.NewReader(r)
		if err != nil {
			return nil, refuse(BlobMismatch, "layer gzip: %v", err)
		}
		src = z
	}
	f := &layerFacts{set: map[string]byte{}, deleted: map[string]bool{}, opaque: map[string]bool{}}
	links := newLinkSet()
	tee := io.TeeReader(&unpacked{src, left}, h)
	tr := tar.NewReader(tee)
	for {
		hd, err := tr.Next()
		if err == io.EOF {
			break
		}
		if r := (*Refused)(nil); errors.As(err, &r) {
			return nil, err
		}
		if err != nil {
			return nil, refuse(BlobMismatch, "layer tar: %v", err)
		}
		p := path.Clean("/" + hd.Name)
		// the walk below costs a name's length times its depth, and the kernel takes no path over PATH_MAX (#173)
		if len(hd.Name) > maxName || strings.Count(p, "/") > maxDepth {
			return nil, refuse(LayerName, "an entry name of %d bytes and %d components: at most %d and %d", len(hd.Name), strings.Count(p, "/"), maxName, maxDepth)
		}
		// An entry at the root that is no dir: containers/storage 1.61.0 skips it, and then can't save the image again if it
		// holds bytes, or empties the layer's dir and fails, by how the name spells the root. Upstream refuses it now (#873).
		if p == "/" && hd.Typeflag != tar.TypeDir {
			return nil, refuse(LayerName, "%.80q is the layer's root, of type %q: want a dir", hd.Name, hd.Typeflag)
		}
		// The overlay driver (accounts.StorageConf) unpacks each layer into a dir of its own and follows that layer's
		// links on the way, so an entry below one lands where its name does not say. A build writes none there.
		if wd != "" {
			if f.through == "" && links.above(p) {
				f.through = p
			}
			if (hd.Typeflag == tar.TypeSymlink || hd.Typeflag == tar.TypeLink) && !links.add(p) {
				return nil, refuse(Workdir, "a layer of more than %d links, with WORKDIR %.80q: its check keeps each", maxLinks, wd)
			}
		}
		dir, base := path.Split(p)
		dir = path.Clean(dir)
		switch {
		case base == ".wh..wh..opq":
			if dir == "/" || on(dir, wd) {
				f.opaque[dir] = true
			}
		case strings.HasPrefix(base, ".wh."):
			// "", "." or ".." name no entry of dir but dir itself or the one above, which containers/storage 1.61.0
			// acts on (CVE-2026-79699, #816): upstream refuses them too
			n := base[len(".wh."):]
			if n == "" || n == "." || n == ".." {
				return nil, refuse(LayerName, "%.80q is a whiteout that names no entry of its directory", hd.Name)
			}
			if d := path.Join(dir, n); on(d, wd) {
				f.deleted[d] = true
			}
		default:
			if hd.Typeflag == tar.TypeDir {
				delete(f.deleted, p) // overlay: the dir replaces the whiteout before it, and merges with the dirs below
			}
			if on(p, wd) {
				switch hd.Typeflag {
				case tar.TypeReg, tar.TypeDir, tar.TypeSymlink, tar.TypeLink:
					f.set[p] = hd.Typeflag
				default: // rootless podman makes nothing for a device or a PAX global header, so a lower symlink there stays
					return nil, refuse(Workdir, "%.80q on WORKDIR %.80q's path has type %q: want a dir, a file or a link", p, wd, hd.Typeflag)
				}
			}
		}
	}
	if _, err := io.Copy(io.Discard, tee); err != nil { // the tar's padding counts toward the diff_id
		if r := (*Refused)(nil); errors.As(err, &r) {
			return nil, err
		}
		return nil, refuse(BlobMismatch, "layer: %v", err)
	}
	f.diffID = "sha256:" + hex.EncodeToString(h.Sum(nil))
	return f, nil
}

// linkSet is one layer's symlinks and hard links (a hard link can name a symlink), by a hash of each path: a collision
// can only refuse a layer, never pass one.
type linkSet struct {
	seed maphash.Seed
	at   map[uint64]bool
}

func newLinkSet() linkSet { return linkSet{maphash.MakeSeed(), map[uint64]bool{}} }

// add puts p in the set; false: it holds maxLinks already.
func (l linkSet) add(p string) bool {
	if len(l.at) == maxLinks {
		return false
	}
	l.at[maphash.String(l.seed, p)] = true
	return true
}

// above reports whether a dir above p is in the set.
func (l linkSet) above(p string) bool {
	for q := path.Dir(p); q != "/"; q = path.Dir(q) {
		if l.at[maphash.String(l.seed, q)] {
			return true
		}
	}
	return false
}

// unpacked refuses the layers past *n bytes ungzipped, which it counts down, so small gzips can't keep the check
// reading for hours (#173).
type unpacked struct {
	r io.Reader
	n *int64
}

func (u *unpacked) Read(p []byte) (int, error) {
	if *u.n < 0 {
		return 0, refuse(BadArchive, "the layers are over %d bytes ungzipped", maxUnpacked)
	}
	n, err := u.r.Read(p[:min(int64(len(p)), *u.n+1)])
	*u.n -= int64(n)
	if *u.n < 0 && err == nil {
		err = refuse(BadArchive, "the layers are over %d bytes ungzipped", maxUnpacked)
	}
	return n, err
}

// on reports whether p is wd or a dir above it.
func on(p, wd string) bool { return p != "/" && (p == wd || strings.HasPrefix(wd, p+"/")) }

func (f *layerFacts) apply(fs map[string]byte) map[string]byte {
	out := map[string]byte{}
	gone := func(p string) bool {
		for d := range f.opaque {
			if strings.HasPrefix(p, d+"/") || d == "/" {
				return true
			}
		}
		for d := range f.deleted {
			if p == d || strings.HasPrefix(p, d+"/") {
				return true
			}
		}
		return false
	}
	for p, t := range fs {
		if !gone(p) {
			out[p] = t
		}
	}
	for p, t := range f.set {
		out[p] = t
	}
	return out
}

// CheckRelease checks that the file at p is the one the signed release's SHA256SUMS (sha256sum format) lists as name.
func CheckRelease(sums, name, p string) error {
	b, err := os.ReadFile(sums)
	if err != nil {
		return err
	}
	want := ""
	for _, l := range strings.Split(string(b), "\n") {
		if s, n, ok := strings.Cut(l, "  "); ok && n == name {
			want = s
		}
	}
	fh, err := os.Open(p)
	if err != nil {
		return err
	}
	defer fh.Close()
	h := sha256.New()
	if _, err := io.Copy(h, fh); err != nil {
		return err
	}
	if got := hex.EncodeToString(h.Sum(nil)); want == "" || got != want {
		return refuse(ReleaseSha256, "%s is sha256 %s, the release's SHA256SUMS says %q for %s", p, got, want, name)
	}
	return nil
}

// Sums is SHA256SUMS for files, in sha256sum's format and name order.
func Sums(files map[string][]byte) []byte {
	names := make([]string, 0, len(files))
	for n := range files {
		names = append(names, n)
	}
	sort.Strings(names)
	var b bytes.Buffer
	for _, n := range names {
		h := sha256.Sum256(files[n])
		fmt.Fprintf(&b, "%x  %s\n", h, n)
	}
	return b.Bytes()
}
