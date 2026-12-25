// Package build makes the images the box builds itself, offline (#757, ARCHITECTURE.md §4.2, §13): the task image, from
// the release's image/task and the inputs its pins name. rootd checks the context against the release's SHA256SUMS,
// fetches every input first, then builds in one osbuild-image@ unit that has no network, and checks what it wrote as it
// checks any archive (image.ArchiveCheck) before a podman of an agent loads it.
package build

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"maps"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"agentbox/internal/image"
	"agentbox/internal/ops"
	"agentbox/internal/rootd/osplan"
)

// Dir is the task image's build context in a release, and the prefix of its files' names in SHA256SUMS.
const Dir = "image/task"

// The context's files that rootd reads. The rest it only copies, for the Containerfile's COPY lines.
const (
	Containerfile = "Containerfile"
	miseLock      = "mise.lock"
	archivesFile  = "archives"
	packagesFile  = "packages"
	sourcesFile   = "ubuntu.sources"
	releasesFile  = "InRelease.sha256"
)

// Keyring is the Ubuntu archive's key in the apt config dir that Lists makes.
const Keyring = "trusted.gpg.d/ubuntu-archive.gpg"

// recipe names this package's build steps: raise it when they change what the same context builds, so a box builds its
// image again.
const recipe = "agentbox task image 1\n"

// maxFile bounds a context file: the largest, archives, is 13 KB.
const maxFile = 1 << 20

// Context is a release's image/task: each file SHA256SUMS lists, by its name there, with the bytes that were checked.
// ID names the image it builds: rootd.db's task_images row, the archive and the osbuild-image@ instance.
type Context struct {
	ID    string
	Files map[string][]byte
}

// ReadContext reads the context of the release at rel and checks every file against the release's SHA256SUMS, which the
// release's signature covers. A file with other bytes is IMAGE_RELEASE_SHA256. A file SHA256SUMS doesn't list is never
// read, so it can't reach a build.
func ReadContext(rel string) (*Context, error) {
	sums, err := os.ReadFile(filepath.Join(rel, "SHA256SUMS"))
	if err != nil {
		return nil, err
	}
	c := &Context{Files: map[string][]byte{}}
	want := map[string]string{}
	for _, l := range strings.Split(string(sums), "\n") {
		if sum, name, ok := strings.Cut(l, "  "); ok && strings.HasPrefix(name, Dir+"/") {
			want[strings.TrimPrefix(name, Dir+"/")] = sum
		}
	}
	id := sha256.New()
	id.Write([]byte(recipe))
	for _, name := range slices.Sorted(maps.Keys(want)) {
		if !reName.MatchString(name) {
			return nil, fmt.Errorf("SHA256SUMS: %s/%.80q: want a plain file name", Dir, name)
		}
		b, err := readFile(filepath.Join(rel, Dir, name), maxFile)
		if err != nil {
			return nil, err
		}
		if got := sha256Hex(b); got != want[name] {
			return nil, &image.Refused{Code: image.ReleaseSha256, Detail: fmt.Sprintf("%s/%s is sha256 %s, the release's SHA256SUMS says %s", Dir, name, got, want[name])}
		}
		c.Files[name] = b
		fmt.Fprintf(id, "%s  %s\n", want[name], name)
	}
	for _, name := range []string{Containerfile, miseLock, archivesFile, packagesFile, sourcesFile, releasesFile} {
		if c.Files[name] == nil {
			return nil, fmt.Errorf("the release has no %s/%s", Dir, name)
		}
	}
	c.ID = "task-" + hex.EncodeToString(id.Sum(nil)[:16])
	return c, nil
}

func sha256Hex(b []byte) string { h := sha256.Sum256(b); return hex.EncodeToString(h[:]) }

// readFile reads regular file p, at most max bytes.
func readFile(p string, max int64) ([]byte, error) {
	if fi, err := os.Lstat(p); err != nil {
		return nil, err
	} else if !fi.Mode().IsRegular() || fi.Size() > max {
		return nil, fmt.Errorf("%s: want a regular file of at most %d bytes", p, max)
	}
	return os.ReadFile(p)
}

// Archive is one pinned input that is no .deb: its URL, whose last element names the file, and its SHA-256.
type Archive struct{ Name, URL, SHA256 string }

var (
	reName    = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._+-]{0,254}$`)
	reSum     = regexp.MustCompile(`^[0-9a-f]{64}$`)
	rePackage = regexp.MustCompile(`^[a-z0-9][a-z0-9+.-]{1,62}$`)
	reSuite   = regexp.MustCompile(`^[a-z0-9][a-z0-9.-]{0,63}$`)
	// mise.lock's tables: a tool's, one per version, and its platforms'
	reTool     = regexp.MustCompile(`^\[\[tools\.([a-z0-9-]+)\]\]$`)
	rePlatform = regexp.MustCompile(`^\[tools\.([a-z0-9-]+)\."platforms\.([a-z0-9-]+)"\]$`)
	reKeyValue = regexp.MustCompile(`^([a-z_]+) = (.+)$`)
	reString   = regexp.MustCompile(`^"([^"\\]*)"$`)
	reSnapshot = regexp.MustCompile(`(?m)^URIs: https://\S+/([0-9]{8}T[0-9]{6}Z)/$`)
)

// misePlatform is arch's platform in mise.lock.
var misePlatform = map[string]string{"amd64": "linux-x64", "arm64": "linux-arm64"}

func newArchive(u, sum string) (Archive, error) {
	p, err := url.Parse(u)
	if err != nil || p.Scheme != "https" || p.Host == "" || p.User != nil || p.RawQuery != "" || p.Fragment != "" {
		return Archive{}, fmt.Errorf("%.200q: want an https URL with no user, query or fragment", u)
	}
	a := Archive{Name: path.Base(p.Path), URL: u, SHA256: sum}
	if !reName.MatchString(a.Name) || !reSum.MatchString(sum) {
		return Archive{}, fmt.Errorf("%.200q with SHA-256 %.80q: want a plain file name and 64 lower-case hex digits", u, sum)
	}
	return a, nil
}

// Archives are the pinned archives for arch: mise.lock's, one per tool, then those of the archives file. No two share
// a name, as they share a directory in the build.
func (c *Context) Archives(arch string) ([]Archive, error) {
	if misePlatform[arch] == "" {
		return nil, fmt.Errorf("no task image for architecture %q", arch)
	}
	as, err := parseLock(c.Files[miseLock], misePlatform[arch])
	if err != nil {
		return nil, fmt.Errorf("%s: %v", miseLock, err)
	}
	more, err := parseArchives(c.Files[archivesFile], arch)
	if err != nil {
		return nil, fmt.Errorf("%s: %v", archivesFile, err)
	}
	as = append(as, more...)
	seen := map[string]bool{}
	for _, a := range as {
		if seen[a.Name] {
			return nil, fmt.Errorf("two pinned archives are named %s", a.Name)
		}
		seen[a.Name] = true
	}
	return as, nil
}

// parseLock reads each tool's archive for platform from mise.lock (lockfile_version 4), whose tables mise writes one
// key a line. A tool with no archive or no SHA-256 for platform fails: the lock is the build's only pin of it.
// shortcut: a reader of the lines mise writes, not of TOML; take a TOML library if mise's lock ever needs one.
func parseLock(b []byte, platform string) ([]Archive, error) {
	type entry struct{ url, sum string }
	tools, got := []string{}, map[string]*entry{}
	var cur *entry
	for i, l := range strings.Split(string(b), "\n") {
		if l = strings.TrimSpace(l); l == "" || strings.HasPrefix(l, "#") {
			continue
		}
		if m := reTool.FindStringSubmatch(l); m != nil {
			if slices.Contains(tools, m[1]) {
				return nil, fmt.Errorf("line %d: %s twice", i+1, m[1])
			}
			tools, cur = append(tools, m[1]), nil
			continue
		}
		if m := rePlatform.FindStringSubmatch(l); m != nil {
			cur = nil
			if m[2] == platform {
				if len(tools) == 0 || m[1] != tools[len(tools)-1] || got[m[1]] != nil {
					return nil, fmt.Errorf("line %d: %s's %s is out of place", i+1, m[1], platform)
				}
				cur = &entry{}
				got[m[1]] = cur
			}
			continue
		}
		m := reKeyValue.FindStringSubmatch(l)
		if m == nil {
			return nil, fmt.Errorf("line %d: %.80q", i+1, l)
		}
		if v := reString.FindStringSubmatch(m[2]); cur != nil && v != nil {
			switch m[1] {
			case "url":
				cur.url = v[1]
			case "checksum":
				cur.sum = strings.TrimPrefix(v[1], "sha256:")
			}
		}
	}
	var as []Archive
	for _, t := range tools {
		if got[t] == nil {
			return nil, fmt.Errorf("%s has no %s archive", t, platform)
		}
		a, err := newArchive(got[t].url, got[t].sum)
		if err != nil {
			return nil, fmt.Errorf("%s for %s: %v", t, platform, err)
		}
		as = append(as, a)
	}
	if len(as) == 0 {
		return nil, errors.New("no tools")
	}
	return as, nil
}

// lines are b's lines but its comments and empty ones.
func lines(b []byte) []string {
	var out []string
	for sc := bufio.NewScanner(bytes.NewReader(b)); sc.Scan(); {
		if l := strings.TrimSpace(sc.Text()); l != "" && !strings.HasPrefix(l, "#") {
			out = append(out, l)
		}
	}
	return out
}

// parseArchives reads the archives file: "<sha256> <amd64|arm64|all> <https URL>" a line, for arch.
func parseArchives(b []byte, arch string) ([]Archive, error) {
	var as []Archive
	for _, l := range lines(b) {
		f := strings.Fields(l)
		if len(f) != 3 || f[1] != "all" && misePlatform[f[1]] == "" {
			return nil, fmt.Errorf("%.200q: want <sha256> <amd64|arm64|all> <https URL>", l)
		}
		a, err := newArchive(f[2], f[0])
		if err != nil {
			return nil, err
		}
		if f[1] == arch || f[1] == "all" {
			as = append(as, a)
		}
	}
	return as, nil
}

// Packages is the image's apt list.
func (c *Context) Packages() ([]string, error) {
	ps := lines(c.Files[packagesFile])
	for i, p := range ps {
		if !rePackage.MatchString(p) || slices.Contains(ps[:i], p) {
			return nil, fmt.Errorf("%s: %.80q: want each package's name once", packagesFile, p)
		}
	}
	if len(ps) == 0 {
		return nil, fmt.Errorf("%s: no packages", packagesFile)
	}
	return ps, nil
}

// Sources are the apt sources of the image's snapshot (ubuntu.sources), one per suite, signed by the Ubuntu archive's
// key in the release's keyring, and pins the SHA-256 of each one's InRelease (InRelease.sha256), by the source's Suite.
// A snapshot never changes, so rootd takes those bytes alone, even if the archive's key signs others for that time.
func (c *Context) Sources(keyring string) (srcs []osplan.Source, pins map[string]string, err error) {
	sums := map[string]string{}
	for _, l := range lines(c.Files[releasesFile]) {
		sum, suite, ok := strings.Cut(l, "  ")
		if !ok || !reSum.MatchString(sum) || !reSuite.MatchString(suite) || sums[suite] != "" {
			return nil, nil, fmt.Errorf("%s: %.120q: want <sha256>  <suite>, each suite once", releasesFile, l)
		}
		sums[suite] = sum
	}
	f := map[string]string{}
	for _, l := range lines(c.Files[sourcesFile]) {
		k, v, ok := strings.Cut(l, ": ")
		if !ok || f[k] != "" {
			return nil, nil, fmt.Errorf("%s: line %.120q", sourcesFile, l)
		}
		f[k] = strings.TrimSpace(v)
	}
	u, err := url.Parse(f["URIs"])
	suites, comps := strings.Fields(f["Suites"]), strings.Fields(f["Components"])
	if err != nil || u.Scheme != "https" || u.Host == "" || f["Types"] != "deb" || f["Signed-By"] == "" || len(f) != 5 || len(suites) == 0 || len(comps) == 0 {
		return nil, nil, fmt.Errorf("%s: want Types: deb, one https URI, Suites, Components and Signed-By", sourcesFile)
	}
	pins = map[string]string{}
	for _, s := range suites {
		if sums[s] == "" {
			return nil, nil, fmt.Errorf("%s pins no InRelease for %.80q", releasesFile, s)
		}
		src := osplan.Source{Suite: "ubuntu/" + s, Key: ops.UbuntuArchiveKey, Keyring: keyring, URI: f["URIs"], Components: comps}
		srcs, pins[src.Suite] = append(srcs, src), sums[s]
	}
	if len(pins) != len(suites) || len(sums) != len(suites) {
		return nil, nil, fmt.Errorf("%s and %s: want the same suites, each once", sourcesFile, releasesFile)
	}
	return srcs, pins, nil
}

// Snapshot is the time of the apt snapshot that ubuntu.sources names, such as 20261201T000000Z (#758). "" if sources, an
// image's own ubuntu.sources, is not c's: an image of another release, for whose lists this one has no pins.
func (c *Context) Snapshot(sources []byte) string {
	m := reSnapshot.FindSubmatch(sources)
	if m == nil || !bytes.Equal(sources, c.Files[sourcesFile]) {
		return ""
	}
	return string(m[1])
}

// Lists puts the signed lists of the image's snapshot (Sources) in lists, once each InRelease is the pinned one: lists
// unit u fetches them, on the base's dpkg status. It makes u.Etc the apt config a plan and a download read them with, from
// apt, the release's apt/. Neither lies in u.Work, the one dir that root in a unit writes (osplan.RunUnit).
func (c *Context) Lists(run func(osplan.Unit) error, u osplan.Unit, apt, lists string, status []byte) (*osplan.Snapshot, []osplan.Source, error) {
	if err := osplan.Etc(apt, u.Etc, nil); err != nil {
		return nil, nil, err
	}
	srcs, pins, err := c.Sources(filepath.Join(u.Etc, Keyring))
	if err != nil {
		return nil, nil, err
	}
	var list strings.Builder
	for _, s := range srcs {
		fmt.Fprintf(&list, "deb [signed-by=%s] %s %s %s\n", s.Key, s.URI, s.Dist(), strings.Join(s.Components, " "))
	}
	if err := writeFile(filepath.Join(u.Etc, "sources.list"), []byte(list.String())); err != nil {
		return nil, nil, err
	}
	if err := osplan.Mkdirs(u.Work, "state/lists"); err != nil {
		return nil, nil, err
	}
	if err := writeFile(filepath.Join(u.Work, "state", "status"), status); err != nil {
		return nil, nil, err
	}
	u.Mode = osplan.ModeLists
	if err := run(u); err != nil {
		return nil, nil, err
	}
	if err := osplan.Dirs(u.Work, "state/lists"); err != nil {
		return nil, nil, err
	}
	fetched := filepath.Join(u.Work, "state", "lists")
	snap, err := osplan.Verify(fetched, srcs, u.Arch, nil)
	if err != nil {
		return nil, nil, err
	}
	for suite, sum := range snap.Lists() {
		if sum != pins[suite] {
			return nil, nil, fmt.Errorf("%s: the InRelease has SHA-256 %s, the release pins %s", suite, sum, pins[suite])
		}
	}
	if err := osplan.Keep(fetched, snap); err != nil {
		return nil, nil, err
	}
	return snap, srcs, os.Rename(fetched, lists)
}
