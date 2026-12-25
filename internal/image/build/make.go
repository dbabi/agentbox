package build

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"

	"agentbox/internal/image"
	"agentbox/internal/image/pull"
	"agentbox/internal/rootd/gens"
	"agentbox/internal/rootd/osplan"
	"agentbox/internal/rootd/rmtree"
)

// Maker makes the task image of the release at Release (#757): every input first, then one offline build, then the
// checks. rootd and the task-image workflow (hack/taskimage) run it alike.
type Maker struct {
	Release string // its dir: SHA256SUMS, image/task and apt/
	Dir     string // root's own. <ID>/ in it holds an unfinished image's inputs, so a retry fetches only what is missing
	Exe     string // the agentbox binary the units run
	Arch    string
	Seccomp string // the task seccomp profile, which the build's RUN steps get too
	// Base gives the checked archive of the Containerfile's FROM, and its config digest.
	Base func(context.Context) (archive, cfg string, err error)
	// Hold is asked before each step that writes in Dir, and its error ends the attempt: rootd's quota fence. nil: none
	Hold func() error
	// the units; nil: systemd-run. Tests replace them.
	Fetch    func(osplan.Unit) error
	Archives func(context.Context, ArchivesUnit) error
	Build    func(context.Context, Unit) error
	Logf     func(format string, a ...any)
}

// Image is a built image that passed image.ArchiveCheck: its archive, <Dir>/<ID>.tar, root's and read-only, with the
// file's SHA-256 and the config digest podman knows the image by.
type Image struct{ ID, Archive, SHA256, Config string }

// Make makes the image of context c.
func (m Maker) Make(ctx context.Context, c *Context) (Image, error) {
	if m.Hold == nil {
		m.Hold = func() error { return nil }
	}
	if m.Fetch == nil {
		m.Fetch = osplan.RunUnit
	}
	if m.Archives == nil {
		m.Archives = RunArchivesUnit
	}
	if m.Build == nil {
		m.Build = RunUnit
	}
	im := Image{ID: c.ID, Archive: filepath.Join(m.Dir, c.ID+".tar")}
	if err := m.Hold(); err != nil {
		return im, err
	}
	base, cfg, err := m.Base(ctx)
	if err != nil {
		return im, fmt.Errorf("the base: %w", err)
	}
	work := filepath.Join(m.Dir, c.ID)
	// the containers read their inputs as a uid of their own (UIDBase); only root enters work
	if err := osplan.Mkdirs(work, "in/"+debsDir, "in/"+archivesDir); err != nil {
		return im, err
	}
	if err := os.Chmod(work, 0o700); err != nil {
		return im, err
	}
	defer func() { // a failed build's store: gigabytes that no later attempt reads
		if err := discard(filepath.Join(work, buildDir)); err != nil {
			m.Logf("can't delete the build's work dir: %v", err)
		}
	}()
	for _, step := range []func() error{
		func() error { return m.debs(c, work, base) },
		func() error { return m.archives(ctx, c, work) },
		func() error { return m.build(ctx, c, work, base, cfg) },
	} {
		if err := m.Hold(); err != nil {
			return im, err
		}
		if err := step(); err != nil {
			return im, err
		}
	}
	if err := m.Hold(); err != nil {
		return im, err
	}
	out := filepath.Join(work, buildDir, outFile)
	if im.Config, err = image.ArchiveCheck(out); err != nil {
		return im, err
	}
	if im.SHA256, err = HashFile(out); err != nil {
		return im, err
	}
	if err := os.Chmod(out, 0o444); err != nil {
		return im, err
	}
	if err := os.Rename(out, im.Archive); err != nil {
		return im, err
	}
	return im, discard(work)
}

// buildDir is the build unit's work dir, in an image's <ID>/.
const buildDir = "build"

// discard deletes dir, in a dir of root's own, with whatever tree a unit made in it. It waits for that: what comes next
// needs the space.
func discard(dir string) error {
	if err := rmtree.Empty(dir, 10*time.Minute, nil); err != nil {
		return err
	}
	if err := os.Remove(dir); !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return nil
}

// Clear removes the store that a build left in work, an image's <ID>/, when a restart or a power cut ended it. It returns
// the bytes of the checked inputs there, which the next attempt takes.
func Clear(work string) (kept uint64, err error) {
	if err := discard(filepath.Join(work, buildDir)); err != nil {
		return 0, err
	}
	for _, d := range []string{debsDir, archivesDir} {
		es, err := os.ReadDir(filepath.Join(work, "in", d))
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			return 0, err
		}
		for _, e := range es {
			fi, err := e.Info()
			if err != nil {
				return 0, err
			}
			kept += uint64(fi.Size())
		}
	}
	return kept, nil
}

// debs puts the .debs of the image's packages, with everything they need, in in/debs, and their sums in in/debs.json:
// planned by osbuild-fetch@ units on the base's own dpkg status, against the image's snapshot, whose InRelease files
// must be the pinned ones.
func (m Maker) debs(c *Context, work, base string) error {
	in := filepath.Join(work, "in")
	if want, err := readDebs(in); err == nil && checkDir(filepath.Join(in, debsDir), want) == nil {
		return nil // an earlier attempt's
	}
	pkgs, err := c.Packages()
	if err != nil {
		return err
	}
	status, err := image.ReadFile(base, "var/lib/dpkg/status", 16<<20)
	if err != nil {
		return err
	}
	inst, err := gens.Installed(status)
	if err != nil {
		return err
	}
	// root in a unit writes only uw: the apt config and the checked lists lie outside it (osplan.RunUnit)
	etc, lists, uw := filepath.Join(work, "etc"), filepath.Join(work, "lists"), filepath.Join(work, "fetch")
	// The .debs that came before a download failed are the next attempt's, but apt names no URI for a .deb it has, so they
	// wait outside uw while it plans. kept is there from here to the download, so also after an attempt that ended between.
	got, kept := filepath.Join(uw, debsDir), filepath.Join(work, debsDir)
	if _, err := os.Lstat(kept); errors.Is(err, fs.ErrNotExist) && osplan.Dirs(uw, debsDir) == nil {
		if err := os.Rename(got, kept); err != nil {
			return err
		}
	}
	for _, p := range []string{etc, lists, uw, filepath.Join(kept, "partial")} { // not what apt leaves of a failed download
		if err := rmtree.Remove(p); err != nil {
			return err
		}
	}
	if err := osplan.Etc(filepath.Join(m.Release, "apt"), etc, nil); err != nil {
		return err
	}
	srcs, pins, err := c.Sources(filepath.Join(etc, "trusted.gpg.d", "ubuntu-archive.gpg"))
	if err != nil {
		return err
	}
	var list strings.Builder
	for _, s := range srcs {
		fmt.Fprintf(&list, "deb [signed-by=%s] %s %s %s\n", s.Key, s.URI, s.Dist(), strings.Join(s.Components, " "))
	}
	if err := writeFile(filepath.Join(etc, "sources.list"), []byte(list.String())); err != nil {
		return err
	}
	if err := osplan.Mkdirs(uw, "state/lists"); err != nil {
		return err
	}
	if err := writeFile(filepath.Join(uw, "state", "status"), status); err != nil {
		return err
	}
	u := osplan.Unit{Mode: osplan.ModeLists, ID: c.ID, Work: uw, Etc: etc, Exe: m.Exe, Arch: m.Arch}
	m.Logf("fetching the lists of %s", srcs[0].URI)
	if err := m.Fetch(u); err != nil {
		return err
	}
	if err := osplan.Dirs(uw, "state/lists"); err != nil {
		return err
	}
	fetched := filepath.Join(uw, "state", "lists")
	snap, err := osplan.Verify(fetched, srcs, m.Arch, nil)
	if err != nil {
		return err
	}
	for suite, sum := range snap.Lists() {
		if sum != pins[suite] {
			return fmt.Errorf("%s: the InRelease has SHA-256 %s, the release pins %s", suite, sum, pins[suite])
		}
	}
	if err := osplan.Keep(fetched, snap); err != nil {
		return err
	}
	if err := os.Rename(fetched, lists); err != nil {
		return err
	}
	if err := osplan.Mkdirs(uw, "state/lists"); err != nil { // where the next units see the checked lists
		return err
	}
	x, err := osplan.LoadIndex(lists, snap, srcs, m.Arch)
	if err != nil {
		return err
	}
	words, bad := osplan.Words(false, pkgs, x, inst, m.Arch)
	if bad >= 0 {
		return fmt.Errorf("the snapshot has no package %s", pkgs[bad])
	}
	u.Mode, u.Lists = osplan.ModePlan, lists
	acts, uris, err := osplan.PlanUnit(m.Fetch, u, words, x)
	if err != nil {
		return err
	}
	for _, a := range acts {
		if a.Op != "Inst" {
			return fmt.Errorf("the plan would %s %s: the image only adds packages to its base", a.Op, a.Package)
		}
	}
	es, debs, err := osplan.Closure(acts, uris, x, inst)
	if err != nil {
		return err
	}
	u.Mode, u.Words = osplan.ModeDebs, osplan.DebsWords(es)
	m.Logf("fetching %d .debs", len(debs))
	if err := m.Hold(); err != nil {
		return err
	}
	if _, err := os.Lstat(kept); err == nil {
		if err := errors.Join(rmtree.Remove(got), os.Rename(kept, got)); err != nil {
			return err
		}
	}
	// The unit has 30 min, and the snapshot's server is slower than that on some days. So while each unit brings more .debs,
	// another goes on from there: a slow mirror is no failed build, which alerts
	came := func() int { ds, _ := filepath.Glob(filepath.Join(got, "*.deb")); return len(ds) }
	for had := came(); ; {
		err := m.Fetch(u)
		if err == nil {
			break
		}
		n := came()
		if n <= had {
			return err
		}
		m.Logf("%v; the next one goes on from the %d .debs that came", err, n)
		if err := m.Hold(); err != nil {
			return err
		}
		// what apt leaves of a failed download would fail the check below. root in the unit could have made got a symlink
		if err := osplan.Dirs(uw, debsDir); err != nil {
			return err
		}
		if err := rmtree.Remove(filepath.Join(got, "partial")); err != nil {
			return err
		}
		had = n
	}
	if err := osplan.CheckDebs(got, debs); err != nil { // apt takes a .deb of the right size as it is, so the next attempt would end here too
		return errors.Join(err, rmtree.Remove(got))
	}
	sums := map[string]string{} // for the build unit, which checks each input again: the lists have SHA-512
	for _, d := range debs {
		if sums[d.File], err = HashFile(filepath.Join(got, d.File)); err != nil {
			return err
		}
	}
	if err := os.RemoveAll(filepath.Join(in, debsDir)); err != nil {
		return err
	}
	if err := os.Rename(got, filepath.Join(in, debsDir)); err != nil {
		return err
	}
	b, err := json.Marshal(sums)
	if err != nil {
		return err
	}
	return writeFile(filepath.Join(in, debsFile), b)
}

// archives puts the pinned archives in in/archives, fetched by an osbuild-pull@ unit into a dir of its user's. Each
// becomes root's, then counts only if its bytes are the pin's.
func (m Maker) archives(ctx context.Context, c *Context, work string) error {
	as, err := c.Archives(m.Arch)
	if err != nil {
		return err
	}
	in, w := filepath.Join(work, "in", archivesDir), filepath.Join(work, "pull")
	missing := 0
	for _, a := range as {
		if checkSum(filepath.Join(in, a.Name), a.SHA256) != nil {
			missing++
		}
	}
	if missing == 0 {
		return nil
	}
	uid, gid, err := pullUser()
	if err != nil {
		return err
	}
	if err := os.Mkdir(w, 0o700); err != nil && !errors.Is(err, fs.ErrExist) {
		return err
	}
	if err := os.Lchown(w, uid, gid); err != nil {
		return err
	}
	m.Logf("fetching %d pinned archives", missing)
	if err := m.Archives(ctx, ArchivesUnit{ID: c.ID, Release: m.Release, Work: w, Exe: m.Exe, Arch: m.Arch}); err != nil {
		return err
	}
	for _, a := range as {
		if err := take(filepath.Join(w, a.Name), filepath.Join(in, a.Name), a.SHA256); err != nil {
			return err
		}
	}
	return rmtree.Remove(w)
}

// pullUser is the archives' unit's user; a var: tests take their own.
var pullUser = pull.Account

// take moves src, which the pull's user wrote, to dst as this process's own, and keeps it only if its bytes are the
// pin's: checked once no process of that user can write them.
func take(src, dst, sum string) error {
	if err := os.Rename(src, dst); err != nil {
		return err
	}
	err := os.Lchown(dst, os.Geteuid(), os.Getegid())
	if err == nil {
		err = checkSum(dst, sum)
	}
	if err == nil {
		err = os.Chmod(dst, 0o444)
	}
	if err != nil {
		return errors.Join(err, rmtree.Remove(dst)) // no file could take the place of a dir
	}
	return nil
}

// build runs the one offline build, in a new dir: it reads nothing an earlier attempt's containers wrote.
func (m Maker) build(ctx context.Context, c *Context, work, base, cfg string) error {
	w := filepath.Join(work, buildDir)
	if err := discard(w); err != nil {
		return err
	}
	if err := os.Mkdir(w, 0o700); err != nil {
		return err
	}
	m.Logf("building %s", c.ID)
	return m.Build(ctx, Unit{ID: c.ID, Release: m.Release, Inputs: filepath.Join(work, "in"), Base: base, Seccomp: m.Seccomp,
		Work: w, Exe: m.Exe, Arch: m.Arch, Config: cfg})
}

// writeFile writes b at p, 0644 whatever the umask: rootd's is 0077, and _apt and the build's containers read p.
func writeFile(p string, b []byte) error {
	if err := os.WriteFile(p, b, 0o644); err != nil {
		return err
	}
	return os.Chmod(p, 0o644)
}
