package build

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"agentbox/internal/image"
	"agentbox/internal/ops"
	"agentbox/internal/rootd/osplan"
)

// makeRig is a Maker on fake units: a one-suite snapshot with one package, git, two pinned archives and a base. steps is
// what ran, in order; each hook changes what its unit leaves.
type makeRig struct {
	Maker
	c     *Context
	steps []string
	base  string // its archive
	cfg   string // and config digest

	inRelease string            // the lists unit's InRelease
	sim, uris string            // the plan unit's output
	deb       string            // the debs unit's .deb
	archive   map[string]string // the archives unit's files
	built     func(work string) // the build unit
	buildErr  error             // and its error
	held      func(n int) error // Hold's n-th answer
	holds     int
}

func newMakeRig(t *testing.T) *makeRig {
	t.Helper()
	const pkgs = "Package: git\nVersion: 1\nArchitecture: arm64\nFilename: pool/git_1_arm64.deb\nSize: 3\nSHA256: "
	r := &makeRig{base: filepath.Join(t.TempDir(), "base.tar"), deb: "git"}
	r.cfg = baseImage(t, r.base)
	packages := pkgs + sha256Hex([]byte("git")) + "\nDescription: a test package\n"
	r.inRelease = fmt.Sprintf("Origin: x\nSuite: resolute\nCodename: resolute\nDate: Tue, 01 Dec 2026  0:00:00 UTC\nSHA256:\n %s %d main/binary-arm64/Packages\n",
		sha256Hex([]byte(packages)), len(packages))
	edit, archives := smallPins()
	r.archive = archives
	edit[packagesFile] = "git\n"
	edit[sourcesFile] = "Types: deb\nURIs: https://s.example/u/1/\nSuites: resolute\nComponents: main\nSigned-By: /k.gpg\n"
	edit[releasesFile] = sha256Hex([]byte(r.inRelease)) + "  resolute\n"
	rel := release(t, edit)
	c, err := ReadContext(rel)
	if err != nil {
		t.Fatal(err)
	}
	r.c = c
	r.sim = "Inst git (1 Ubuntu:26.04/resolute [arm64])\n"
	r.uris = fmt.Sprintf("'https://s.example/u/1/pool/git_1_arm64.deb' git_1_arm64.deb 3 SHA256:%s\n", sha256Hex([]byte("git")))
	r.built = func(work string) {
		os.WriteFile(filepath.Join(work, outFile), ociArchive(image.RunConfig{Env: []string{"A=1"}}), 0o600)
	}
	r.held = func(int) error { return nil }

	gpgv, user := osplan.Gpgv, pullUser
	t.Cleanup(func() { osplan.Gpgv, pullUser = gpgv, user })
	osplan.Gpgv = func(_, file string) ([]byte, []byte, error) { // the archive key signed whatever is there
		b, err := os.ReadFile(file)
		return b, []byte("[GNUPG:] GOODSIG X n\n[GNUPG:] VALIDSIG " + ops.UbuntuArchiveKey + " 2026-12-01 1 0 4 0 1 10 01 " + ops.UbuntuArchiveKey + "\n"), err
	}
	pullUser = func() (int, int, error) { return os.Getuid(), os.Getgid(), nil }
	write := func(p, s string) error { return os.WriteFile(p, []byte(s), 0o644) }
	src := osplan.Source{Suite: "ubuntu/resolute", URI: "https://s.example/u/1/"}
	r.Maker = Maker{Release: rel, Dir: filepath.Join(t.TempDir(), "task"), Exe: "/agentbox", Arch: "arm64", Seccomp: "/s.json", Logf: t.Logf,
		Base: func(context.Context) (string, string, error) {
			r.steps = append(r.steps, "base")
			return r.base, r.cfg, nil
		},
		Hold: func() error { r.holds++; return r.held(r.holds) },
		Fetch: func(u osplan.Unit) error {
			r.steps = append(r.steps, u.Mode)
			if u.ID != c.ID {
				return fmt.Errorf("unit %s", u.ID)
			}
			debs, uris := filepath.Join(u.Work, debsDir), r.uris
			if b, err := os.ReadFile(filepath.Join(debs, "git_1_arm64.deb")); err == nil && len(b) == 3 {
				r.steps = append(r.steps, "with git")
				uris = "" // apt names no URI for a .deb it has at its size
			}
			if err := os.MkdirAll(filepath.Join(debs, "partial"), 0o755); err != nil { // each mode's unit makes it
				return err
			}
			switch u.Mode {
			case osplan.ModeLists:
				lists := filepath.Join(u.Work, "state", "lists")
				return errors.Join(write(filepath.Join(lists, osplan.ListName(src, "InRelease")), r.inRelease),
					write(filepath.Join(lists, osplan.ListName(src, "main/binary-arm64/Packages")), packages))
			case osplan.ModePlan:
				return errors.Join(write(filepath.Join(u.Work, osplan.SimFile), r.sim), write(filepath.Join(u.Work, osplan.URIsFile), uris))
			}
			return write(filepath.Join(debs, "git_1_arm64.deb"), r.deb)
		},
		Archives: func(_ context.Context, u ArchivesUnit) error {
			r.steps = append(r.steps, "archives")
			for n, s := range r.archive {
				if err := write(filepath.Join(u.Work, n), s); err != nil {
					return err
				}
			}
			return nil
		},
		Build: func(_ context.Context, u Unit) error {
			r.steps = append(r.steps, "build")
			if u.Base != r.base || u.Config != r.cfg || u.Seccomp != "/s.json" || u.Work == "" {
				return fmt.Errorf("build unit %+v", u)
			}
			r.built(u.Work)
			return r.buildErr
		}}
	if err := os.Mkdir(r.Dir, 0o711); err != nil {
		t.Fatal(err)
	}
	return r
}

// left are the names in the image dir.
func (r *makeRig) left() []string {
	es, _ := os.ReadDir(r.Dir)
	var out []string
	for _, e := range es {
		out = append(out, e.Name())
	}
	return out
}

// Make fetches every input before the build, and its image is the checked archive alone: root's, read-only, with its
// SHA-256 and config digest. After a failed build it fetches nothing again.
func TestMake(t *testing.T) {
	r := newMakeRig(t)
	r.buildErr = errors.New("exit status 1")
	if _, err := r.Make(context.Background(), r.c); !errors.Is(err, r.buildErr) {
		t.Fatalf("a failed build: %v", err)
	}
	if want := []string{"base", "lists", "plan", "debs", "archives", "build"}; !slices.Equal(r.steps, want) {
		t.Errorf("steps %q, want %q", r.steps, want)
	}
	if l := r.left(); !slices.Equal(l, []string{r.c.ID}) {
		t.Errorf("a failed build left %q", l)
	}
	if _, err := os.Lstat(filepath.Join(r.Dir, r.c.ID, buildDir)); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("a failed build left its store: %v", err)
	}
	if fi, err := os.Stat(filepath.Join(r.Dir, r.c.ID)); err != nil || fi.Mode().Perm() != 0o700 { // every user may enter the image dir
		t.Errorf("the inputs' dir: %v %v, want root's alone", fi.Mode(), err)
	}
	r.steps, r.buildErr = nil, nil
	im, err := r.Make(context.Background(), r.c)
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"base", "build"}; !slices.Equal(r.steps, want) {
		t.Errorf("the retry's steps %q, want %q", r.steps, want)
	}
	cfg, err := image.ArchiveCheck(im.Archive)
	sum, herr := HashFile(im.Archive)
	if err != nil || herr != nil || im.Config != cfg || im.SHA256 != sum || im.ID != r.c.ID || im.Archive != filepath.Join(r.Dir, r.c.ID+".tar") {
		t.Errorf("image %+v: %v %v, config %s, SHA-256 %s", im, err, herr, cfg, sum)
	}
	if fi, err := os.Stat(im.Archive); err != nil || fi.Mode().Perm() != 0o444 {
		t.Errorf("the archive's mode: %v %v", fi.Mode(), err)
	}
	if l := r.left(); !slices.Equal(l, []string{r.c.ID + ".tar"}) {
		t.Errorf("the image dir holds %q", l)
	}
	// an input that changed since is fetched again
	r.steps, r.buildErr = nil, errors.New("x")
	r.Make(context.Background(), r.c)
	in := filepath.Join(r.Dir, r.c.ID, "in")
	os.Chmod(filepath.Join(in, archivesDir, "a.whl"), 0o644)
	appendTo(t, filepath.Join(in, archivesDir, "a.whl"))
	appendTo(t, filepath.Join(in, debsDir, "git_1_arm64.deb"))
	r.steps, r.buildErr = nil, nil
	if _, err := r.Make(context.Background(), r.c); err != nil || !slices.Equal(r.steps, []string{"base", "lists", "plan", "debs", "archives", "build"}) {
		t.Errorf("after the inputs changed: %v, steps %q", err, r.steps)
	}
}

// An input that isn't what its pin or the snapshot's signed index says ends the attempt before the build, and an
// archive ArchiveCheck refuses never becomes the image.
func TestMakeRefuses(t *testing.T) {
	for name, c := range map[string]struct {
		edit func(r *makeRig)
		last string // the last step that ran
		says string
	}{
		"an InRelease the release doesn't pin": {func(r *makeRig) { r.inRelease += "X-Extra: 1\n" }, "lists", "the release pins"},
		"a plan that removes a package":        {func(r *makeRig) { r.sim += "Remv libc6 [2.42-1]\n" }, "plan", "only adds packages"},
		"a .deb the index doesn't list":        {func(r *makeRig) { r.uris = strings.Replace(r.uris, " 3 ", " 4 ", 1) }, "plan", ""},
		"a .deb with other bytes":              {func(r *makeRig) { r.deb = "GIT" }, "debs", "does not match the signed index"},
		"an archive with other bytes":          {func(r *makeRig) { r.archive["a.whl"] = "another wheel" }, "archives", "its pin is"},
		"a build that writes no archive":       {func(r *makeRig) { r.built = func(string) {} }, "build", ""},
		"an image rootd refuses": {func(r *makeRig) {
			r.built = func(w string) {
				os.WriteFile(filepath.Join(w, outFile), ociArchive(image.RunConfig{User: "0"}), 0o600)
			}
		}, "build", ""},
	} {
		r := newMakeRig(t)
		c.edit(r)
		im, err := r.Make(context.Background(), r.c)
		if err == nil || !strings.Contains(err.Error(), c.says) || r.steps[len(r.steps)-1] != c.last {
			t.Errorf("%s: %+v, %v, steps %q", name, im, err, r.steps)
		}
		if l := r.left(); slices.Contains(l, r.c.ID+".tar") {
			t.Errorf("%s left %q", name, l)
		}
	}
	// the pull's user can't leave a symlink for root to read through
	r := newMakeRig(t)
	secret := filepath.Join(t.TempDir(), "secret")
	os.WriteFile(secret, []byte(r.archive["a.whl"]), 0o600)
	fetch := r.Archives
	r.Archives = func(ctx context.Context, u ArchivesUnit) error {
		return errors.Join(fetch(ctx, u), os.Remove(filepath.Join(u.Work, "a.whl")), os.Symlink(secret, filepath.Join(u.Work, "a.whl")))
	}
	if _, err := r.Make(context.Background(), r.c); err == nil || slices.Contains(r.steps, "build") {
		t.Errorf("a symlink for an archive: %v, steps %q", err, r.steps)
	}
}

// What one attempt's units left never ends the next: the rest of a download that failed its hash, which apt keeps, a .deb
// the closure doesn't have, a dir in an archive's place and a symlink for the .debs' dir all go, and nothing the link
// names does.
func TestMakeStartsOver(t *testing.T) {
	outside := t.TempDir()
	stays := filepath.Join(outside, "partial", "x")
	put := func(p string) error {
		return errors.Join(os.MkdirAll(filepath.Dir(p), 0o755), os.WriteFile(p, []byte("x"), 0o644))
	}
	if err := errors.Join(put(stays), put(filepath.Join(outside, "x.deb"))); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		what, unit string
		leave      func(work string) error // after the unit's own work, in the first attempt
		tries      int                     // the attempts that fail
	}{
		{"a failed download, then more of it", osplan.ModeDebs, func(w string) error {
			return errors.Join(put(filepath.Join(w, "debs", "partial", "x_1_arm64.deb.FAILED")), errors.New("exit status 100"))
		}, 0},
		{"a failed download", osplan.ModeDebs, func(w string) error {
			return errors.Join(os.Remove(filepath.Join(w, "debs", "git_1_arm64.deb")), put(filepath.Join(w, "debs", "partial", "git_1_arm64.deb.FAILED")), errors.New("exit status 100"))
		}, 1},
		{"a .deb too many", osplan.ModeDebs, func(w string) error { return put(filepath.Join(w, "debs", "x_1_all.deb")) }, 1},
		{"a dir for an archive", "archives", func(w string) error {
			return errors.Join(os.Remove(filepath.Join(w, "a.whl")), put(filepath.Join(w, "a.whl", "x")))
		}, 1},
		{"a symlink for the .debs' dir", osplan.ModeDebs, func(w string) error {
			return errors.Join(os.RemoveAll(filepath.Join(w, "debs")), os.Symlink(outside, filepath.Join(w, "debs")), errors.New("exit status 100"))
		}, 1},
	} {
		r := newMakeRig(t)
		first := true
		leave := func(unit, work string) error {
			if unit != c.unit || !first {
				return nil
			}
			first = false
			return c.leave(work)
		}
		fetch, archives := r.Fetch, r.Archives
		r.Fetch = func(u osplan.Unit) error { return errors.Join(fetch(u), leave(u.Mode, u.Work)) }
		r.Archives = func(ctx context.Context, u ArchivesUnit) error {
			return errors.Join(archives(ctx, u), leave("archives", u.Work))
		}
		for n := range c.tries {
			if _, err := r.Make(context.Background(), r.c); err == nil {
				t.Errorf("%s: attempt %d built the image", c.what, n+1)
			}
		}
		if _, err := r.Make(context.Background(), r.c); err != nil {
			t.Errorf("%s: attempt %d: %v", c.what, c.tries+1, err)
		}
	}
	if _, err := os.Stat(stays); err != nil {
		t.Errorf("rootd followed the symlink: %v", err)
	}
}

// A download that ended early goes on where it stopped: at once while each unit brings more .debs, as a slow mirror's takes
// longer than one unit has, and else in the next attempt, also after one that failed before it. The .debs that came are
// there again when apt downloads, but not while it plans, as it names no URI for one it has.
func TestMakeKeepsDebs(t *testing.T) {
	r := newMakeRig(t)
	var fail string
	var times int
	fetch := r.Fetch
	r.Fetch = func(u osplan.Unit) error {
		if err := fetch(u); err != nil || u.Mode != fail || times == 0 {
			return err
		}
		times--
		return errors.New("exit status 100")
	}
	for _, c := range []struct {
		fail  string // the unit that fails,
		times int    // so often
		works bool
		steps []string
	}{
		{osplan.ModeDebs, 9, false, []string{"base", "lists", "plan", "debs", "debs", "with git"}},
		{osplan.ModeLists, 9, false, []string{"base", "lists"}},
		{osplan.ModePlan, 9, false, []string{"base", "lists", "plan"}},
		{osplan.ModeDebs, 9, false, []string{"base", "lists", "plan", "debs", "with git"}},
		{"", 0, true, []string{"base", "lists", "plan", "debs", "with git", "archives", "build"}},
		{osplan.ModeDebs, 1, true, []string{"base", "lists", "plan", "debs", "debs", "with git", "archives", "build"}},
	} {
		r.steps, fail, times = nil, c.fail, c.times
		if _, err := r.Make(context.Background(), r.c); (err == nil) != c.works || !slices.Equal(r.steps, c.steps) {
			t.Errorf("an attempt whose unit %q fails %d times: %v, steps %q, want %q", fail, c.times, err, r.steps, c.steps)
		}
	}
	// the quota fence ends a download that would go on
	held := errors.New("held")
	r.held, r.holds, r.steps, fail, times = func(n int) error {
		if n == 4 {
			return held
		}
		return nil
	}, 0, nil, osplan.ModeDebs, 9
	if _, err := r.Make(context.Background(), r.c); !errors.Is(err, held) || !slices.Equal(r.steps, []string{"base", "lists", "plan", "debs"}) {
		t.Errorf("held between two downloads: %v, steps %q", err, r.steps)
	}
}

// Hold is asked before each step that writes, and its error ends the attempt there as it is.
func TestMakeHold(t *testing.T) {
	held := errors.New("held")
	steps := [][]string{nil, {"base"}, {"base", "lists", "plan"}, {"base", "lists", "plan", "debs"}, {"base", "lists", "plan", "debs", "archives"},
		{"base", "lists", "plan", "debs", "archives", "build"}}
	for i, want := range steps {
		r := newMakeRig(t)
		r.held = func(n int) error {
			if n == i+1 {
				return held
			}
			return nil
		}
		if _, err := r.Make(context.Background(), r.c); !errors.Is(err, held) || !slices.Equal(r.steps, want) || slices.Contains(r.left(), r.c.ID+".tar") {
			t.Errorf("held at step %d: %v, steps %q, want %q; left %q", i+1, err, r.steps, want, r.left())
		}
	}
}

// A failed build's store that can't be deleted is gigabytes on the disk: the log names it (#903).
func TestMakeStoreStays(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root deletes a file in a 0500 dir")
	}
	r := newMakeRig(t)
	var stuck, said string
	r.Logf = func(f string, a ...any) { said += fmt.Sprintf(f, a...) + "\n" }
	r.buildErr = errors.New("the unit failed")
	r.built = func(work string) {
		stuck = filepath.Join(work, "sub")
		os.Mkdir(stuck, 0o700)
		os.WriteFile(filepath.Join(stuck, "a\nb"), nil, 0o600)
		os.Chmod(stuck, 0o500)
	}
	_, err := r.Make(context.Background(), r.c)
	os.Chmod(stuck, 0o700)
	if err != r.buildErr || !strings.Contains(said, "can't delete the build's work dir: empty "+filepath.Dir(stuck)+`: "a\nb": permission denied`+"\n") {
		t.Errorf("%v; the log says:\n%s", err, said)
	}
}
