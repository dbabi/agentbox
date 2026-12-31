// Command release builds an agentbox release; run it as `make release` from the repo root (PLAN.md milestones row
// 1–2). It writes agentbox-<ver>.tgz (install.sh, the systemd units, the sysusers.d and tmpfiles.d files, the op
// registry's generated gen/ files, the task seccomp profile, the task image per architecture, LICENSE,
// THIRD-PARTY-NOTICES, SHA256SUMS of all of these, agentbox for linux/arm64 and linux/amd64) and
// agentbox-<ver>.tgz.minisig, and the laptop CLI (#352): agentbox-cli-<ver>-<os>-<arch>.tar.gz, agentbox with LICENSE,
// its THIRD-PARTY-NOTICES, and the playbook and the page of problems for a coding agent that sets up a PC (#997), for
// each of cliTargets, each with its .minisig. With -repo, the laptop CLI also names the tarball: where GitHub has it, its
// SHA-256 and the key that signs it (#997). Each file is
// reproducible (sorted entries, fixed mtime, root:root), so anyone can rebuild a commit with the same Go version and
// compare the hash a seed pins with --release-sha256. It takes the repo files it packs from git, so it ships only
// committed regular files.
package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"debug/buildinfo"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"agentbox/internal/image"
	"agentbox/internal/ops"
	"agentbox/internal/seccomp"
	"agentbox/internal/task"

	"golang.org/x/mod/module"
)

// The version names /var/lib/agentbox/releases/<ver> on the box (install.sh checks the same charset) and the tarball,
// so it also stays inside the charset that agentbox seed accepts in a release URL.
var reVersion = regexp.MustCompile(`^[0-9A-Za-z][0-9A-Za-z._~-]{0,63}$`)

var reRepo = regexp.MustCompile(`^[0-9A-Za-z._-]+/[0-9A-Za-z._-]+$`)

// maxTarball is firstboot's curl --max-filesize (internal/seed/user-data.tmpl): every firstboot attempt would fail on a
// bigger release, so none is built.
var maxTarball int64 = 64 << 20

// cliTargets are the platforms of the laptop CLI's archives: the laptop's (darwin) and the box's own (linux).
var cliTargets = []string{"darwin/arm64", "darwin/amd64", "linux/arm64", "linux/amd64"}

// cliArchive is the laptop CLI archive's name for target, an os/arch of cliTargets.
func cliArchive(version, target string) string {
	return "agentbox-cli-" + version + "-" + strings.ReplaceAll(target, "/", "-") + ".tar.gz"
}

func main() {
	version := flag.String("version", "", "release version, e.g. 2026.11.1")
	key := flag.String("key", "", "minisign secret key file")
	unsigned := flag.Bool("unsigned", false, "build without signing (CI); hack/sign-release.sh rebuilds, compares and signs")
	repo := flag.String("repo", "", "OWNER/NAME of the GitHub repository that publishes this as its release v<version>, signed with keys/release-minisign.pub's key: a seed that its laptop CLI makes then needs no release flags")
	out := flag.String("out", "dist", "output directory")
	flag.Parse()
	tgz, sum, err := build(*version, *key, *repo, *out, !*unsigned)
	if err != nil {
		fmt.Fprintln(os.Stderr, "release:", err)
		os.Exit(1)
	}
	if *unsigned {
		fmt.Printf("wrote %s (unsigned)\nsha256 %x\n", tgz, sum)
		return
	}
	for _, t := range cliTargets {
		fmt.Printf("wrote %[1]s and %[1]s.minisig\n", filepath.Join(filepath.Dir(tgz), cliArchive(*version, t)))
	}
	fmt.Printf("wrote %s and %s.minisig\nseed flags: --release-url https://<host>/<path>/%s --release-sha256 %x\n", tgz, tgz, filepath.Base(tgz), sum)
}

// build writes the release and, if sign is set, signs it; it runs in the repo root.
func build(version, key, repo, out string, sign bool) (string, []byte, error) {
	if !reVersion.MatchString(version) {
		return "", nil, fmt.Errorf("VERSION=%q: need [0-9A-Za-z][0-9A-Za-z._~-]*, at most 64 chars (it names the release dir on the box)", version)
	}
	if repo != "" && !reRepo.MatchString(repo) {
		return "", nil, fmt.Errorf("-repo %q: need OWNER/NAME", repo)
	}
	var minisign string
	if sign {
		if key == "" {
			return "", nil, errors.New("MINISIGN_KEY (the minisign secret key file) is required")
		}
		if _, err := os.Stat(key); err != nil {
			return "", nil, err
		}
		var err error
		if minisign, err = exec.LookPath("minisign"); err != nil {
			return "", nil, errors.New("minisign not installed (brew install minisign / apt install minisign)")
		}
	}
	files, err := inputs()
	if err != nil {
		return "", nil, err
	}
	pages, err := setupPages()
	if err != nil {
		return "", nil, err
	}
	tmp, err := os.MkdirTemp("", "agentbox-release-")
	if err != nil {
		return "", nil, err
	}
	defer os.RemoveAll(tmp)
	compile := func(t, stamp string) (string, error) {
		goos, arch, _ := strings.Cut(t, "/")
		bin := filepath.Join(tmp, goos+"-"+arch)
		cmd := exec.Command("go", "build", "-trimpath", "-ldflags", "-s -w -X main.version="+version+stamp, "-o", bin, "./cmd/agentbox")
		// The caller's Go settings must not reach the binaries. GOENV=off drops `go env -w` ones, which an empty GOFLAGS=
		// would not override; v1 and v8.0 run on pre-AVX2 PCs and ARMv8.0 boards. GOTOOLCHAIN stays the caller's: it picks
		// the Go version.
		cmd.Env = append(os.Environ(), "CGO_ENABLED=0", "GOOS="+goos, "GOARCH="+arch, "GOENV=off", "GOWORK=off", "GOFLAGS=",
			"GOEXPERIMENT=", "GOFIPS140=off", "GOAMD64=v1", "GOARM64=v8.0")
		cmd.Stdout, cmd.Stderr = os.Stderr, os.Stderr
		if err := cmd.Run(); err != nil {
			return "", fmt.Errorf("go build %s: %w", t, err)
		}
		return bin, nil
	}
	for _, arch := range []string{"arm64", "amd64"} {
		bin, err := compile("linux/"+arch, "")
		if err != nil {
			return "", nil, err
		}
		files = append(files, file{"bin/linux-" + arch + "/agentbox", bin, 0o755})
	}
	// Ship exactly the op registry's generated files, checked as rootd checks them at start against the registry these
	// binaries were built from, so a stray or stale file in gen/ fails here and not as a rootd restart loop on the box.
	gen := filepath.Join(tmp, "gen")
	if err := os.Mkdir(gen, 0o755); err != nil {
		return "", nil, err
	}
	for _, g := range ops.Shipped {
		b, err := os.ReadFile(filepath.Join("gen", g))
		if err != nil {
			return "", nil, err
		}
		if err := os.WriteFile(filepath.Join(gen, g), b, 0o644); err != nil {
			return "", nil, err
		}
		files = append(files, file{"gen/" + g, filepath.Join(gen, g), 0o644})
	}
	if err := ops.CheckFiles(ops.Registry, gen); err != nil {
		return "", nil, fmt.Errorf("gen/: %w", err)
	}
	// the task seccomp profile, generated from podman's default (internal/seccomp)
	prof, err := seccomp.Task()
	if err != nil {
		return "", nil, err
	}
	sp := filepath.Join(tmp, "seccomp-task.json")
	if err := os.WriteFile(sp, prof, 0o644); err != nil {
		return "", nil, err
	}
	files = append(files, file{"seccomp/seccomp-task.json", sp, 0o644})
	// the task image, so the release signature covers its bytes (#102)
	for _, arch := range []string{"arm64", "amd64"} {
		ip := filepath.Join(tmp, "task-"+arch+".oci.tar")
		if err := os.WriteFile(ip, task.Archive(arch), 0o644); err != nil {
			return "", nil, err
		}
		files = append(files, file{task.ArchiveName(arch), ip, 0o644})
	}
	// THIRD-PARTY-NOTICES: the license and notice files of the modules linked into the box's two binaries (#361);
	// LICENSE, agentbox's own, is one of inputs
	np := filepath.Join(tmp, "THIRD-PARTY-NOTICES")
	if err := writeNotices(np, filepath.Join(tmp, "linux-arm64"), filepath.Join(tmp, "linux-amd64")); err != nil {
		return "", nil, err
	}
	files = append(files, file{"THIRD-PARTY-NOTICES", np, 0o644})
	// SHA256SUMS: rootd checks the task image against it before every load
	all := map[string][]byte{}
	for _, fl := range files {
		b, err := os.ReadFile(fl.src)
		if err != nil {
			return "", nil, err
		}
		all[fl.name] = b
	}
	sums := filepath.Join(tmp, "SHA256SUMS")
	if err := os.WriteFile(sums, image.Sums(all), 0o644); err != nil {
		return "", nil, err
	}
	files = append(files, file{"SHA256SUMS", sums, 0o644})
	sort.Slice(files, func(i, j int) bool { return files[i].name < files[j].name })

	if err := os.MkdirAll(out, 0o755); err != nil {
		return "", nil, err
	}
	tgz := filepath.Join(out, "agentbox-"+version+".tgz")
	sum, err := pack(tgz, files, maxTarball)
	if err != nil {
		return "", nil, err
	}
	stamp := ""
	if repo != "" {
		pub, err := os.ReadFile("keys/release-minisign.pub")
		if err != nil {
			return "", nil, err
		}
		_, k, _ := strings.Cut(string(pub), "\n") // the first line is a comment
		stamp = fmt.Sprintf(" -X main.releaseURL=https://github.com/%s/releases/download/v%s/%s -X main.releaseSHA256=%x -X main.releaseKey=%s",
			repo, version, filepath.Base(tgz), sum, strings.TrimSpace(k))
	}
	signed := []string{tgz, "agentbox " + version}
	for _, t := range cliTargets {
		bin, err := compile(t, stamp)
		if err != nil {
			return "", nil, err
		}
		a := filepath.Join(out, cliArchive(version, t))
		if err := writeNotices(bin+".notices", bin); err != nil {
			return "", nil, err
		}
		cli := append([]file{{"agentbox", bin, 0o755}, {"LICENSE", "LICENSE", 0o644}}, pages...)
		cli = append(cli, file{"THIRD-PARTY-NOTICES", bin + ".notices", 0o644})
		if _, err := pack(a, cli, 0); err != nil {
			return "", nil, err
		}
		signed = append(signed, a, "agentbox-cli "+version+" "+t)
	}
	if !sign {
		return tgz, sum, nil
	}
	// The trusted comment is signed, and a fixed one keeps the signature reproducible (Ed25519 is deterministic). It
	// names what each file is for: a CLI archive's, its target.
	for i := 0; i < len(signed); i += 2 {
		cmd := exec.Command(minisign, "-S", "-s", key, "-m", signed[i], "-t", signed[i+1])
		cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stderr, os.Stderr // a password-protected key prompts here
		if err := cmd.Run(); err != nil {
			return "", nil, fmt.Errorf("minisign %s: %w", filepath.Base(signed[i]), err)
		}
	}
	return tgz, sum, nil
}

// pack writes files, in their order, as a reproducible gzipped tar at path and returns its SHA-256: regular files,
// root:root, one fixed mtime and a gzip header with no name or time. It removes path's old .minisig first, and refuses
// a result over limit bytes unless limit is 0, and any model file (gguf).
func pack(path string, files []file, limit int64) ([]byte, error) {
	if err := os.Remove(path + ".minisig"); err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err // an old signature must never sit next to a new file
	}
	f, err := os.CreateTemp(filepath.Dir(path), ".agentbox-release-*")
	if err != nil {
		return nil, err
	}
	defer os.Remove(f.Name()) // no-op once renamed
	h := sha256.New()
	zw, _ := gzip.NewWriterLevel(io.MultiWriter(f, h), gzip.BestCompression) // zero header: no name, no mtime
	tw := tar.NewWriter(zw)
	mtime := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC) // fixed, so the same commit gives the same bytes
	for _, fl := range files {
		b, err := os.ReadFile(fl.src)
		if err == nil && isModel(fl.name, b) {
			err = fmt.Errorf("%s is a model file: no release ships one, each box fetches the pinned model itself (#287)", fl.name)
		}
		if err != nil {
			f.Close()
			return nil, err
		}
		hdr := &tar.Header{Typeflag: tar.TypeReg, Name: fl.name, Mode: fl.mode, Size: int64(len(b)), ModTime: mtime, Uname: "root", Gname: "root"}
		if err := tw.WriteHeader(hdr); err != nil {
			f.Close()
			return nil, err
		}
		if _, err := tw.Write(b); err != nil {
			f.Close()
			return nil, err
		}
	}
	err = errors.Join(tw.Close(), zw.Close(), f.Chmod(0o644), f.Close()) // in this order: tar flushes into gzip, gzip into f
	var fi os.FileInfo
	if err == nil {
		fi, err = os.Stat(f.Name())
	}
	if err == nil && limit > 0 && fi.Size() > limit {
		err = fmt.Errorf("%s would be %d bytes, over the %d that firstboot's curl --max-filesize (internal/seed/user-data.tmpl) accepts", path, fi.Size(), limit)
	}
	if err == nil {
		err = os.Rename(f.Name(), path)
	}
	return h.Sum(nil), err
}

// isModel says a release entry is a GGUF model, by its name or by the format's magic: agentbox ships no weights (#287).
func isModel(name string, b []byte) bool {
	return strings.HasSuffix(strings.ToLower(name), ".gguf") || bytes.HasPrefix(b, []byte("GGUF"))
}

// file is one tarball entry: its name, the file it is read from and its mode.
type file struct {
	name, src string
	mode      int64
}

// inputs lists the repo files that the release packs as they are: install.sh, the local repos' pre-receive hook
// (agentbox-git points core.hooksPath at its dir in the release, §6.3), the script that the kernel runs in modprobe's
// place (#995), LICENSE, and every file in apt/ (the OS
// planner's apt config and keyrings, #739), image/task/ (the build context of the task image each box builds, #757),
// systemd/, sysusers.d/ and tmpfiles.d/.
func inputs() ([]file, error) {
	return committed("install/install.sh", "git-hooks/pre-receive", "kernel/modprobe", "LICENSE", "apt", "image/task", "systemd", "sysusers.d", "tmpfiles.d")
}

// setupPages lists the playbook for a coding agent that sets up a PC, and the page of problems it looks things up in. The
// laptop CLI's archives hold them, so an agent runs only what the release's signature covers (#997).
func setupPages() ([]file, error) {
	return committed("setup/PLAYBOOK.md", "docs/wiki/Install-Problems.md")
}

// committed takes the files at paths from git and refuses anything git status shows there, so a release holds only
// committed files: no untracked, ignored or changed one. It also refuses a symlink or any other input that is not a
// regular file.
func committed(paths ...string) ([]file, error) {
	// --error-unmatch: every path must hold a tracked file, so this also fails outside the repo root
	ls, err := git(append([]string{"ls-files", "-z", "--error-unmatch", "--"}, paths...)...)
	if err != nil {
		return nil, fmt.Errorf("%w\nrun make release from the repo root of a git checkout", err)
	}
	// --untracked-files=all overrides a status.showUntrackedFiles=no in git config.
	// shortcut: git status cannot see a change to a file marked assume-unchanged or skip-worktree; refuse those (git
	// ls-files -v) if a release builder ever sets them.
	st, err := git(append([]string{"status", "--porcelain", "--untracked-files=all", "--ignored", "--"}, paths...)...)
	if err != nil {
		return nil, err
	}
	if len(st) > 0 {
		return nil, fmt.Errorf("the release packs only committed files; commit, move or remove these first:\n%s", bytes.TrimRight(st, "\n"))
	}
	var files []file
	for _, p := range strings.Split(strings.TrimSuffix(string(ls), "\x00"), "\x00") {
		fi, err := os.Lstat(p)
		if err != nil {
			return nil, err
		}
		if !fi.Mode().IsRegular() {
			return nil, fmt.Errorf("%s is not a regular file (%v): the release packs only regular files", p, fi.Mode())
		}
		f := file{p, p, 0o644}
		switch p {
		case "install/install.sh":
			f = file{"install.sh", p, 0o755}
		case "git-hooks/pre-receive", "kernel/modprobe":
			f.mode = 0o755
		case "setup/PLAYBOOK.md":
			f.name = "PLAYBOOK.md"
		case "docs/wiki/Install-Problems.md":
			f.name = "PROBLEMS.md"
		}
		files = append(files, f)
	}
	return files, nil
}

// noticeFile matches a module's license and notice files: LICENSE, LICENCE, COPYING, NOTICE and PATENTS, alone or with
// a suffix, such as LICENSE-3RD-PARTY.md.
var noticeFile = regexp.MustCompile(`(?i)^(licen[cs]e|copying|notice|patents)([-._].*)?$`)

// writeNotices writes THIRD-PARTY-NOTICES for bins to path: each module their build info lists, in path order, with
// each license and notice file it ships, read from the module cache the builds used. A module that ships no license
// file is an error, so no archive goes out without one.
func writeNotices(path string, bins ...string) error {
	mods := map[string]string{}
	for _, b := range bins {
		bi, err := buildinfo.ReadFile(b)
		if err != nil {
			return err
		}
		for _, d := range bi.Deps {
			if d.Replace != nil {
				d = d.Replace
			}
			mods[d.Path] = d.Version
		}
	}
	cmd := exec.Command("go", "env", "GOMODCACHE")
	cmd.Env = append(os.Environ(), "GOENV=off", "GOWORK=off", "GOFLAGS=") // the builds' settings
	cache, err := cmd.Output()
	if err != nil {
		return fmt.Errorf("go env GOMODCACHE: %w", err)
	}
	paths := make([]string, 0, len(mods))
	for p := range mods {
		paths = append(paths, p)
	}
	sort.Strings(paths)
	w := bytes.NewBufferString("The Go modules linked into agentbox, each with the license and notice files it ships.\n")
	for _, p := range paths {
		ep, err := module.EscapePath(p)
		if err != nil {
			return err
		}
		ev, err := module.EscapeVersion(mods[p])
		if err != nil {
			return err
		}
		dir := filepath.Join(strings.TrimSpace(string(cache)), ep+"@"+ev)
		ents, err := os.ReadDir(dir) // in name order
		if err != nil {
			return fmt.Errorf("%s %s: %w", p, mods[p], err)
		}
		n := 0
		for _, e := range ents {
			if !e.Type().IsRegular() || !noticeFile.MatchString(e.Name()) {
				continue
			}
			b, err := os.ReadFile(filepath.Join(dir, e.Name()))
			if err != nil {
				return err
			}
			fmt.Fprintf(w, "\n==== %s %s: %s ====\n\n%s", p, mods[p], e.Name(), b)
			if !bytes.HasSuffix(b, []byte("\n")) {
				w.WriteByte('\n')
			}
			if strings.HasPrefix(strings.ToUpper(e.Name()), "LICEN") || strings.HasPrefix(strings.ToUpper(e.Name()), "COPYING") {
				n++
			}
		}
		if n == 0 {
			return fmt.Errorf("%s %s ships no license file in %s", p, mods[p], dir)
		}
	}
	return os.WriteFile(path, w.Bytes(), 0o644)
}

// git runs git in the current directory. Its error carries what git printed on stderr.
func git(args ...string) ([]byte, error) {
	out, err := exec.Command("git", args...).Output()
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		return nil, fmt.Errorf("git %s: %w: %s", args[0], err, bytes.TrimSpace(ee.Stderr))
	}
	return out, err
}
