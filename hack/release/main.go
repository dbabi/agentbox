// Command release builds an agentbox release; run it as `make release` from the repo root (PLAN.md milestones row
// 1–2). It writes agentbox-<ver>.tgz (install.sh, the systemd units, the sysusers.d and tmpfiles.d files, the op
// registry's generated gen/ files, the task seccomp profile, the task image per architecture, SHA256SUMS of all of
// these, agentbox for linux/arm64 and linux/amd64) and agentbox-<ver>.tgz.minisig. The
// tarball is reproducible (sorted entries, fixed mtime, root:root), so anyone can rebuild a commit with the same Go
// version and compare the hash a seed pins with --release-sha256. It takes the repo files it packs from git, so it
// ships only committed regular files.
package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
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
)

// The version names /var/lib/agentbox/releases/<ver> on the box (install.sh checks the same charset) and the tarball,
// so it also stays inside the charset that agentbox seed accepts in a release URL.
var reVersion = regexp.MustCompile(`^[0-9A-Za-z][0-9A-Za-z._~-]{0,63}$`)

// maxTarball is firstboot's curl --max-filesize (internal/seed/user-data.tmpl): every firstboot attempt would fail on a
// bigger release, so none is built.
var maxTarball int64 = 64 << 20

func main() {
	version := flag.String("version", "", "release version, e.g. 2026.11.1")
	key := flag.String("key", "", "minisign secret key file")
	unsigned := flag.Bool("unsigned", false, "build without signing (CI); hack/sign-release.sh rebuilds, compares and signs")
	out := flag.String("out", "dist", "output directory")
	flag.Parse()
	tgz, sum, err := build(*version, *key, *out, !*unsigned)
	if err != nil {
		fmt.Fprintln(os.Stderr, "release:", err)
		os.Exit(1)
	}
	if *unsigned {
		fmt.Printf("wrote %s (unsigned)\nsha256 %x\n", tgz, sum)
		return
	}
	fmt.Printf("wrote %s and %s.minisig\nseed flags: --release-url https://<host>/<path>/%s --release-sha256 %x\n", tgz, tgz, filepath.Base(tgz), sum)
}

// build writes the release and, if sign is set, signs it; it runs in the repo root.
func build(version, key, out string, sign bool) (string, []byte, error) {
	if !reVersion.MatchString(version) {
		return "", nil, fmt.Errorf("VERSION=%q: need [0-9A-Za-z][0-9A-Za-z._~-]*, at most 64 chars (it names the release dir on the box)", version)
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
	tmp, err := os.MkdirTemp("", "agentbox-release-")
	if err != nil {
		return "", nil, err
	}
	defer os.RemoveAll(tmp)
	for _, arch := range []string{"arm64", "amd64"} {
		bin := filepath.Join(tmp, arch)
		cmd := exec.Command("go", "build", "-trimpath", "-ldflags", "-s -w -X main.version="+version, "-o", bin, "./cmd/agentbox")
		// The caller's Go settings must not reach the binaries. GOENV=off drops `go env -w` ones, which an empty GOFLAGS=
		// would not override; v1 and v8.0 run on pre-AVX2 PCs and ARMv8.0 boards. GOTOOLCHAIN stays the caller's: it picks
		// the Go version.
		cmd.Env = append(os.Environ(), "CGO_ENABLED=0", "GOOS=linux", "GOARCH="+arch, "GOENV=off", "GOWORK=off", "GOFLAGS=",
			"GOEXPERIMENT=", "GOFIPS140=off", "GOAMD64=v1", "GOARM64=v8.0")
		cmd.Stdout, cmd.Stderr = os.Stderr, os.Stderr
		if err := cmd.Run(); err != nil {
			return "", nil, fmt.Errorf("go build linux/%s: %w", arch, err)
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
	if err := os.Remove(tgz + ".minisig"); err != nil && !errors.Is(err, os.ErrNotExist) {
		return "", nil, err // an old signature must never sit next to a new tarball
	}
	f, err := os.CreateTemp(out, ".agentbox-release-*")
	if err != nil {
		return "", nil, err
	}
	defer os.Remove(f.Name()) // no-op once renamed
	h := sha256.New()
	zw, _ := gzip.NewWriterLevel(io.MultiWriter(f, h), gzip.BestCompression) // zero header: no name, no mtime
	tw := tar.NewWriter(zw)
	mtime := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC) // fixed, so the same commit gives the same tarball
	for _, fl := range files {
		b, err := os.ReadFile(fl.src)
		if err != nil {
			f.Close()
			return "", nil, err
		}
		hdr := &tar.Header{Typeflag: tar.TypeReg, Name: fl.name, Mode: fl.mode, Size: int64(len(b)), ModTime: mtime, Uname: "root", Gname: "root"}
		if err := tw.WriteHeader(hdr); err != nil {
			f.Close()
			return "", nil, err
		}
		if _, err := tw.Write(b); err != nil {
			f.Close()
			return "", nil, err
		}
	}
	err = errors.Join(tw.Close(), zw.Close(), f.Chmod(0o644), f.Close()) // in this order: tar flushes into gzip, gzip into f
	var fi os.FileInfo
	if err == nil {
		fi, err = os.Stat(f.Name())
	}
	if err == nil && fi.Size() > maxTarball {
		err = fmt.Errorf("%s would be %d bytes, over the %d that firstboot's curl --max-filesize (internal/seed/user-data.tmpl) accepts", tgz, fi.Size(), maxTarball)
	}
	if err == nil {
		err = os.Rename(f.Name(), tgz)
	}
	if err != nil || !sign {
		return tgz, h.Sum(nil), err
	}
	// The trusted comment is signed, and a fixed one keeps the signature reproducible (Ed25519 is deterministic).
	cmd := exec.Command(minisign, "-S", "-s", key, "-m", tgz, "-t", "agentbox "+version)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stderr, os.Stderr // a password-protected key prompts here
	if err := cmd.Run(); err != nil {
		return "", nil, fmt.Errorf("minisign: %w", err)
	}
	return tgz, h.Sum(nil), nil
}

// file is one tarball entry: its name, the file it is read from and its mode.
type file struct {
	name, src string
	mode      int64
}

// inputs lists the repo files that the release packs as they are: install.sh, the local repos' pre-receive hook
// (agentbox-git points core.hooksPath at its dir in the release, §6.3), and every file in systemd/, sysusers.d/ and
// tmpfiles.d/. It takes them from git and refuses anything git status shows there, so a release holds only committed
// files: no untracked, ignored or changed one. It also refuses a symlink or any other input that is not a regular file.
func inputs() ([]file, error) {
	paths := []string{"install/install.sh", "git-hooks/pre-receive", "systemd", "sysusers.d", "tmpfiles.d"}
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
		case "git-hooks/pre-receive":
			f.mode = 0o755
		}
		files = append(files, f)
	}
	return files, nil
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
