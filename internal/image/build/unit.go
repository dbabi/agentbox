package build

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"agentbox/internal/image"
	"agentbox/internal/image/pull"
	"agentbox/internal/llm/fetch"
	"agentbox/internal/rootd/fetchunit"
	"agentbox/internal/rootd/quota"
	"agentbox/internal/seccomp"
)

// A unit's fixed paths, in its own /tmp (PrivateTmp). Only unitWork is writable.
const (
	unitExe     = "/tmp/agentbox"
	unitWork    = "/tmp/w"
	unitRelease = "/tmp/release"
	unitInputs  = "/tmp/in"
	unitBase    = "/tmp/base.tar"
	unitSeccomp = "/tmp/seccomp.json"
	unitDebs    = "/tmp/debs"    // a workbench's, in place of the release
	unitContext = "/tmp/context" // the archives' unit: the release's image/task
)

// The names in the build unit's work dir and in its inputs dir.
const (
	outFile     = "image.tar" // the built image's OCI archive
	debsDir     = "debs"
	archivesDir = "archives"
	debsFile    = "debs.json" // each .deb's SHA-256 by its name, once rootd has checked it
)

// UIDBase is the first of the 65536 host uids and gids the build's containers map to (§4.2): no account's, no
// subuid range's and not the OS build's (gens, 0x7F000000).
const UIDBase = 0x7E000000

const (
	buildTime    = time.Hour // RuntimeMaxSec of a build: about 2 min on a fast box
	archivesTime = time.Hour // and of the archives' fetch: 660 MB, and a retry keeps the ones that came
)

// Unit is one osbuild-image@<ID> run: the host paths it binds, and the box's architecture. All but Work are read-only
// there. Inputs holds debs/, debs.json and archives/, each file root's and checked by rootd.
type Unit struct {
	ID                             string
	Release, Inputs, Base, Seccomp string
	Work, Exe, Arch                string
	Config                         string // the base's config digest, sha256:<hex>
	// A workbench build (#758) has these in place of Release: the hash of the closure it adds, and that closure's .debs,
	// a tree in CAS. Its Inputs holds the closure (closureFile) and an empty debs/, where its container sees that tree.
	Closure, Debs string
}

var (
	reUnitID   = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)
	reHostPath = regexp.MustCompile(`^(/[A-Za-z0-9._+~-]+)+$`) // a release dir may hold a '~' (install.sh's versions)
	reConfig   = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
)

// Props are the build unit's properties (#757). podman runs as root there, and the .debs' maintainer scripts as root of
// a user namespace that maps no real user (UIDBase), so the unit gets:
//   - no network at all;
//   - an empty, read-only root, with only /usr, less /usr/local, the root's links into it and podman's signature policy
//     bound in, read-only, as osbuild-fetch@ has (#877): podman needs no other file of /etc. So a bug in podman that copies
//     a host file into the image, which every agent reads, or shows a RUN step one, has no password hash, key, credential
//     or state to give, nor a snapshot of one. No ProtectSystem=strict: it is a mount on / too, and systemd keeps only the
//     stricter of two on one path;
//   - no socket of the host: an empty /run. A /dev/shm of its own, as podman's lock file lies there;
//   - its own processes only (PrivatePIDs), and no terminal: PrivateDevices= binds the host's /dev/pts into its /dev;
//   - only the capabilities podman's overlay mounts, user namespaces and layer unpacking take, and no kernel module,
//     clock, raw I/O, reboot, swap or debug call. Run takes btrfs's ioctls away too;
//   - no io_uring (@aio), which makes sockets that RestrictAddressFamilies=, a filter of socket(2) only, never sees (#876).
//     It answers ENOSYS, as the task seccomp profile has it do, so a program in a RUN step falls back;
//   - a cgroup tree of its own (Delegate), so the unit's stop and the quota fence's freeze reach every RUN step. While the
//     fence is up no build starts: it writes inside 2/0 (quota.FenceAssert).
//
// ProtectKernelTunables, ProtectKernelLogs and ProtectControlGroups stay off: each mounts over a part of /proc or /sys,
// and the kernel then refuses a RUN step's own /proc in its user namespace. PrivateNetwork alone replaces /sys.
func Props() []string {
	return []string{"PrivateNetwork=yes", "PrivateTmp=disconnected", "PrivatePIDs=yes", "PrivateIPC=yes", "ProtectHome=yes",
		"PrivateDevices=yes", "ProtectKernelModules=yes", "ProtectClock=yes", "NoNewPrivileges=yes", "RestrictRealtime=yes", "LockPersonality=yes",
		"SystemCallFilter=~@clock @cpu-emulation @debug @module @obsolete @raw-io @reboot @swap", "SystemCallFilter=~@aio:ENOSYS",
		"SystemCallArchitectures=native", "RestrictAddressFamilies=AF_UNIX AF_NETLINK AF_INET AF_INET6",
		"CapabilityBoundingSet=CAP_CHOWN CAP_DAC_OVERRIDE CAP_FOWNER CAP_FSETID CAP_KILL CAP_NET_ADMIN CAP_SETFCAP CAP_SETGID CAP_SETPCAP CAP_SETUID CAP_SYS_ADMIN CAP_SYS_CHROOT",
		"TemporaryFileSystem=/:ro /run /dev/shm:mode=1777", "BindReadOnlyPaths=/usr /bin /lib -/lib64 /sbin /etc/containers/policy.json",
		"InaccessiblePaths=-/usr/local -/dev/hugepages -/dev/mqueue -/dev/pts", "UMask=0022",
		"Environment=HOME=" + unitWork + " TMPDIR=" + unitWork + "/tmp LC_ALL=C.UTF-8",
		// podman gives each RUN step these two limits, and raising one would take CAP_SYS_RESOURCE
		"LimitNOFILE=1048576", "LimitNPROC=1048576",
		"Delegate=yes", "DelegateSubgroup=podman", "MemoryMax=3G", "TasksMax=4096", "CPUWeight=20", "IOWeight=20",
		"RuntimeMaxSec=" + strconv.Itoa(int(buildTime.Seconds())), quota.FenceAssert}
}

// Argv is the build unit's one systemd-run, its output to the unit's journal.
func (u Unit) Argv() ([]string, error) {
	if !reConfig.MatchString(u.Config) {
		return nil, fmt.Errorf("osbuild-image: bad base config %.80q", u.Config)
	}
	from, cmd := [2]string{u.Release, unitRelease}, []string{"osbuild", "image", "build-task", "--arch", u.Arch}
	if u.Closure != "" {
		if !reSum.MatchString(u.Closure) || u.Release != "" {
			return nil, fmt.Errorf("osbuild-image: bad closure %.80q", u.Closure)
		}
		from, cmd = [2]string{u.Debs, unitDebs}, []string{"osbuild", "image", "build-workbench", "--closure", u.Closure}
	}
	a, err := argv("osbuild-image", u.ID, u.Arch, u.Work, Props(), [][2]string{{u.Exe, unitExe}, from,
		{u.Inputs, unitInputs}, {u.Base, unitBase}, {u.Seccomp, unitSeccomp}})
	if err != nil {
		return nil, err
	}
	return append(append(a, cmd...), "--base", u.Config), nil
}

// argv is the systemd-run of a unit of template, up to its command: props, its work dir and its read-only binds.
func argv(template, id, arch, work string, props []string, ro [][2]string) ([]string, error) {
	if !reUnitID.MatchString(id) || misePlatform[arch] == "" {
		return nil, fmt.Errorf("%s: bad unit %q %q", template, id, arch)
	}
	if !reHostPath.MatchString(work) {
		return nil, fmt.Errorf("%s: bad path %q", template, work)
	}
	props = append(slices.Clone(props), "BindPaths="+work+":"+unitWork)
	for _, b := range ro {
		if !reHostPath.MatchString(b[0]) || b[0] == work || strings.HasPrefix(b[0], work+"/") || strings.HasPrefix(work, b[0]+"/") {
			return nil, fmt.Errorf("%s: bad path %q, or one that overlaps the work dir %s", template, b[0], work)
		}
		props = append(props, "BindReadOnlyPaths="+b[0]+":"+b[1])
	}
	a := []string{"systemd-run", "--unit=" + template + "@" + id + ".service", "--quiet", "--wait", "--collect", "--service-type=exec"}
	for _, p := range props {
		a = append(a, "-p", p)
	}
	// systemd-run checks that the command exists where it runs, and /tmp/agentbox is only the unit's: env, which both
	// have, starts the bound binary
	return append(a, "/usr/bin/env", unitExe), nil
}

// building has one osbuild-image@ build run at a time, of whatever image (§4.2).
var building sync.Mutex

// RunUnit runs u, once no other build runs, and waits for it. Its error holds systemd-run's own words, never the
// build's, which stay in the journal.
func RunUnit(ctx context.Context, u Unit) error {
	a, err := u.Argv()
	if err != nil {
		return err
	}
	building.Lock()
	defer building.Unlock()
	return runUnit(ctx, buildTime, a)
}

func runUnit(ctx context.Context, max time.Duration, argv []string) error {
	ctx, cancel := context.WithTimeout(ctx, max+30*time.Second)
	defer cancel()
	c := exec.CommandContext(ctx, argv[0], argv[1:]...)
	var out bytes.Buffer
	c.Stdout, c.Stderr = &out, &out // --quiet: a line or two of systemd-run's
	if err := c.Run(); err != nil {
		return fmt.Errorf("%s: %v: %.1000q", strings.TrimPrefix(argv[1], "--unit="), err, bytes.TrimSpace(out.Bytes()))
	}
	return nil
}

// ArchivesUnit is one osbuild-pull@<ID> run for the image's pinned archives: the pull's own user and properties
// (pull.Props), with the release's image/task to read the pins from and Work to write.
type ArchivesUnit struct{ ID, Release, Work, Exe, Arch string }

// Argv is the unit's one systemd-run.
func (u ArchivesUnit) Argv() ([]string, error) {
	// the last RuntimeMaxSec= counts
	a, err := argv("osbuild-pull", u.ID, u.Arch, u.Work, append(pull.Props(""), "RuntimeMaxSec="+strconv.Itoa(int(archivesTime.Seconds()))),
		[][2]string{{u.Exe, unitExe}, {filepath.Join(u.Release, Dir), unitContext}})
	if err != nil {
		return nil, err
	}
	return append(a, "osbuild", "pull", "--arch", u.Arch, "--archives"), nil
}

// RunArchivesUnit runs u and waits for it, as a base's pull (pull.RunUnit).
func RunArchivesUnit(ctx context.Context, u ArchivesUnit) error {
	a, err := u.Argv()
	if err != nil {
		return err
	}
	return fetchunit.Run(ctx, archivesTime, a, u.Work)
}

// FetchArchives is `agentbox osbuild pull --archives` in its unit.
func FetchArchives(arch string) error { return fetchunit.End(unitWork, "", fetchArchives(arch)) }

// fetchArchives puts each pinned archive for arch into the work dir, over HTTPS and from public addresses only
// (fetch.File), which keeps one whose bytes are the pin's. rootd checks each again. First it takes the services' filter,
// as a base's pull does (pull.Run).
func fetchArchives(arch string) error {
	if _, _, err := seccomp.InstallService(); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), archivesTime-fetchunit.Grace)
	defer cancel()
	c := &Context{Files: map[string][]byte{}}
	for _, n := range []string{miseLock, archivesFile} {
		b, err := readFile(filepath.Join(unitContext, n), maxFile)
		if err != nil {
			return err
		}
		c.Files[n] = b
	}
	as, err := c.Archives(arch)
	if err != nil {
		return err
	}
	cl := fetch.Client(nil, "")
	for _, a := range as {
		if err := fetch.File(ctx, cl, a.URL, filepath.Join(unitWork, a.Name), -1, a.SHA256); err != nil {
			return err
		}
	}
	return nil
}

// Run is `agentbox osbuild image build-task` in its unit: the task image from the bound inputs into /tmp/w/image.tar.
// First it takes the services' filter (§2 Common hardening), which podman, crun and each RUN step inherit: with
// CAP_SYS_ADMIN, btrfs's own ioctls would read small files of any subvolume, whatever the unit's view, and delete one.
func Run(arch, cfg string) error {
	if _, _, err := seccomp.InstallService(); err != nil {
		return err
	}
	return build(paths{release: unitRelease, inputs: unitInputs, base: unitBase, seccomp: unitSeccomp, work: unitWork}, arch, cfg, podman)
}

type paths struct{ release, inputs, base, seccomp, work, debs, exe string }

// podman is the unit's: its store in the work dir, so under data/images and inside 2/0, with overlay, as btrfs's own
// driver would make a subvolume a layer, outside 2/0. A RUN step's cgroup is build/ in the unit's (Props): --cgroup-parent
// names the very cgroup podman puts it in, whose every process crun kills when the step ends, so not one podman is in.
func podman(args ...string) error {
	own, err := os.ReadFile("/proc/self/cgroup")
	if err != nil {
		return err
	}
	unit := strings.TrimSuffix(strings.TrimSpace(strings.TrimPrefix(string(own), "0::")), "/podman")
	a := []string{"--root", unitWork + "/store", "--runroot", "/run/podman", "--storage-driver", "overlay", "--cgroup-manager", "cgroupfs", "--events-backend", "none"}
	if args[0] == "build" {
		args = append([]string{"build", "--cgroup-parent", unit + "/build"}, args[1:]...)
	}
	c := exec.Command("/usr/bin/podman", append(a, args...)...)
	c.Stdout, c.Stderr = os.Stderr, os.Stderr
	if err := c.Run(); err != nil {
		return fmt.Errorf("podman %s: %v", args[0], err)
	}
	return nil
}

// build checks every input again, where nothing can change it: the context against the release's SHA256SUMS, each
// archive against its pin, each .deb against the sums rootd kept, and the base. Then it makes the image.
func build(p paths, arch, cfg string, podman func(args ...string) error) error {
	c, err := ReadContext(p.release)
	if err != nil {
		return err
	}
	as, err := c.Archives(arch)
	if err != nil {
		return err
	}
	want := map[string]string{}
	for _, a := range as {
		want[a.Name] = a.SHA256
	}
	if err := checkDir(filepath.Join(p.inputs, archivesDir), want); err != nil {
		return err
	}
	debs, err := readDebs(p.inputs)
	if err != nil {
		return err
	}
	if err := checkDir(filepath.Join(p.inputs, debsDir), debs); err != nil {
		return err
	}
	return p.make(c.Files, cfg, podman)
}

// make checks the base (image.Load) and builds the Containerfile of files, its context, with no network, no pull and no
// cache, FROM the base's config digest. A RUN step sees the inputs at /in, and binds, each host:container, read-only too.
// It saves the image as an OCI archive of one layer (--squash-all): podman 5.7 writes that one through the id map, but a
// new layer of its own with the host's ids, from UIDBase on, which no agent's podman can unpack.
func (p paths) make(files map[string][]byte, cfg string, podman func(args ...string) error, binds ...string) error {
	ctx := filepath.Join(p.work, "context")
	for _, d := range []string{ctx, filepath.Join(p.work, "tmp")} { // tmp is podman's TMPDIR (Props)
		if err := os.Mkdir(d, 0o755); err != nil {
			return err
		}
	}
	for n, b := range files {
		if err := os.WriteFile(filepath.Join(ctx, n), b, 0o644); err != nil {
			return err
		}
	}
	if err := image.Load(p.base, cfg, podman); err != nil {
		return fmt.Errorf("the base: %w", err)
	}
	ids, iid := fmt.Sprintf("0:%d:65536", UIDBase), filepath.Join(p.work, "iid")
	args := []string{"build", "--pull=never", "--network=none", "--no-cache", "--squash-all", "--format=oci", "--from=" + cfg,
		"--userns-uid-map=" + ids, "--userns-gid-map=" + ids, "--security-opt=seccomp=" + p.seccomp}
	for _, b := range append([]string{p.inputs + ":/in"}, binds...) {
		args = append(args, "-v", b+":ro")
	}
	if err := podman(append(args, "--iidfile", iid, "-f", filepath.Join(ctx, Containerfile), ctx)...); err != nil {
		return err
	}
	b, err := readFile(iid, 128)
	if err != nil {
		return err
	}
	id := strings.TrimSpace(string(b))
	if !reConfig.MatchString(id) {
		return fmt.Errorf("podman names the built image %.80q", id)
	}
	return podman("save", "--format=oci-archive", "-o", filepath.Join(p.work, outFile), id)
}

// readDebs reads inputs' debs.json.
func readDebs(inputs string) (want map[string]string, err error) {
	b, err := readFile(filepath.Join(inputs, debsFile), maxFile)
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal(b, &want); err != nil || len(want) == 0 {
		return nil, fmt.Errorf("%s: no .debs (%v)", debsFile, err)
	}
	return want, nil
}

// checkDir checks that dir holds exactly the files want names, each a regular file with its SHA-256: the Containerfile
// takes what is there by pattern. apt's empty partial dir may be there too.
func checkDir(dir string, want map[string]string) error {
	es, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	n := 0
	for _, e := range es {
		if e.Name() == "partial" && e.IsDir() {
			continue
		}
		sum, ok := want[e.Name()]
		if !ok {
			return fmt.Errorf("%s: %.255q is no input of the image", dir, e.Name())
		}
		if err := checkSum(filepath.Join(dir, e.Name()), sum); err != nil {
			return err
		}
		n++
	}
	if n != len(want) {
		return fmt.Errorf("%s holds %d of the image's %d inputs", dir, n, len(want))
	}
	return nil
}

// checkSum checks that p is a regular file with SHA-256 sum.
func checkSum(p, sum string) error {
	got, err := HashFile(p)
	if err == nil && got != sum {
		err = fmt.Errorf("%s has SHA-256 %s, its pin is %s", p, got, sum)
	}
	return err
}

// HashFile is the SHA-256 of regular file p, in hex.
func HashFile(p string) (string, error) {
	f, err := os.OpenFile(p, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return "", err
	}
	defer f.Close()
	if fi, err := f.Stat(); err != nil || !fi.Mode().IsRegular() {
		return "", errors.Join(err, fmt.Errorf("%s is not a regular file", p))
	}
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}
