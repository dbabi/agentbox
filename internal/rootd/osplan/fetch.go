package osplan

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"agentbox/internal/fw"
	"agentbox/internal/rootd/fetchunit"
	"agentbox/internal/rootd/quota"
	"agentbox/internal/seccomp"
)

// The fetch modes of osbuild-fetch@ (§2, #739): lists runs apt-get update; upgrade and full apt-get -s of an os.update's
// two requests (#744), and plan apt-get -s and --print-uris of an exact list, all three with no network; debs apt-get
// --download-only. Only these units run apt for a plan, and rootd reads what each wrote.
const (
	ModeLists   = "lists"
	ModeUpgrade = "upgrade"
	ModeFull    = "full"
	ModePlan    = "plan"
	ModeDebs    = "debs"
)

// offline reports whether apt only computes in mode, so that its unit has no network.
func offline(mode string) bool { return mode == ModeUpgrade || mode == ModeFull || mode == ModePlan }

// A unit's fixed paths, in its own /tmp (PrivateTmp): its one writable dir, and the agentbox binary it runs.
const (
	UnitWork = "/tmp/w"
	unitExe  = "/tmp/agentbox"
)

// Its files: apt's simulation, which the offline modes write, and its URIs, which plan mode adds.
const (
	SimFile  = "sim.txt"
	URIsFile = "uris.txt"
)

// Timeouts are each mode's RuntimeMaxSec. A plan answers an agent's op within its 60 s (ops.OpWait), twice over when
// an unsigned kernel needs its signed image added (Unsigned). No agent waits for an upgrade or a full one.
var Timeouts = map[string]time.Duration{ModeLists: 10 * time.Minute, ModeUpgrade: 2 * time.Minute, ModeFull: 2 * time.Minute,
	ModePlan: 25 * time.Second, ModeDebs: 30 * time.Minute}

// Unit is one osbuild-fetch@<ID> run: its mode, the host dirs it binds (its writable work dir at /tmp/w, the apt
// config dir it reads as /etc/apt and, in every mode but lists, the checked lists at /tmp/w/state/lists, both read-only
// and outside the work dir), the agentbox binary, the box's architecture, and apt's words.
type Unit struct {
	Mode, ID         string
	Work, Etc, Lists string
	Exe, Arch        string
	Words            []string
	Reinstall        bool
}

var (
	reUnitID   = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)
	reHostPath = regexp.MustCompile(`^(/[A-Za-z0-9._+~-]+)+$`) // a release dir may hold a '~' (install.sh's versions)
	// reWord is one of apt's words: name, name=version or name- (Words)
	reWord = regexp.MustCompile(`^[a-z0-9][a-z0-9+.-]{1,62}(=[A-Za-z0-9.+~:-]{1,255})?$`)
)

// etcFiles are the host's files that a unit in mode has in its /etc: the ones apt, its methods, gpgv, libc and this binary
// read there in traced runs over HTTP and HTTPS, IPv4 and IPv6 (#877), each world-readable. A plan reads neither group nor
// nsswitch.conf, but has no network to send them over. libc reads /etc/localtime too, but apt works in UTC, and the zone
// tells a mirror where the box is.
func etcFiles(mode string) []string {
	f := []string{"passwd", "group", "nsswitch.conf", "ld.so.cache"}
	if mode != ModeLists {
		f = append(f, "machine-id") // apt takes a phased update by it: a plan, its download and its build must take the same
	}
	if !offline(mode) { // names, addresses, ports and TLS
		f = append(f, "hosts", "host.conf", "resolv.conf", "gai.conf", "services", "ssl/openssl.cnf", "ssl/certs/ca-certificates.crt")
	}
	return f
}

// Props are a unit's properties in mode (#739). apt runs as root there, and a bug in it could hand that root to a mirror,
// so the unit gets:
//   - an empty, read-only root, with only /usr, less /usr/local, the root's links into it and etcFiles bound in, read-only
//     (#877). So it sees what packages install in /usr and those files, but no password hash (dracut copies root's into each
//     initrd too), sshd host key, agentbox or tailscaled state or snapshot of it, broker's credential (systemd decrypts
//     those into /run/credentials), app data, socket, admin's terminal or /sys: root there could read each and send it to a
//     public address. No ProtectSystem=strict: it is a mount on / too, and systemd keeps only the stricter of two on one
//     path;
//   - the release's APT_CONFIG, with its config dir bound at /etc/apt, never the host's;
//   - its own processes only (PrivatePIDs): with CAP_SETUID, root could read and write every file of the host through the
//     /proc/<pid>/root of a process outside;
//   - no unix socket at all, as sockets such as tailscaled's take uid 0. RestrictAddressFamilies filters socket(2) only,
//     and not on 32-bit x86, so io_uring, which makes sockets too (@aio), and other ABIs are refused (systemd.exec(5));
//   - no kernel keyring: root's holds the disk's passphrase for 2.5 min after an unlock (systemd's ask-password cache);
//   - only the capabilities apt needs to drop to _apt;
//   - no btrfs ioctl: Run installs the services' filter with seccomp(2), which @system-service leaves out;
//   - no network (the offline modes), or no private address but resolved's stub (lists, debs): the firewall lets uid 0 open
//     approvald's and each app's loopback port (Appendix B), and a mirror's redirect must not reach them.
func Props(mode string) []string {
	p := []string{"PrivateTmp=disconnected", "PrivatePIDs=yes", "ProtectHome=yes", "PrivateDevices=yes", "NoNewPrivileges=yes",
		"ProtectKernelTunables=yes", "ProtectKernelModules=yes", "ProtectKernelLogs=yes", "ProtectControlGroups=yes",
		"RestrictSUIDSGID=yes", "RestrictNamespaces=yes", "RestrictRealtime=yes", "LockPersonality=yes",
		"SystemCallFilter=@system-service", "SystemCallFilter=~@aio @keyring", "SystemCallFilter=seccomp", "SystemCallArchitectures=native",
		"CapabilityBoundingSet=CAP_CHOWN CAP_DAC_OVERRIDE CAP_FOWNER CAP_KILL CAP_SETGID CAP_SETUID",
		// systemd would add a writable /run and the host's /sys to that root (ProtectKernelTunables= implies MountAPIVFS=),
		// and PrivateDevices= binds four of the host's own dirs into its /dev, the terminals among them
		"TemporaryFileSystem=/:ro /run:ro", "BindReadOnlyPaths=/usr /bin /lib -/lib64 /sbin -/etc/" + strings.Join(etcFiles(mode), " -/etc/"),
		"InaccessiblePaths=-/sys -/usr/local -/dev/hugepages -/dev/mqueue -/dev/pts -/dev/shm",
		"Environment=APT_CONFIG=/etc/apt/apt.conf LC_ALL=C DEBIAN_FRONTEND=noninteractive", "MemoryMax=2G",
		"RuntimeMaxSec=" + strconv.Itoa(int(Timeouts[mode].Seconds()))}
	if offline(mode) {
		// an empty allow-list: over D-Bus it denies every family (systemd 259's PID 1 takes "none" as a family name
		// there, and refuses the unit)
		return append(p, "PrivateNetwork=yes", "RestrictAddressFamilies=")
	}
	return append(p, "IPAddressDeny="+strings.Join(append(append([]string{}, fw.Private4...), fw.Private6...), " "),
		"IPAddressAllow=127.0.0.53", "RestrictAddressFamilies=AF_INET AF_INET6 AF_NETLINK")
}

// Argv is the unit's one systemd-run: no --pipe, so apt's output goes only to the unit's journal.
func (u Unit) Argv() ([]string, error) {
	if Timeouts[u.Mode] == 0 || !reUnitID.MatchString(u.ID) || !reArch.MatchString(u.Arch) {
		return nil, fmt.Errorf("osbuild-fetch: bad unit %q %q %q", u.Mode, u.ID, u.Arch)
	}
	if (u.Mode == ModeLists) != (u.Lists == "") { // lists mode writes the lists; every other reads checked ones
		return nil, fmt.Errorf("osbuild-fetch %s: lists %q", u.Mode, u.Lists)
	}
	for _, p := range []string{u.Work, u.Etc, u.Exe, u.Lists} {
		if p != "" && !reHostPath.MatchString(p) {
			return nil, fmt.Errorf("osbuild-fetch: bad path %q", p)
		}
	}
	// the unit writes only its work dir: the apt config, lists and binary it reads lie outside it, or root in the unit
	// could change what a later unit, rootd or the build reads as checked
	for _, p := range []string{u.Etc, u.Lists, u.Exe} {
		if p != "" && (within(p, u.Work) || within(u.Work, p)) {
			return nil, fmt.Errorf("osbuild-fetch: %s and the work dir %s overlap", p, u.Work)
		}
	}
	if err := checkWords(u.Mode, u.Words); err != nil {
		return nil, err
	}
	binds := []string{"BindPaths=" + u.Work + ":" + UnitWork, "BindReadOnlyPaths=" + u.Etc + ":/etc/apt", "BindReadOnlyPaths=" + u.Exe + ":" + unitExe}
	if u.Lists != "" {
		binds = append(binds, "BindReadOnlyPaths="+u.Lists+":"+UnitWork+"/state/lists")
	}
	props := append(Props(u.Mode), binds...)
	if strings.HasPrefix(u.ID, "task-") { // the task image's (build.Context.ID), which writes inside 2/0; an OS plan's doesn't
		props = append(props, quota.FenceAssert)
	}
	a := []string{"systemd-run", "--unit=osbuild-fetch@" + u.ID + ".service", "--quiet", "--wait", "--collect", "--service-type=exec"}
	for _, p := range props {
		a = append(a, "-p", p)
	}
	// systemd-run checks that the command exists where it runs, and /tmp/agentbox is only the unit's: env, which both
	// have, starts the bound binary
	a = append(a, "/usr/bin/env", unitExe, "osbuild", "fetch", u.Mode, "--arch", u.Arch)
	if u.Reinstall {
		a = append(a, "--reinstall")
	}
	return append(append(a, "--"), u.Words...), nil
}

// within reports whether path p is dir or under it.
func within(p, dir string) bool { return p == dir || strings.HasPrefix(p, dir+"/") }

// checkWords: plan and debs take 1 to 1088 of apt's words (a request's 64 plus the signed images Unsigned adds, or a
// closure's 1024 entries), and the other modes none.
func checkWords(mode string, words []string) error {
	if (mode == ModePlan || mode == ModeDebs) != (len(words) > 0) || len(words) > 1088 {
		return fmt.Errorf("osbuild-fetch %s: %d words", mode, len(words))
	}
	for _, w := range words {
		if !reWord.MatchString(w) {
			return fmt.Errorf("osbuild-fetch: %q is not name, name=version or name-", w)
		}
	}
	return nil
}

// RunUnit runs u and waits for it. Its error names the apt-get call that failed (Run). apt's own words stay in the journal.
func RunUnit(u Unit) error {
	argv, err := u.Argv()
	if err != nil {
		return err
	}
	return fetchunit.Run(context.Background(), Timeouts[u.Mode], argv, u.Work)
}

// AptArgv is the apt-get calls of mode in a unit, in order, against its work dir: its own state, cache, archive dir and
// log, the base's dpkg status there, and the box's architecture alone. Each call's stdout goes to the file Run names.
func AptArgv(mode, arch string, words []string, reinstall bool) [][]string {
	w := UnitWork
	o := []string{"apt-get", "-o", "Dir::State=" + w + "/state", "-o", "Dir::State::status=" + w + "/state/status",
		"-o", "Dir::Cache=" + w + "/cache", "-o", "Dir::Cache::Archives=" + w + "/debs/", "-o", "Dir::Log=" + w + "/log",
		"-o", "APT::Architecture=" + arch, "-o", "APT::Architectures=" + arch}
	inst := func(flags ...string) []string {
		a := append(append(append([]string{}, o...), flags...), "install")
		if reinstall {
			a = append(a, "--reinstall")
		}
		return append(append(a, "--"), words...)
	}
	switch mode {
	case ModeLists:
		return [][]string{append(append([]string{}, o...), "-q", "update")}
	case ModeUpgrade: // new packages where an upgrade needs one, and no removal
		return [][]string{append(append([]string{}, o...), "-s", "--with-new-pkgs", "upgrade")}
	case ModeFull:
		return [][]string{append(append([]string{}, o...), "-s", "dist-upgrade")}
	case ModePlan:
		return [][]string{inst("-s"), inst("-qq", "--print-uris")}
	case ModeDebs:
		return [][]string{inst("-q", "-y", "--download-only")}
	}
	return nil
}

// Run is `agentbox osbuild fetch MODE` in its unit: it makes the work dir's partial dirs _apt's, so each download runs
// as _apt, and runs mode's apt-get calls; an offline mode's stdout goes to sim.txt and plan's second one's to uris.txt,
// every other output to the journal. First it takes the services' filter (§2 Common hardening), which apt, its methods
// and gpgv inherit: root there could make a subvolume in the work dir and set it read-only, and rootd can't delete the
// files of such a one (#903).
func Run(mode, arch string, words []string, reinstall bool) error {
	return fetchunit.End(UnitWork, "", run(mode, arch, words, reinstall))
}

func run(mode, arch string, words []string, reinstall bool) error {
	if _, _, err := seccomp.InstallService(); err != nil {
		return err
	}
	if Timeouts[mode] == 0 || !reArch.MatchString(arch) {
		return fmt.Errorf("osbuild fetch: bad mode %q or architecture %q", mode, arch)
	}
	if err := checkWords(mode, words); err != nil {
		return err
	}
	u, err := user.Lookup("_apt")
	if err != nil {
		return err
	}
	uid, _ := strconv.Atoi(u.Uid)
	gid, _ := strconv.Atoi(u.Gid)
	w := UnitWork
	for _, d := range []string{"state", "cache", "debs", "log"} {
		if err := os.MkdirAll(filepath.Join(w, d), 0o755); err != nil {
			return err
		}
	}
	partial := []string{filepath.Join(w, "debs/partial")}
	if mode == ModeLists {
		partial = append(partial, filepath.Join(w, "state/lists/partial"))
	}
	for _, d := range partial {
		if err := os.MkdirAll(d, 0o700); err != nil {
			return err
		}
		if err := os.Chown(d, uid, gid); err != nil {
			return err
		}
	}
	outs := map[int]string{}
	if offline(mode) {
		outs = map[int]string{0: SimFile, 1: URIsFile}
	}
	ctx, cancel := context.WithTimeout(context.Background(), Timeouts[mode]-fetchunit.Grace)
	defer cancel()
	for i, a := range AptArgv(mode, arch, words, reinstall) {
		c := exec.CommandContext(ctx, a[0], a[1:]...)
		c.Stderr = os.Stderr
		var f *os.File
		if name, ok := outs[i]; ok {
			if f, err = os.Create(filepath.Join(w, name)); err != nil {
				return err
			}
			c.Stdout = f
		} else {
			c.Stdout = os.Stderr
		}
		err := c.Run()
		if err != nil && ctx.Err() != nil { // it was killed for the time it took, and its own error doesn't say so
			err = ctx.Err()
		}
		if f != nil {
			err = errors.Join(err, f.Close())
		}
		if err != nil {
			return fmt.Errorf("%s mode, apt-get call %d: %v", mode, i+1, err)
		}
	}
	return nil
}

// ReadOut reads a unit's output file name from its work dir, at most max bytes. It must be a regular file: root in
// the unit could have made a symlink to a host file the unit can't see.
func ReadOut(work, name string, max int64) ([]byte, error) {
	if fi, err := os.Lstat(filepath.Join(work, name)); err != nil || !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("%s is not a file the unit wrote (%v)", name, err)
	}
	f, err := os.Open(filepath.Join(work, name))
	if err != nil {
		return nil, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, max+1))
	if err == nil && int64(len(b)) > max {
		err = fmt.Errorf("%s is over %d bytes", name, max)
	}
	return b, err
}
