package apprun

import (
	"encoding/base64"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"

	"agentbox/internal/ops"
	"agentbox/internal/rootd/accounts"
	"agentbox/internal/seccomp"
	"agentbox/internal/task"
	"agentbox/internal/taskenv"
)

const (
	// RunDir holds each app's run dir, RunDir/<M>: in/, the shim's socket dir, and egress/, agentbox-proxy's, for an app
	// whose manifest lists a host (§2.1). rootd makes them.
	RunDir = "/run/agentbox-apps"
	// ShimRoot is the shim container's root: root's, read-only, with only the mount points its mounts need.
	ShimRoot = accounts.Control + "/apps/shim-root"
	// TmpfsSize is the app container's /tmp, in its pod's memory.
	TmpfsSize = "512m"
	// PidsLimit is the app container's; the shim's is ShimPids.
	PidsLimit = 512
	ShimPids  = 64
)

// Spec is one app's pod from rootd's apps row, typed values only: the app (its M, name, uid and egress list), the
// checked image's config digest, the port it listens on in its pod, the image's command (Argv's form) and whether the
// row says running, the one case its pod is wanted at boot.
type Spec struct {
	App     accounts.App
	Image   string
	Port    int
	Argv    string
	Running bool
}

var reHex64 = regexp.MustCompile(`^[0-9a-f]{64}$`)

// check refuses a Spec with a value outside its kind, so no byte reaches a unit that the kinds don't allow.
func (s Spec) check() error {
	a := s.App
	if _, err := base64.StdEncoding.DecodeString(s.Argv); err != nil || s.Argv == "" || len(s.Argv) > 2*MaxArgv {
		return fmt.Errorf("apprun: %s's command is not Argv's form", a.User())
	}
	switch {
	case a.M < 1 || a.M > ops.MaxApp:
		return fmt.Errorf("apprun: app id %d", a.M)
	case !accounts.ValidApp(a.Name):
		return fmt.Errorf("apprun: app name %q", a.Name)
	case !reHex64.MatchString(s.Image):
		return fmt.Errorf("apprun: %s's image %q is not a config digest", a.User(), s.Image)
	case s.Port < 1024 || s.Port > 65535 || s.Port == 8080:
		return fmt.Errorf("apprun: %s's port %d", a.User(), s.Port)
	}
	return nil
}

// QuadletDir is where an app's Quadlet files go: its root-owned XDG config dir. Its user@ drop-in sets
// QUADLET_UNIT_DIRS to it alone, so no file the app's uid can write becomes one of its units.
func QuadletDir(a accounts.App) string { return a.XDG() + "/config/containers/systemd" }

// Unit names: Quadlet's services for an app's three files.
func PodUnit(a accounts.App) string  { return a.User() + "-pod.service" }
func AppUnit(a accounts.App) string  { return a.User() + "-app.service" }
func ShimUnit(a accounts.App) string { return a.User() + "-shim.service" }

// Units are the app's three services, the order rootd starts them in.
func Units(a accounts.App) []string { return []string{PodUnit(a), AppUnit(a), ShimUnit(a)} }

// InDir is the shim's socket dir on the host, RunDir/<M>/in, and EgressDir is agentbox-proxy's, RunDir/<M>/egress.
func InDir(a accounts.App) string     { return filepath.Join(RunDir, strconv.Itoa(a.M), "in") }
func EgressDir(a accounts.App) string { return filepath.Join(RunDir, strconv.Itoa(a.M), "egress") }

// LogPath is the app container's log, k8s-file records in the app's image store, in its owner's 1/N.
func LogPath(a accounts.App) string { return a.Images() + "/logs/app.log" }

// Files are the app's three Quadlet files by name: the pod, the app container and the shim container (§4.2).
//
//   - The pod has keep-id and no network, and shares IPC and UTS only: each container keeps its own network namespace.
//     Its infra container runs with the task seccomp profile, as every container does.
//   - The app container is the checked image by its config digest, never pulled, with its own Network=none: crun
//     mounts a sysfs of its own for a namespace the container owns, where one shared with the infra would show the
//     host's links. As uid 71000+M, with no capabilities, no new privileges, the task seccomp profile, a read-only
//     root, a /tmp tmpfs, 512 pids, no health check, its data store at /srv/<app> and its log in its image store. Its
//     entrypoint is the release binary's app-exec, which checks the boundary, then runs the image's own command.
//   - The shim container joins the app container's network namespace, as the same uid, with the same limits, on the
//     root-owned ShimRoot with the release binary, and binds in.sock in RunDir/<M>/in. Its /run, /tmp and /var/tmp
//     are podman's tmpfs, so the mount points podman adds there need no entry in ShimRoot.
//   - An app whose egress list isn't empty has its proxy env, a task's, and the shim that listens there relays to
//     egress.sock in RunDir/<M>/egress, mounted read-only (AppEgress). Any other app has neither.
//
// Both containers are Notify=true: their units start only once app-exec or app-shim passed the boundary check and
// sent READY. Every podman command of the app stages in its own store (TMPDIR), as its builds do.
func Files(s Spec) (map[string]string, error) {
	if err := s.check(); err != nil {
		return nil, err
	}
	a := s.App
	u, uid := a.User(), strconv.Itoa(a.UID())
	head, svc := header(a)
	limits := `User=` + uid + `
Group=` + uid + `
DropCapability=all
NoNewPrivileges=true
SeccompProfile=` + seccomp.Path + `
ReadOnly=true
HealthCmd=none
Notify=true
Volume=` + task.Binary + `:/agentbox:ro
Entrypoint=/agentbox
`
	var env, out, outExec, wait string
	if len(a.Egress) > 0 {
		for _, e := range []string{"HTTPS_PROXY=" + taskenv.ProxyURL, "https_proxy=" + taskenv.ProxyURL, "NO_PROXY=" + taskenv.NoProxy, "no_proxy=" + taskenv.NoProxy} {
			env += "Environment=" + e + "\n"
		}
		out = "Volume=" + EgressDir(a) + ":" + filepath.Dir(AppEgress.Sock) + ":ro,nosuid,nodev,noexec\n"
		outExec = " --egress-listen " + AppEgress.Listen + " --egress " + AppEgress.Sock
		wait = "--egress-listen " + AppEgress.Listen + " "
	}
	app := head + `[Unit]
Description=agentbox ` + u + `

[Container]
ContainerName=` + u + `-app
Pod=` + u + `.pod
Image=` + s.Image + `
Pull=never
Network=none
` + limits + `ReadOnlyTmpfs=false
Tmpfs=/tmp:rw,nosuid,nodev,size=` + TmpfsSize + `
PidsLimit=` + strconv.Itoa(PidsLimit) + `
Volume=` + a.Srv() + `:/srv/` + a.Name + `:rw,nosuid,nodev
` + env + `LogDriver=k8s-file
LogOpt=path=` + LogPath(a) + `
Exec=app-exec ` + wait + s.Argv + `
` + svc
	shim := head + `[Unit]
Description=agentbox ` + u + ` ingress shim

[Container]
ContainerName=` + u + `-shim
Pod=` + u + `.pod
Rootfs=` + ShimRoot + `
Network=` + u + `-app.container
` + limits + `PidsLimit=` + strconv.Itoa(ShimPids) + `
Volume=` + InDir(a) + `:/in:rw,nosuid,nodev,noexec
` + out + `LogDriver=journald
Exec=app-shim --port ` + strconv.Itoa(s.Port) + outExec + `
` + svc
	return map[string]string{u + ".pod": Pod(a, s.Running), u + "-app.container": app, u + "-shim.container": shim}, nil
}

// header is each file's comment, and the [Service] section each ends with: every podman command of the app stages in
// its own store (TMPDIR), as its builds do. The OOM score 0 is the least the app's user manager can give, so once the
// app's part of RAM is full the kernel ends a build of the app, which has 1000, before any process of its pod (#926).
func header(a accounts.App) (head, svc string) {
	return "# Written by agentbox rootd from " + a.User() + "'s row in rootd.db (ARCHITECTURE.md §4.2); rootd rewrites it.\n",
		"\n[Service]\nEnvironment=TMPDIR=" + a.Storage() + "\nOOMScoreAdjust=0\n"
}

// Pod is the app's pod file (Files), alone for a stop, which takes its [Install] away.
func Pod(a accounts.App, running bool) string {
	u := a.User()
	head, svc := header(a)
	pod := head + `[Unit]
Description=agentbox ` + u + ` pod

[Pod]
PodName=` + u + `
UserNS=keep-id
Network=none
PodmanArgs=--share=ipc,uts --security-opt=seccomp=` + seccomp.Path + ` --security-opt=no-new-privileges
` + svc
	if running {
		pod += "\n[Install]\nWantedBy=default.target\n"
	}
	return pod
}

// ShimRootEntries are ShimRoot's mount points, root's and empty: the dirs and files the shim container's mounts land
// on, which crun can't make in a root it doesn't own. Dirs end in "/". etc/mtab is there because podman links it to
// /proc/mounts at each start unless something is at the path, and fails the start when it can't.
var ShimRootEntries = []string{"agentbox", "dev/", "egress/", "etc/", "etc/group", "etc/hostname", "etc/hosts", "etc/mtab", "etc/passwd", "etc/resolv.conf",
	"in/", "proc/", "run/", "sys/", "tmp/", "var/", "var/tmp/"}

// EnsureShimRoot makes ShimRootEntries under root (ShimRoot on the box), root-owned when run as root: dirs 0755 and
// empty files 0644. An entry of the other type, a link included, is an error: only root writes under control/. root's
// parent is 0711, so the app uids that run shims can pass through it to root, and list nothing there.
func EnsureShimRoot(root string) error {
	if err := os.MkdirAll(filepath.Dir(root), 0o711); err != nil {
		return err
	}
	if err := os.Chmod(filepath.Dir(root), 0o711); err != nil {
		return err
	}
	if err := ensureEntry(root + "/"); err != nil {
		return err
	}
	for _, e := range ShimRootEntries {
		if err := ensureEntry(root + "/" + e); err != nil {
			return err
		}
	}
	return nil
}

// ensureEntry makes p, a dir if it ends in "/", else an empty file, unless it is there as one.
func ensureEntry(p string) error {
	dir := strings.HasSuffix(p, "/")
	p = strings.TrimSuffix(p, "/")
	fi, err := os.Lstat(p)
	switch {
	case err == nil && dir && fi.IsDir(), err == nil && !dir && fi.Mode().IsRegular():
		return nil
	case err == nil:
		return fmt.Errorf("apprun: %s is a %v, not the shim root's %s", p, fi.Mode().Type(), map[bool]string{true: "dir", false: "file"}[dir])
	case !errors.Is(err, fs.ErrNotExist):
		return err
	case dir:
		if err := os.Mkdir(p, 0o755); err != nil {
			return err
		}
		return os.Chmod(p, 0o755) // rootd's umask
	}
	f, err := os.OpenFile(p, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, 0o644)
	if err != nil {
		return err
	}
	if err := f.Chmod(0o644); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}
