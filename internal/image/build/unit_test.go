package build

import (
	"archive/tar"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"agentbox/internal/image"
	"agentbox/internal/image/pull"
)

const testID = "task-0123456789abcdef0123456789abcdef"

// The build unit has no network and, of the host, /usr, podman's policy and its inputs alone, so no socket, credential or
// agentbox state. It writes its work dir alone, and holds none of the capabilities a container escape would want most. A
// path or an id that could add a bind or an option is refused.
func TestUnitArgv(t *testing.T) {
	good := Unit{ID: testID, Release: "/opt/agentbox/releases/1.0~2", Inputs: "/var/lib/agentbox/data/images/task/" + testID + "/in", Base: "/var/lib/agentbox/data/images/bases/x.tar",
		Seccomp: "/var/lib/agentbox/control/seccomp-task.json", Work: "/var/lib/agentbox/data/images/task/" + testID + "/build", Exe: "/opt/agentbox/bin/agentbox", Arch: "arm64",
		Config: "sha256:" + strings.Repeat("a", 64)}
	a, err := good.Argv()
	if err != nil {
		t.Fatal(err)
	}
	if a[0] != "systemd-run" || a[1] != "--unit=osbuild-image@"+testID+".service" || !slices.Contains(a, "--wait") || !slices.Contains(a, "--collect") {
		t.Errorf("argv %q", a)
	}
	if tail := strings.Join(a[len(a)-9:], " "); tail != "/usr/bin/env /tmp/agentbox osbuild image build-task --arch arm64 --base "+good.Config {
		t.Errorf("the unit runs %q", tail)
	}
	var props []string
	for i, w := range a {
		if w == "-p" {
			props = append(props, a[i+1])
		}
	}
	for _, p := range []string{"PrivateNetwork=yes", "PrivateTmp=disconnected", "ProtectHome=yes", "PrivatePIDs=yes", "NoNewPrivileges=yes", "PrivateDevices=yes", "SystemCallArchitectures=native",
		"RestrictAddressFamilies=AF_UNIX AF_NETLINK AF_INET AF_INET6", "SystemCallFilter=~@aio:ENOSYS", // io_uring makes sockets too (#876)
		"TemporaryFileSystem=/:ro /run /dev/shm:mode=1777", "InaccessiblePaths=-/usr/local -/dev/hugepages -/dev/mqueue -/dev/pts",
		"Delegate=yes", "MemoryMax=3G", "RuntimeMaxSec=3600"} {
		if !slices.Contains(props, p) {
			t.Errorf("no property %s", p)
		}
	}
	// all it has of the host, whole: podman could copy a file more into the image, which every agent reads
	binds := slices.DeleteFunc(slices.Clone(props), func(p string) bool { return !strings.HasPrefix(p, "Bind") })
	if want := []string{"BindReadOnlyPaths=/usr /bin /lib -/lib64 /sbin /etc/containers/policy.json", "BindPaths=" + good.Work + ":/tmp/w",
		"BindReadOnlyPaths=" + good.Exe + ":/tmp/agentbox", "BindReadOnlyPaths=" + good.Release + ":/tmp/release", "BindReadOnlyPaths=" + good.Inputs + ":/tmp/in",
		"BindReadOnlyPaths=" + good.Base + ":/tmp/base.tar", "BindReadOnlyPaths=" + good.Seccomp + ":/tmp/seccomp.json"}; !slices.Equal(binds, want) {
		t.Errorf("binds %q, want %q", binds, want)
	}
	for _, p := range props {
		// systemd keeps the stricter of two mounts on one path, so ProtectSystem=strict would leave the host's root there
		for _, bad := range []string{"ProtectSystem=", "ReadWritePaths=", "IPAddressAllow=", "CAP_SYS_MODULE", "CAP_SYS_RAWIO", "CAP_SYS_PTRACE", "CAP_MKNOD", "CAP_NET_RAW",
			"CAP_BPF", "CAP_SYS_BOOT", "CAP_DAC_READ_SEARCH"} {
			if strings.Contains(p, bad) {
				t.Errorf("property %s", p)
			}
		}
	}
	for name, edit := range map[string]func(*Unit){
		"an id with a slash":       func(u *Unit) { u.ID = "../x" },
		"no id":                    func(u *Unit) { u.ID = "" },
		"an unknown architecture":  func(u *Unit) { u.Arch = "riscv64" },
		"a base by name":           func(u *Unit) { u.Config = "docker.io/library/ubuntu:26.04" },
		"a base that is an option": func(u *Unit) { u.Config = "--privileged" },
		"a path with a colon":      func(u *Unit) { u.Base = "/a:/b" },
		"a relative path":          func(u *Unit) { u.Seccomp = "x.json" },
		"a path with a space":      func(u *Unit) { u.Work = "/a b" },
		"no path":                  func(u *Unit) { u.Exe = "" },
		"inputs in the work dir":   func(u *Unit) { u.Inputs = u.Work + "/in" },
		"the work dir in a bind":   func(u *Unit) { u.Release = "/var/lib/agentbox" },
	} {
		u := good
		edit(&u)
		if a, err := u.Argv(); err == nil {
			t.Errorf("%s: %q", name, a)
		}
	}
	// a workbench's build (#758) has its closure's .debs in place of the release, and nothing else
	w := good
	w.Release, w.Debs, w.Closure = "", "/var/lib/agentbox/data/cas/debs/"+strings.Repeat("d", 64), strings.Repeat("c", 64)
	b, err := w.Argv()
	if err != nil {
		t.Fatal(err)
	}
	if tail := strings.Join(b[len(b)-9:], " "); tail != "/usr/bin/env /tmp/agentbox osbuild image build-workbench --closure "+w.Closure+" --base "+good.Config {
		t.Errorf("the workbench's unit runs %q", tail)
	}
	swapped := slices.Replace(slices.Clone(a[:len(a)-9]), slices.Index(a, "BindReadOnlyPaths="+good.Release+":/tmp/release"),
		slices.Index(a, "BindReadOnlyPaths="+good.Release+":/tmp/release")+1, "BindReadOnlyPaths="+w.Debs+":/tmp/debs")
	if !slices.Equal(b[:len(b)-9], swapped) {
		t.Errorf("the workbench's unit %q, want %q", b[:len(b)-9], swapped)
	}
	for name, edit := range map[string]func(*Unit){
		"a closure that is an option": func(u *Unit) { u.Closure = "--privileged" },
		"both kinds' inputs":          func(u *Unit) { u.Release = good.Release },
		"no .debs":                    func(u *Unit) { u.Debs = "" },
	} {
		u := w
		edit(&u)
		if a, err := u.Argv(); err == nil {
			t.Errorf("a workbench with %s: %q", name, a)
		}
	}
	// the archives come through the image pull's own unit: its user, and its deny list of private addresses
	a, err = ArchivesUnit{ID: testID, Release: good.Release, Work: good.Work, Exe: good.Exe, Arch: "amd64"}.Argv()
	if err != nil {
		t.Fatal(err)
	}
	if s := strings.Join(a, " "); a[1] != "--unit=osbuild-pull@"+testID+".service" || !strings.HasSuffix(s, " /tmp/agentbox osbuild pull --arch amd64 --archives") ||
		!strings.Contains(s, "BindReadOnlyPaths="+good.Release+"/image/task:/tmp/context") || strings.LastIndex(s, "RuntimeMaxSec=3600") < strings.LastIndex(s, "RuntimeMaxSec=") {
		t.Errorf("the archives' unit %q", a)
	}
	for _, p := range pull.Props("") {
		if !slices.Contains(a, p) {
			t.Errorf("the archives' unit has no %s", p)
		}
	}
}

// One osbuild-image@ build runs at a time.
func TestOneBuild(t *testing.T) {
	dir := t.TempDir()
	log := filepath.Join(dir, "log")
	if err := os.WriteFile(filepath.Join(dir, "systemd-run"), []byte("#!/bin/sh\necho start >> "+log+"; sleep 0.3; echo end >> "+log+"\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+":"+os.Getenv("PATH"))
	u := Unit{ID: testID, Release: "/r", Inputs: "/i", Base: "/b", Seccomp: "/s", Work: "/w", Exe: "/e", Arch: "arm64", Config: "sha256:" + strings.Repeat("a", 64)}
	done := make(chan error)
	for range 3 {
		go func() { done <- RunUnit(context.Background(), u) }()
	}
	for range 3 {
		if err := <-done; err != nil {
			t.Error(err)
		}
	}
	if b, _ := os.ReadFile(log); string(b) != strings.Repeat("start\nend\n", 3) {
		t.Errorf("builds overlap: %q", b)
	}
}

// ociArchive is an image's archive, with one layer that holds a dpkg status and run config c.
func ociArchive(c image.RunConfig) []byte {
	const status = "Package: libc6\nStatus: install ok installed\nArchitecture: arm64\nVersion: 2.42-1\n\n"
	var b bytes.Buffer
	tw := tar.NewWriter(&b)
	tw.WriteHeader(&tar.Header{Name: "var/lib/dpkg/status", Typeflag: tar.TypeReg, Mode: 0o644, Size: int64(len(status))})
	tw.Write([]byte(status))
	tw.Close()
	return image.Build([][]byte{b.Bytes()}, image.Config{Architecture: "arm64", OS: "linux", Config: c}, "x")
}

// baseImage writes a base's archive at p and returns its config digest.
func baseImage(t *testing.T, p string) string {
	t.Helper()
	if err := os.WriteFile(p, ociArchive(image.RunConfig{}), 0o444); err != nil {
		t.Fatal(err)
	}
	cfg, err := image.ArchiveCheck(p)
	if err != nil {
		t.Fatal(err)
	}
	return cfg
}

// smallPins are a mise.lock and an archives file whose archives are the test's own bytes, by name.
func smallPins() (edit, bytes map[string]string) {
	bytes = map[string]string{"go.tar.gz": "the go archive", "a.whl": "a wheel"}
	return map[string]string{
		miseLock: "lockfile_version = 4\n\n[[tools.go]]\nversion = \"1\"\n\n[tools.go.\"platforms.linux-arm64\"]\nchecksum = \"sha256:" + sha256Hex([]byte(bytes["go.tar.gz"])) +
			"\"\nurl = \"https://e.example/go.tar.gz\"\n",
		archivesFile: sha256Hex([]byte(bytes["a.whl"])) + " all https://e.example/x/a.whl\n",
	}, bytes
}

// The build in its unit checks every input again and then calls podman: an input with other bytes, one missing and one
// too many each end it before podman reads anything. podman builds offline, FROM the base's config digest, in the uid
// range of its own, and saves the image under the digest the build printed.
func TestBuild(t *testing.T) {
	edit, archives := smallPins()
	built := "sha256:" + strings.Repeat("b", 64)
	setup := func(t *testing.T) (paths, string) {
		d := t.TempDir()
		p := paths{release: release(t, edit), inputs: filepath.Join(d, "in"), base: filepath.Join(d, "base.tar"), seccomp: "/tmp/seccomp.json", work: filepath.Join(d, "w")}
		for _, n := range []string{p.work, filepath.Join(p.inputs, archivesDir), filepath.Join(p.inputs, debsDir, "partial")} {
			if err := os.MkdirAll(n, 0o755); err != nil {
				t.Fatal(err)
			}
		}
		for n, s := range archives {
			os.WriteFile(filepath.Join(p.inputs, archivesDir, n), []byte(s), 0o644)
		}
		os.WriteFile(filepath.Join(p.inputs, debsDir, "git_1_arm64.deb"), []byte("git"), 0o644)
		b, _ := json.Marshal(map[string]string{"git_1_arm64.deb": sha256Hex([]byte("git"))})
		os.WriteFile(filepath.Join(p.inputs, debsFile), b, 0o644)
		return p, baseImage(t, p.base)
	}
	var calls [][]string
	loaded := false
	podman := func(iid string) func(...string) error {
		calls, loaded = nil, false
		return func(args ...string) error {
			calls = append(calls, args)
			switch args[0] {
			case "image":
				if !loaded {
					return errors.New("no such image")
				}
			case "load":
				loaded = true
			case "build":
				return os.WriteFile(args[slices.Index(args, "--iidfile")+1], []byte(iid), 0o600)
			}
			return nil
		}
	}
	p, cfg := setup(t)
	if err := build(p, "arm64", cfg, podman(built)); err != nil {
		t.Fatal(err)
	}
	if len(calls) != 5 || calls[1][0] != "load" || calls[3][0] != "build" || strings.Join(calls[4], " ") != "save --format=oci-archive -o "+p.work+"/image.tar "+built {
		t.Fatalf("podman calls %q", calls)
	}
	b := strings.Join(calls[3], " ")
	for _, want := range []string{"--pull=never", "--network=none", "--no-cache", "--squash-all", "--from=" + cfg, "--userns-uid-map=0:2113929216:65536", "--userns-gid-map=0:2113929216:65536",
		"--security-opt=seccomp=/tmp/seccomp.json", "-v " + p.inputs + ":/in:ro"} {
		if !strings.Contains(b, want) {
			t.Errorf("podman build has no %s: %s", want, b)
		}
	}
	if !strings.HasSuffix(b, "-f "+p.work+"/context/Containerfile "+p.work+"/context") || strings.Contains(b, "--network=host") || strings.Contains(b, "--privileged") {
		t.Errorf("podman build: %s", b)
	}
	for name, edit := range map[string]func(p paths){
		"a changed Containerfile": func(p paths) { appendTo(t, filepath.Join(p.release, Dir, Containerfile)) },
		"a changed archive":       func(p paths) { appendTo(t, filepath.Join(p.inputs, archivesDir, "a.whl")) },
		"a missing archive":       func(p paths) { os.Remove(filepath.Join(p.inputs, archivesDir, "a.whl")) },
		"an archive too many":     func(p paths) { os.WriteFile(filepath.Join(p.inputs, archivesDir, "b.whl"), []byte("b"), 0o644) },
		"a changed .deb":          func(p paths) { appendTo(t, filepath.Join(p.inputs, debsDir, "git_1_arm64.deb")) },
		"a .deb too many":         func(p paths) { os.WriteFile(filepath.Join(p.inputs, debsDir, "x_1_all.deb"), []byte("x"), 0o644) },
		"a .deb by a symlink": func(p paths) {
			f := filepath.Join(p.inputs, debsDir, "git_1_arm64.deb")
			os.Rename(f, filepath.Join(p.inputs, "x"))
			os.Symlink("../x", f)
		},
		"no list of .debs": func(p paths) { os.Remove(filepath.Join(p.inputs, debsFile)) },
		"half a base":      func(p paths) { os.Chmod(p.base, 0o644); os.Truncate(p.base, 1024) },
	} {
		p, cfg := setup(t)
		edit(p)
		if err := build(p, "arm64", cfg, podman(built)); err == nil || len(calls) != 0 {
			t.Errorf("%s: %v, podman calls %q", name, err, calls)
		}
	}
	p, _ = setup(t)
	if err := build(p, "arm64", "sha256:"+strings.Repeat("c", 64), podman(built)); err == nil || len(calls) != 0 {
		t.Errorf("another base than the config digest names: %v, podman calls %q", err, calls)
	}
	p, cfg = setup(t)
	if err := build(p, "arm64", cfg, podman("localhost/x\n")); err == nil || len(calls) != 4 {
		t.Errorf("an image id that is no digest: %v, podman calls %q", err, calls)
	}
}

func appendTo(t *testing.T, p string) {
	t.Helper()
	f, err := os.OpenFile(p, os.O_APPEND|os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if _, err := f.Write([]byte{'\n'}); err != nil {
		t.Fatal(err)
	}
}
