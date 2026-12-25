package build

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"

	"agentbox/internal/image"
	"agentbox/internal/rootd/gens"
	"agentbox/internal/rootd/osplan"
	"agentbox/internal/seccomp"
)

// The workbench image (#758, ARCHITECTURE.md §4.2) is an agent's current image with the packages of one signed closure
// added: the task image's build (Unit) from a Containerfile of one step, InstallDebs.

// closureFile is P's bound inputs in a workbench build's Inputs (osplan.ParseWorkbench).
const closureFile = "closure.json"

// workbenchFile is every workbench's Containerfile. --from names its base, and the task image keeps an empty file where
// a container sees the agentbox binary.
const workbenchFile = `FROM scratch
RUN ["/usr/local/bin/agentbox", "osbuild", "image", "install-debs"]
`

// MakeWorkbench runs u, a workbench's build, with run, in work, a new dir, from closure, what its P binds. It returns the
// image's archive, which lies in work, and its config digest, once the archive passes image.ArchiveCheck and has the
// base's own paths as they were (image.CheckOn).
func MakeWorkbench(ctx context.Context, work string, u Unit, closure []byte, run func(context.Context, Unit) error) (archive, cfg string, err error) {
	u.Inputs, u.Work = filepath.Join(work, "in"), filepath.Join(work, buildDir)
	for _, step := range []func() error{
		func() error { return osplan.Mkdirs(work, "in/"+debsDir) },
		func() error { return os.Chmod(work, 0o700) }, // the container reads its inputs as a uid of its own (UIDBase)
		func() error { return writeFile(filepath.Join(u.Inputs, closureFile), closure) },
		func() error { return os.Mkdir(u.Work, 0o700) },
		func() error { return run(ctx, u) },
	} {
		if err := step(); err != nil {
			return "", "", err
		}
	}
	archive = filepath.Join(u.Work, outFile)
	if cfg, err = image.ArchiveCheck(archive); err != nil {
		return "", "", err
	}
	return archive, cfg, image.CheckOn(archive, u.Base)
}

// RunWorkbench is `agentbox osbuild image build-workbench` in its unit: the base's image with closure added, into
// /tmp/w/image.tar. It takes the services' filter first, as Run does.
func RunWorkbench(cfg, closure string) error {
	if _, _, err := seccomp.InstallService(); err != nil {
		return err
	}
	return buildWorkbench(paths{inputs: unitInputs, debs: unitDebs, exe: unitExe, base: unitBase, seccomp: unitSeccomp, work: unitWork}, cfg, closure, podman)
}

// buildWorkbench builds only the closure and the base that the unit was started with (§3.3 step 2).
func buildWorkbench(p paths, cfg, closure string, podman func(args ...string) error) error {
	b, err := readClosure(p.inputs)
	if err != nil {
		return err
	}
	if b.ClosureHash != closure || "sha256:"+b.BaseImage != cfg {
		return fmt.Errorf("the closure is %s on image %s, not the bound %s on %s", b.ClosureHash, b.BaseImage, closure, cfg)
	}
	return p.make(map[string][]byte{Containerfile: []byte(workbenchFile)}, cfg, podman, p.debs+":/in/"+debsDir, p.exe+":/usr/local/bin/agentbox")
}

func readClosure(inputs string) (osplan.Bound, error) {
	raw, err := readFile(filepath.Join(inputs, closureFile), osplan.MaxOut)
	if err != nil {
		return osplan.Bound{}, err
	}
	return osplan.ParseWorkbench(raw)
}

// InstallDebs is `agentbox osbuild image install-debs`, the step of a workbench's build, as root in its container.
func InstallDebs() error {
	return installDebs("/in", "/var/lib/dpkg/status", runtime.GOARCH, func(args ...string) ([]byte, error) {
		var out bytes.Buffer
		c := exec.Command("/usr/bin/apt-get", args...)
		c.Env = append(os.Environ(), "DEBIAN_FRONTEND=noninteractive", "LC_ALL=C.UTF-8")
		c.Stdout, c.Stderr = io.MultiWriter(&out, os.Stderr), os.Stderr // the unit's journal
		err := c.Run()
		return out.Bytes(), err
	})
}

// installDebs repeats what the build of a generation checks (§3.3 Apply): the entries hash to the closure hash, each
// .deb has its bound size and hash, apt would do exactly the closure's actions, and once it has, the installed packages
// are the base's with those actions done. apt takes the .debs by their paths, and there is no network to take more from.
func installDebs(in, status, arch string, apt func(args ...string) ([]byte, error)) error {
	b, err := readClosure(in)
	if err != nil {
		return err
	}
	args := []string{"install", "--no-install-recommends", "-o", "APT::Sandbox::User=root", "-o", "APT::Get::AutomaticRemove=false",
		"-o", "Dpkg::Options::=--force-confdef", "-o", "Dpkg::Options::=--force-confold"}
	for _, d := range b.Debs {
		if err := d.Check(filepath.Join(in, debsDir)); err != nil {
			return err
		}
		args = append(args, filepath.Join(in, debsDir, d.File))
	}
	want, err := endState(status, b.Actions(), arch)
	if err != nil {
		return err
	}
	sim, err := apt(append([]string{"-s"}, args...)...)
	if err != nil {
		return fmt.Errorf("apt-get -s: %v", err)
	}
	acts, err := gens.ParseSim(sim)
	if err != nil {
		return err
	}
	if !gens.SameActions(acts, b.Actions()) {
		return errors.New("apt-get -s in the build differs from the approved closure")
	}
	if _, err := apt(append([]string{"-y", "-qq"}, args...)...); err != nil {
		return fmt.Errorf("apt-get install: %v", err)
	}
	got, err := endState(status, nil, arch)
	if err == nil && !slices.Equal(got, want) {
		err = errors.New("the installed packages are not the base's with the approved closure")
	}
	return err
}

// endState is what the dpkg status file at status lists as installed, once acts are done.
func endState(status string, acts []gens.Action, arch string) ([]string, error) {
	b, err := os.ReadFile(status)
	if err != nil {
		return nil, err
	}
	inst, err := gens.Installed(b)
	if err != nil {
		return nil, err
	}
	return gens.EndState(inst, acts, arch)
}
