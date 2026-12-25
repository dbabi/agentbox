package build

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"agentbox/internal/image"
	"agentbox/internal/ops"
	"agentbox/internal/rootd/osplan"
)

// benchInputs is a workbench build's Inputs for a closure of two .debs, tree and an upgrade of libc6, on base image cfg,
// whose own dpkg status is ociArchive's. It returns the closure's hash.
func benchInputs(t *testing.T, in, cfg string) string {
	t.Helper()
	pl := osplan.Plan{Kind: osplan.KindWorkbench, Entries: []osplan.Entry{
		{Op: "Inst", Package: "libc6", Arch: "arm64", Old: "2.42-1", Version: "2.42-2", Suite: "ubuntu/resolute-updates", Key: ops.UbuntuArchiveKey},
		{Op: "Inst", Package: "tree", Arch: "arm64", Version: "2.3.1-1", Suite: "ubuntu/resolute", Key: ops.UbuntuArchiveKey}},
		Debs: []osplan.Deb{{File: "libc6_2.42-2_arm64.deb", Size: 4, Algo: "sha256", Hash: sha256Hex([]byte("libc"))},
			{File: "tree_2.3.1-1_arm64.deb", Size: 4, Algo: "sha256", Hash: sha256Hex([]byte("tree"))}}, Snapshot: "20261201T000000Z"}
	m, err := pl.Bound()
	if err != nil {
		t.Fatal(err)
	}
	m["baseImage"] = strings.TrimPrefix(cfg, "sha256:")
	raw, _ := json.Marshal(m)
	if err := errors.Join(os.MkdirAll(filepath.Join(in, debsDir), 0o755), os.WriteFile(filepath.Join(in, closureFile), raw, 0o644),
		os.WriteFile(filepath.Join(in, debsDir, "libc6_2.42-2_arm64.deb"), []byte("libc"), 0o644),
		os.WriteFile(filepath.Join(in, debsDir, "tree_2.3.1-1_arm64.deb"), []byte("tree"), 0o644)); err != nil {
		t.Fatal(err)
	}
	return m["closureHash"].(string)
}

// A workbench's build has podman run one step, install-debs, FROM the bound base, with the .debs and the agentbox
// binary read-only in its container. Another closure or base than the unit was started with ends it before podman runs.
func TestBuildWorkbench(t *testing.T) {
	d := t.TempDir()
	p := paths{inputs: filepath.Join(d, "in"), debs: "/tmp/debs", exe: "/tmp/agentbox", base: filepath.Join(d, "base.tar"), seccomp: "/tmp/seccomp.json", work: filepath.Join(d, "w")}
	cfg := baseImage(t, p.base)
	closure := benchInputs(t, p.inputs, cfg)
	if err := os.Mkdir(p.work, 0o755); err != nil {
		t.Fatal(err)
	}
	var calls [][]string
	podman := func(args ...string) error {
		calls = append(calls, args)
		switch {
		case args[0] == "image" && len(calls) == 1:
			return errors.New("no such image")
		case args[0] == "build":
			return os.WriteFile(args[slices.Index(args, "--iidfile")+1], []byte("sha256:"+strings.Repeat("b", 64)), 0o600)
		}
		return nil
	}
	other := "sha256:" + strings.Repeat("e", 64)
	if err := buildWorkbench(p, cfg, strings.Repeat("e", 64), podman); err == nil || calls != nil {
		t.Errorf("another closure: %v, podman calls %q", err, calls)
	}
	if err := buildWorkbench(p, other, closure, podman); err == nil || calls != nil {
		t.Errorf("another base: %v, podman calls %q", err, calls)
	}
	if err := buildWorkbench(p, cfg, closure, podman); err != nil {
		t.Fatal(err)
	}
	b := strings.Join(calls[3], " ")
	for _, want := range []string{"--network=none", "--squash-all", "--from=" + cfg + " ", "--userns-uid-map=0:2113929216:65536",
		"-v " + p.inputs + ":/in:ro -v /tmp/debs:/in/debs:ro -v /tmp/agentbox:/usr/local/bin/agentbox:ro "} {
		if !strings.Contains(b, want) {
			t.Errorf("podman build has no %s: %s", want, b)
		}
	}
	if got, err := os.ReadFile(filepath.Join(p.work, "context", Containerfile)); err != nil || string(got) != workbenchFile {
		t.Errorf("the Containerfile: %q %v", got, err)
	}
}

// MakeWorkbench gives the unit what P binds in a dir that only root opens, and takes only an image that passes the
// archive check and has the base's own paths as they were.
func TestMakeWorkbench(t *testing.T) {
	d := t.TempDir()
	of := func(cli string, labels map[string]string) []byte {
		return image.Build([][]byte{image.Tar(map[string][]byte{"usr/local/bin/claude": []byte(cli), "usr/bin/tree": []byte("tree")})},
			image.Config{Architecture: "arm64", OS: "linux", Config: image.RunConfig{Labels: labels}}, "x")
	}
	img := func(cli string) []byte { return of(cli, nil) }
	base := filepath.Join(d, "base.tar")
	if err := os.WriteFile(base, img("the CLI"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		name string
		out  []byte // what the unit writes; nil: it fails
		says string // "": it passes
	}{
		{"the image", img("the CLI"), ""},
		{"no unit", nil, "exit status 1"},
		{"no image", []byte("not a tar"), "IMAGE_"},
		{"another CLI", img("another CLI"), image.OwnPath},
		{"a setting podman acts on", of("the CLI", map[string]string{"io.containers.autoupdate": "registry"}), "io.containers.autoupdate"},
	} {
		work := filepath.Join(d, c.name)
		archive, cfg, err := MakeWorkbench(context.Background(), work, Unit{ID: "x", Base: base}, []byte("{}"), func(_ context.Context, u Unit) error {
			fi, err := os.Stat(work)
			if err != nil || fi.Mode().Perm() != 0o700 {
				t.Errorf("%s: the work dir: %v, %v", c.name, fi, err)
			}
			if b, err := os.ReadFile(filepath.Join(u.Inputs, closureFile)); err != nil || string(b) != "{}" || u.ID != "x" || u.Base != base {
				t.Errorf("%s: the unit %+v, its closure %q, %v", c.name, u, b, err)
			}
			if _, err := os.Stat(filepath.Join(u.Inputs, debsDir)); err != nil { // the unit binds the .debs there
				t.Error(err)
			}
			if c.out == nil {
				return errors.New("exit status 1")
			}
			return os.WriteFile(filepath.Join(u.Work, outFile), c.out, 0o600)
		})
		if (err == nil) != (c.says == "") || err != nil && !strings.Contains(err.Error(), c.says) {
			t.Errorf("%s: %v, want %q", c.name, err, c.says)
		}
		if err == nil {
			if got, err := image.ArchiveCheck(archive); err != nil || got != cfg || !strings.HasPrefix(archive, work+"/") {
				t.Errorf("%s: %s is image %s (%v), not %s", c.name, archive, got, err, cfg)
			}
		}
	}
}

// install-debs has apt install exactly the bound .debs, and fails on any that changed, before apt runs at all; on an apt
// that would do anything else, before it changes anything; and on packages that are not the base's with the closure.
func TestInstallDebs(t *testing.T) {
	const base = "Package: libc6\nStatus: install ok installed\nArchitecture: arm64\nVersion: 2.42-1\n\n"
	const good = "Package: libc6\nStatus: install ok installed\nArchitecture: arm64\nVersion: 2.42-2\n\n" +
		"Package: tree\nStatus: install ok installed\nArchitecture: arm64\nVersion: 2.3.1-1\n\n"
	const sim = "Inst libc6 [2.42-1] (2.42-2 local-deb [arm64])\nInst tree (2.3.1-1 local-deb [arm64])\nConf libc6 (2.42-2 local-deb [arm64])\n"
	for _, c := range []struct {
		name  string
		edit  func(in string)
		sim   string
		after string // the dpkg status apt leaves
		fail  int    // apt's call that fails
		calls int
		says  string // "": it passes
	}{
		{"the closure", nil, sim, good, 0, 2, ""},
		{"a .deb with other bytes", func(in string) {
			os.WriteFile(filepath.Join(in, debsDir, "tree_2.3.1-1_arm64.deb"), []byte("TREE"), 0o644)
		}, sim, good, 0, 0, "does not match the signed index"},
		{"no .deb", func(in string) { os.Remove(filepath.Join(in, debsDir, "tree_2.3.1-1_arm64.deb")) }, sim, good, 0, 0, "no such file"},
		{"another closure hash", func(in string) {
			b, _ := os.ReadFile(filepath.Join(in, closureFile))
			os.WriteFile(filepath.Join(in, closureFile), []byte(strings.Replace(string(b), `"version":"2.3.1-1"`, `"version":"2.3.1-2"`, 1)), 0o644)
		}, sim, good, 0, 0, "not to the bound closure hash"},
		{"apt would add a package", nil, sim + "Inst zlib1g (1 local-deb [arm64])\n", good, 0, 1, "differs from the approved closure"},
		{"apt would remove one", nil, sim + "Remv vim [2:9.1]\n", good, 0, 1, "differs from the approved closure"},
		{"apt plans nothing", nil, "", good, 0, 1, "differs from the approved closure"},
		{"the simulation fails", nil, sim, good, 1, 1, "apt-get -s"},
		{"the install fails", nil, sim, good, 2, 2, "apt-get install"},
		{"a package a maintainer script took", nil, sim, strings.TrimSuffix(good, "Package: tree\nStatus: install ok installed\nArchitecture: arm64\nVersion: 2.3.1-1\n\n"), 0, 2, "not the base's"},
		{"one half installed", nil, sim, strings.Replace(good, "ok installed\nArchitecture: arm64\nVersion: 2.3", "ok half-configured\nArchitecture: arm64\nVersion: 2.3", 1), 0, 2, "not the base's"},
	} {
		in, status := filepath.Join(t.TempDir(), "in"), filepath.Join(t.TempDir(), "status")
		benchInputs(t, in, "sha256:"+strings.Repeat("a", 64))
		os.WriteFile(status, []byte(base), 0o644)
		if c.edit != nil {
			c.edit(in)
		}
		var calls [][]string
		err := installDebs(in, status, "arm64", func(args ...string) ([]byte, error) {
			calls = append(calls, args)
			if len(calls) == c.fail {
				return nil, errors.New("exit status 100")
			}
			if args[0] == "-s" {
				return []byte(c.sim), nil
			}
			return nil, os.WriteFile(status, []byte(c.after), 0o644)
		})
		if len(calls) != c.calls || (err == nil) != (c.says == "") || err != nil && !strings.Contains(err.Error(), c.says) {
			t.Errorf("%s: %v, apt calls %q", c.name, err, calls)
		}
		for i, a := range calls { // the simulation is of the very install
			if want := []string{"-s install", "-y -qq install"}[i]; !strings.HasPrefix(strings.Join(a, " "), want) ||
				!slices.Equal(a[len(a)-2:], []string{in + "/debs/libc6_2.42-2_arm64.deb", in + "/debs/tree_2.3.1-1_arm64.deb"}) ||
				i == 1 && !slices.Equal(a[2:], calls[0][1:]) {
				t.Errorf("%s: apt %q", c.name, a)
			}
		}
	}
}
