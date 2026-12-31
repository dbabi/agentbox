package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"debug/buildinfo"
	"debug/elf"
	"debug/macho"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"regexp"
	"runtime"
	"slices"
	"sort"
	"strings"
	"testing"
	"time"

	"agentbox/internal/image"
	"agentbox/internal/ops"
	"agentbox/internal/task"
)

// TestBuild builds one release twice: the same bytes both times, root-owned entries with fixed modes, one ELF per
// architecture carrying the version, and a signature that minisign verifies with the version as trusted comment. The
// laptop CLI's four archives (#352) hold agentbox, a Mach-O or ELF binary of their target, LICENSE, THIRD-PARTY-NOTICES and
// the two pages of the setup by a coding agent (#997), the same bytes both times, each signed with its target in the trusted comment. Each
// THIRD-PARTY-NOTICES has a license for exactly the modules hack/testdata/modules.txt lists for its binaries (#361).
func TestBuild(t *testing.T) {
	if skipUnderRace != "" {
		t.Skip(skipUnderRace)
	}
	ms, err := exec.LookPath("minisign")
	if err != nil {
		if os.Getenv("CI") != "" {
			t.Fatal("CI needs minisign")
		}
		t.Skip("minisign not installed")
	}
	t.Chdir("../..")
	dir := t.TempDir()
	key, pub, out := filepath.Join(dir, "k.key"), filepath.Join(dir, "k.pub"), filepath.Join(dir, "dist")
	if b, err := exec.Command(ms, "-G", "-W", "-s", key, "-p", pub).CombinedOutput(); err != nil {
		t.Fatalf("minisign -G: %v\n%s", err, b)
	}
	tgz, sum, err := build("1.2.3-test", key, "", out, true)
	if err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(tgz)
	if err != nil {
		t.Fatal(err)
	}
	// The caller's Go settings, in the environment and in the `go env -w` file, must not reach the binaries. A missing
	// GOWORK file fails any build that reads it.
	goenv := filepath.Join(dir, "goenv")
	if err := os.WriteFile(goenv, []byte("GOFLAGS=-tags=leak\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	for k, v := range map[string]string{"GOENV": goenv, "GOFLAGS": "-tags=leak", "GOAMD64": "v3", "GOARM64": "v8.1",
		"GOFIPS140": "latest", "GOWORK": filepath.Join(dir, "go.work")} {
		t.Setenv(k, v)
	}
	clis := map[string][]byte{}
	for _, target := range cliTargets {
		if clis[target], err = os.ReadFile(filepath.Join(out, cliArchive("1.2.3-test", target))); err != nil {
			t.Fatal(err)
		}
	}
	if _, again, err := build("1.2.3-test", key, "", out, true); err != nil || !bytes.Equal(sum, again) {
		t.Fatalf("a second build, with the caller's Go settings changed, differs: %v", err)
	}
	for _, target := range cliTargets {
		if b, err := os.ReadFile(filepath.Join(out, cliArchive("1.2.3-test", target))); err != nil || !bytes.Equal(b, clis[target]) {
			t.Fatalf("a second build's %s archive differs: %v", target, err)
		}
	}
	// CI builds unsigned and the owner rebuilds and signs: both must give the same bytes, and no signature. The repository
	// that publishes a release changes only its laptop CLI
	if _, plain, err := build("1.2.3-test", "", "acme/box", out, false); err != nil || !bytes.Equal(sum, plain) {
		t.Fatalf("unsigned build: %v, sum %x, want %x", err, plain, sum)
	}
	namesRelease(t, out, sum)
	for _, f := range append([]string{tgz}, cliPaths(out, "1.2.3-test")...) {
		if _, err := os.Stat(f + ".minisig"); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("unsigned build left a signature for %s: %v", f, err)
		}
	}
	if _, _, err := build("1.2.3-test", key, "", out, true); err != nil { // the checks below verify the signed release
		t.Fatal(err)
	}
	// the tarball and the CLI archives for darwin and linux, arm64 and amd64, each with its signature, and nothing else
	ents, err := os.ReadDir(out)
	if err != nil {
		t.Fatal(err)
	}
	var dist []string
	for _, e := range ents {
		dist = append(dist, e.Name())
	}
	wantDist := "agentbox-1.2.3-test.tgz agentbox-1.2.3-test.tgz.minisig"
	for _, p := range []string{"darwin-amd64", "darwin-arm64", "linux-amd64", "linux-arm64"} {
		wantDist += " agentbox-cli-1.2.3-test-" + p + ".tar.gz agentbox-cli-1.2.3-test-" + p + ".tar.gz.minisig"
	}
	if got := strings.Join(dist, " "); got != wantDist {
		t.Errorf("%s holds %s, want %s", out, got, wantDist)
	}
	if b, err := exec.Command(ms, "-V", "-m", tgz, "-p", pub).CombinedOutput(); err != nil || !bytes.Contains(b, []byte("Trusted comment: agentbox 1.2.3-test\n")) {
		t.Fatalf("minisign -V: %v\n%s", err, b)
	}
	zr, err := gzip.NewReader(bytes.NewReader(data))
	if err != nil {
		t.Fatal(err)
	}
	machine := map[string]elf.Machine{"bin/linux-amd64/agentbox": elf.EM_X86_64, "bin/linux-arm64/agentbox": elf.EM_AARCH64}
	level := map[string]string{"bin/linux-amd64/agentbox": "GOAMD64=v1", "bin/linux-arm64/agentbox": "GOARM64=v8.0"}
	mode := map[string]int64{"bin/linux-amd64/agentbox": 0o755, "bin/linux-arm64/agentbox": 0o755, "install.sh": 0o755, "git-hooks/pre-receive": 0o755,
		"kernel/modprobe": 0o755}
	want := "bin/linux-amd64/agentbox bin/linux-arm64/agentbox git-hooks/pre-receive install.sh kernel/modprobe"
	in, err := inputs() // every file git tracks in systemd/, sysusers.d/ and tmpfiles.d/ ships
	if err != nil {
		t.Fatal(err)
	}
	var units []string
	for _, f := range in {
		if mode[f.name] == 0 {
			units = append(units, f.name)
		}
	}
	for _, g := range ops.Shipped { // exactly these, whatever else sits in gen/
		units = append(units, "gen/"+g)
	}
	units = append(units, "seccomp/seccomp-task.json", "SHA256SUMS", "image/linux-amd64/task.oci.tar", "image/linux-arm64/task.oci.tar",
		"THIRD-PARTY-NOTICES")
	all := strings.Fields(want)
	for _, u := range units {
		mode[u] = 0o644
		all = append(all, u)
	}
	sort.Strings(all) // the tarball's order
	want = strings.Join(all, " ")
	if !strings.Contains(want, "systemd/agentbox-reconcile.service") || !strings.Contains(want, "sysusers.d/agentbox.conf") || !strings.Contains(want, "LICENSE ") ||
		!strings.Contains(want, "tmpfiles.d/agentbox.conf") || !strings.Contains(want, "gen/cedar.schema") || !strings.Contains(want, "image/task/Containerfile") {
		t.Fatal("systemd/agentbox-reconcile.service, sysusers.d/agentbox.conf, tmpfiles.d/agentbox.conf or image/task/Containerfile is missing from the repo")
	}
	var names []string
	content := map[string][]byte{}
	for tr := tar.NewReader(zr); ; {
		h, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		names = append(names, h.Name)
		b, _ := io.ReadAll(tr)
		content[h.Name] = b
		if h.Typeflag != tar.TypeReg || h.Mode != mode[h.Name] || h.Uid != 0 || h.Gid != 0 || h.Uname != "root" {
			t.Errorf("%s: type %c mode %o owner %d:%d %s", h.Name, h.Typeflag, h.Mode, h.Uid, h.Gid, h.Uname)
		}
		if strings.HasSuffix(h.Name, ".tar") && h.Name != task.ArchiveName("amd64") && h.Name != task.ArchiveName("arm64") {
			t.Errorf("%s: an image in the release, though each box builds its own (#757)", h.Name)
		}
		if m, ok := machine[h.Name]; ok {
			if bytes.Contains(b, []byte("internal/decide/decidetest")) {
				t.Errorf("%s links the tests' stand-in for the local model", h.Name)
			}
			if f, err := elf.NewFile(bytes.NewReader(b)); err != nil || f.Machine != m || !bytes.Contains(b, []byte("1.2.3-test")) {
				t.Errorf("%s: want a %v ELF that carries the version (%v)", h.Name, m, err)
			}
			// the baseline levels: the old-PC target has no AVX2
			if bi, err := buildinfo.Read(bytes.NewReader(b)); err != nil || !strings.Contains(bi.String(), "\nbuild\t"+level[h.Name]+"\n") {
				t.Errorf("%s: want %s in its build info (%v)", h.Name, level[h.Name], err)
			}
		}
	}
	if got := strings.Join(names, " "); got != want {
		t.Errorf("entries: %s, want %s", got, want)
	}
	license, err := os.ReadFile("LICENSE")
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(content["LICENSE"], license) {
		t.Error("the tarball's LICENSE is not the repo's")
	}
	if got, want := noticed(content["THIRD-PARTY-NOTICES"]), linked(t, "linux/amd64", "linux/arm64"); !slices.Equal(got, want) {
		t.Errorf("the tarball's THIRD-PARTY-NOTICES has licenses for\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	cpu := map[string]macho.Cpu{"darwin/arm64": macho.CpuArm64, "darwin/amd64": macho.CpuAmd64}
	for _, target := range cliTargets {
		a := filepath.Join(out, cliArchive("1.2.3-test", target))
		if b, err := exec.Command(ms, "-V", "-m", a, "-p", pub).CombinedOutput(); err != nil || !bytes.Contains(b, []byte("Trusted comment: agentbox-cli 1.2.3-test "+target+"\n")) {
			t.Errorf("minisign -V %s: %v\n%s", a, err, b)
		}
		zr, err := gzip.NewReader(bytes.NewReader(clis[target]))
		if err != nil {
			t.Fatal(err)
		}
		tr := tar.NewReader(zr)
		ent := map[string][]byte{}
		var order []string
		for {
			h, err := tr.Next()
			if err == io.EOF {
				break
			}
			if err != nil {
				t.Fatal(err)
			}
			mode := int64(0o644)
			if h.Name == "agentbox" {
				mode = 0o755
			}
			if h.Typeflag != tar.TypeReg || h.Mode != mode || h.Uid != 0 || h.Gid != 0 || h.Uname != "root" || !h.ModTime.Equal(time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)) {
				t.Errorf("%s: %s: want a root-owned %o file at the fixed time: %c %o %d:%d %s", target, h.Name, mode, h.Typeflag, h.Mode, h.Uid, h.Gid, h.ModTime)
			}
			order = append(order, h.Name)
			ent[h.Name], _ = io.ReadAll(tr)
		}
		if got, want := strings.Join(order, " "), "agentbox LICENSE PROBLEMS.md PLAYBOOK.md THIRD-PARTY-NOTICES"; got != want {
			t.Errorf("%s holds %s, want %s", target, got, want)
		}
		for name, src := range map[string]string{"PLAYBOOK.md": "setup/PLAYBOOK.md", "PROBLEMS.md": "docs/wiki/Install-Problems.md"} {
			if want, err := os.ReadFile(src); err != nil || !bytes.Equal(ent[name], want) {
				t.Errorf("%s: its %s is not %s (%v)", target, name, src, err)
			}
			for _, l := range regexp.MustCompile(`\]\(([^)]+)\)`).FindAllSubmatch(ent[name], -1) {
				if !bytes.HasPrefix(l[1], []byte("https://")) && l[1][0] != '#' {
					t.Errorf("%s: %s links to %s, which is not in the archive", target, name, l[1])
				}
			}
		}
		if !bytes.Equal(ent["LICENSE"], license) {
			t.Errorf("%s: its LICENSE is not the repo's", target)
		}
		if got, want := noticed(ent["THIRD-PARTY-NOTICES"]), linked(t, target); !slices.Equal(got, want) {
			t.Errorf("%s: THIRD-PARTY-NOTICES has licenses for\n%s\nwant\n%s", target, strings.Join(got, "\n"), strings.Join(want, "\n"))
		}
		b := ent["agentbox"]
		if goos, arch, _ := strings.Cut(target, "/"); goos == "linux" {
			if !bytes.Equal(b, content["bin/linux-"+arch+"/agentbox"]) { // the box's own binary
				t.Errorf("%s: not the tarball's bin/linux-%s/agentbox", target, arch)
			}
		} else if f, err := macho.NewFile(bytes.NewReader(b)); err != nil || f.Cpu != cpu[target] || !bytes.Contains(b, []byte("1.2.3-test")) {
			t.Errorf("%s: want a %v Mach-O binary that carries the version (%v)", target, cpu[target], err)
		} else if bi, err := buildinfo.Read(bytes.NewReader(b)); err != nil || !strings.Contains(bi.String(), "\nbuild\tCGO_ENABLED=0\n") ||
			!strings.Contains(bi.String(), "\nbuild\tGOOS=darwin\n") {
			t.Errorf("%s: want a static darwin build in its build info (%v)", target, err)
		}
	}
	// Release-Pipeline.md's table gives the layout: every entry is a path it names or sits in a dir/ it names, and every
	// path it names is in the tarball
	doc, err := os.ReadFile("docs/wiki/Release-Pipeline.md")
	if err != nil {
		t.Fatal(err)
	}
	_, layout, _ := strings.Cut(string(doc), "The tarball holds these entries:\n\n")
	layout, _, _ = strings.Cut(layout, "\n\n")
	listed := map[string]bool{}
	for _, row := range regexp.MustCompile("(?m)^[|] ([^|]*) [|]").FindAllStringSubmatch(layout, -1) {
		for _, p := range regexp.MustCompile("`([^`]+)`").FindAllStringSubmatch(row[1], -1) {
			listed[p[1]] = false
		}
	}
	if len(listed) == 0 {
		t.Fatal(`docs/wiki/Release-Pipeline.md has no table of paths after "The tarball holds these entries:"`)
	}
	for _, n := range names {
		found := false
		for p := range listed {
			if n == p || strings.HasSuffix(p, "/") && strings.HasPrefix(n, p) {
				listed[p], found = true, true
			}
		}
		if !found {
			t.Errorf("docs/wiki/Release-Pipeline.md does not list the tarball entry %s", n)
		}
	}
	for p, found := range listed {
		if !found {
			t.Errorf("docs/wiki/Release-Pipeline.md lists %s, which the tarball does not hold", p)
		}
	}
	// SHA256SUMS lists every other entry, and the task image is task.Archive and passes rootd's check (#102)
	sums := content["SHA256SUMS"]
	delete(content, "SHA256SUMS")
	if !bytes.Equal(sums, image.Sums(content)) {
		t.Errorf("SHA256SUMS:\n%s", sums)
	}
	for _, arch := range []string{"arm64", "amd64"} {
		p := filepath.Join(dir, arch+".tar")
		if err := os.WriteFile(p, content[task.ArchiveName(arch)], 0o644); err != nil {
			t.Fatal(err)
		}
		// task.Archive(arch) names arch in its config, so the bytes say the architecture
		if _, err := image.ArchiveCheck(p); err != nil || !bytes.Equal(content[task.ArchiveName(arch)], task.Archive(arch)) {
			t.Errorf("%s task image: %v", arch, err)
		}
	}
	for _, v := range []string{"", "../x", ".hidden", "1 2", "a/b", "1.0+git", strings.Repeat("1", 65)} {
		if _, _, err := build(v, key, "", out, true); err == nil {
			t.Errorf("version %q accepted", v)
		}
	}
	for _, r := range []string{"acme", "acme/box/x", "acme/box -X main.version=2", "/"} {
		if _, _, err := build("1.2.3-test", key, r, out, true); err == nil || !strings.Contains(err.Error(), "need OWNER/NAME") {
			t.Errorf("repository %q: %v", r, err)
		}
	}
	// firstboot's curl refuses a release over its cap, so make release must not build one
	if b, err := os.ReadFile("internal/seed/user-data.tmpl"); err != nil || !bytes.Contains(b, fmt.Appendf(nil, " --max-filesize %dM", maxTarball>>20)) {
		t.Errorf("internal/seed/user-data.tmpl: want firstboot's curl capped at the release limit, %d MiB (%v)", maxTarball>>20, err)
	}
	defer func(n int64) { maxTarball = n }(maxTarball)
	maxTarball = int64(len(data)) - 1
	if _, _, err := build("1.2.3-test", key, "", out, true); err == nil || !strings.Contains(err.Error(), "--max-filesize") {
		t.Errorf("a release 1 byte over the cap was built: %v", err)
	}
}

// namesRelease: each laptop CLI in out holds the release's URL, SHA-256 and key, and the one for this machine makes a seed
// for it with no release flags.
func namesRelease(t *testing.T, out string, sum []byte) {
	t.Helper()
	pub, err := os.ReadFile("keys/release-minisign.pub")
	if err != nil {
		t.Fatal(err)
	}
	key := strings.Split(string(pub), "\n")[1]
	url := "https://github.com/acme/box/releases/download/v1.2.3-test/agentbox-1.2.3-test.tgz"
	here := false
	for _, target := range cliTargets {
		dir := t.TempDir()
		if b, err := exec.Command("tar", "-xf", filepath.Join(out, cliArchive("1.2.3-test", target)), "-C", dir).CombinedOutput(); err != nil {
			t.Fatalf("%s: %v\n%s", target, err, b)
		}
		bin := filepath.Join(dir, "agentbox")
		b, err := os.ReadFile(bin)
		if err != nil {
			t.Fatal(err)
		}
		for _, w := range []string{url, fmt.Sprintf("%x", sum), key, "1.2.3-test"} {
			if !bytes.Contains(b, []byte(w)) {
				t.Errorf("%s: the laptop CLI lacks %s", target, w)
			}
		}
		if target != runtime.GOOS+"/"+runtime.GOARCH {
			continue
		}
		here = true
		msg, err := exec.Command(bin, "seed", "--encryption", "none", "--out", filepath.Join(dir, "seed"),
			"--ssh-key", "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI"+strings.Repeat("A", 43)+" k@laptop",
			"--password-hash", "$y$j9T$agentboxgatesalt0000$nVjZH1ZaNBH.vEdKjhLQLZVUy6bJDJKQOxEO8qRil23").CombinedOutput()
		if err != nil {
			t.Fatalf("a seed with no release flags: %v\n%s", err, msg)
		}
		ud, err := os.ReadFile(filepath.Join(dir, "seed", "user-data"))
		if want := fmt.Sprintf("'AGENTBOX_RELEASE_URL=%s' 'AGENTBOX_RELEASE_SHA256=%x' 'AGENTBOX_MINISIGN_PUBKEY=%s'", url, sum, key); err != nil || !bytes.Contains(ud, []byte(want)) {
			t.Errorf("the seed lacks %s (%v)", want, err)
		}
	}
	if !here {
		t.Errorf("no laptop CLI for %s/%s", runtime.GOOS, runtime.GOARCH)
	}
}

// TestNoModel: the release and the CLI archives refuse a model file (#287), named .gguf in any case or with the GGUF
// magic under any name: each box fetches the pinned model itself, and agentbox ships no weights.
func TestNoModel(t *testing.T) {
	dir := t.TempDir()
	unit := filepath.Join(dir, "unit")
	os.WriteFile(unit, []byte("[Unit]\n"), 0o644)
	for name, body := range map[string]string{"systemd/m.gguf": "x", "systemd/M.GGUF": "x", "systemd/weights.bin": "GGUF\x03\x00\x00\x00"} {
		src := filepath.Join(dir, "model")
		os.WriteFile(src, []byte(body), 0o644)
		if _, err := pack(filepath.Join(dir, "r.tgz"), []file{{"systemd/a.service", unit, 0o644}, {name, src, 0o644}}, 0); err == nil || !strings.Contains(err.Error(), name+" is a model file") {
			t.Errorf("%s: %v, want a refusal", name, err)
		}
	}
	if _, err := pack(filepath.Join(dir, "r.tgz"), []file{{"systemd/a.service", unit, 0o644}}, 0); err != nil {
		t.Errorf("a unit: %v", err)
	}
}

// skipUnderRace is why TestBuild skips, set by race_test.go under -race only.
var skipUnderRace string

// cliPaths are the laptop CLI archives a build of version writes to out.
func cliPaths(out, version string) []string {
	var p []string
	for _, target := range cliTargets {
		p = append(p, filepath.Join(out, cliArchive(version, target)))
	}
	return p
}

// TestInputs: the release takes install.sh, the pre-receive hook and the files in apt/, image/task/, systemd/,
// sysusers.d/ and tmpfiles.d/ from git (#212, #739, #757). It refuses an untracked file there, even where git config
// hides those, and an ignored file, a change or a staged file that is not committed, a symlink, and an input that git
// does not track. A change elsewhere in the tree is not its business.
func TestInputs(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed")
	}
	for k, v := range map[string]string{"GIT_CONFIG_GLOBAL": os.DevNull, "GIT_CONFIG_NOSYSTEM": "1", "GIT_AUTHOR_NAME": "t",
		"GIT_AUTHOR_EMAIL": "t@example.com", "GIT_COMMITTER_NAME": "t", "GIT_COMMITTER_EMAIL": "t@example.com"} {
		t.Setenv(k, v)
	}
	sh := func(t *testing.T, dir, script string) {
		c := exec.Command("sh", "-ec", script)
		c.Dir = dir
		if out, err := c.CombinedOutput(); err != nil {
			t.Fatalf("%s: %v\n%s", script, err, out)
		}
	}
	want := []file{{"LICENSE", "LICENSE", 0o644}, {"apt/apt.conf", "apt/apt.conf", 0o644}, {"git-hooks/pre-receive", "git-hooks/pre-receive", 0o755},
		{"image/task/Containerfile", "image/task/Containerfile", 0o644}, {"install.sh", "install/install.sh", 0o755}, {"kernel/modprobe", "kernel/modprobe", 0o755},
		{"systemd/a.service", "systemd/a.service", 0o644}, {"sysusers.d/agentbox.conf", "sysusers.d/agentbox.conf", 0o644},
		{"tmpfiles.d/agentbox.conf", "tmpfiles.d/agentbox.conf", 0o644}}
	for _, c := range []struct{ name, change, refused string }{
		{"committed files", "", ""},
		{"a change elsewhere", "echo x > README && echo x >> cmd/main.go && echo x > git-hooks/post-receive", ""},
		{"an untracked unit", "echo x > systemd/b.service", "systemd/b.service"},
		{"an untracked dot file", "echo x > systemd/.hidden", "systemd/.hidden"},
		{"an untracked file, with git config hiding them", "git config status.showUntrackedFiles no && echo x > sysusers.d/b.conf", "sysusers.d/b.conf"},
		{"an ignored file", "echo x > systemd/zz.iso", "systemd/zz.iso"},
		{"a changed unit", "echo x >> systemd/a.service", "systemd/a.service"},
		{"a changed install.sh", "echo x >> install/install.sh", "install/install.sh"},
		{"a changed LICENSE", "echo x >> LICENSE", "LICENSE"},
		{"a changed image/task", "echo x >> image/task/Containerfile", "image/task/Containerfile"},
		{"a staged file", "echo x > tmpfiles.d/b.conf && git add tmpfiles.d/b.conf", "tmpfiles.d/b.conf"},
		{"a committed symlink", "ln -s a.service systemd/l.service && git add systemd && git commit -qm l", "systemd/l.service"},
		{"an input git does not track", "git rm -q git-hooks/pre-receive && git commit -qm rm", "git-hooks/pre-receive"},
	} {
		t.Run(c.name, func(t *testing.T) {
			dir := t.TempDir()
			sh(t, dir, "git init -q && mkdir -p apt cmd image/task install git-hooks kernel systemd sysusers.d tmpfiles.d && echo 'FROM x' > image/task/Containerfile && echo '*.iso' > .gitignore && echo a > apt/apt.conf && "+
				"echo 'package main' > cmd/main.go && echo '#!/bin/sh' > install/install.sh && echo '#!/bin/sh' > git-hooks/pre-receive && echo '#!/bin/sh' > kernel/modprobe && "+
				"echo '[Unit]' > systemd/a.service && echo 'u x' > sysusers.d/agentbox.conf && echo 'd /x' > tmpfiles.d/agentbox.conf && echo L > LICENSE && "+
				"git add . && git commit -qm base")
			sh(t, dir, c.change)
			t.Chdir(dir)
			got, err := inputs()
			if c.refused == "" {
				if err != nil || !reflect.DeepEqual(got, want) {
					t.Errorf("inputs() = %v, %v; want %v", got, err, want)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), c.refused) {
				t.Errorf("inputs() = %v, %v; want an error naming %s", got, err, c.refused)
			}
		})
	}
}

// noticed are the module paths a THIRD-PARTY-NOTICES has a license file for, in order.
func noticed(b []byte) []string {
	var out []string
	for _, m := range regexp.MustCompile(`(?m)^==== (\S+) \S+: (?i:licen[cs]e|copying)\S* ====$`).FindAllSubmatch(b, -1) {
		out = append(out, string(m[1]))
	}
	return slices.Compact(out)
}

// linked are the module paths hack/testdata/modules.txt lists for any of platforms, in path order.
func linked(t *testing.T, platforms ...string) []string {
	b, err := os.ReadFile("hack/testdata/modules.txt")
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, l := range strings.Split(string(b), "\n") {
		f := strings.Fields(l)
		if len(f) != 3 || strings.HasPrefix(l, "#") {
			continue
		}
		if f[2] == "all" || slices.ContainsFunc(platforms, func(p string) bool { return slices.Contains(strings.Split(f[2], ","), p) }) {
			out = append(out, f[0])
		}
	}
	if len(out) == 0 {
		t.Fatalf("hack/testdata/modules.txt lists no module for %v", platforms)
	}
	return out
}
