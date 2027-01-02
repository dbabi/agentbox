package hack

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"agentbox/internal/taskrun"
)

// TestGateBootMode expands gate.sh's first check block the way the host does, under dash with a fake vm.sh that
// answers with a boot_id: the block must still see the boot mode, so a BIOS gate checks "no EFI" and a UEFI gate
// checks Secure Boot and the kernel signatures. (BOOT once held the boot_id here, and every BIOS gate failed on mokutil.)
func TestGateBootMode(t *testing.T) {
	dash, err := exec.LookPath("dash")
	if err != nil {
		t.Skip("dash not installed")
	}
	src, err := os.ReadFile("gate.sh")
	if err != nil {
		t.Fatal(err)
	}
	// from the boot wait through the first check block, which the host expands and pipes to vmroot
	m := regexp.MustCompile(`(?s)\nbooted\(\) \{.*?\nEOF\n`).Find(src)
	if m == nil {
		t.Fatal("booted() and the first check block not found in gate.sh")
	}
	root := t.TempDir()
	os.MkdirAll(filepath.Join(root, "hack"), 0o755)
	os.WriteFile(filepath.Join(root, "hack", "vm.sh"), []byte("#!/bin/sh\n[ \"$1\" = ssh ] && echo 6c1f2b9e-4d3a-4c55-9f0e-0a1b2c3d4e5f\n"), 0o755)
	for _, mode := range []string{"bios", "uefi"} {
		block := filepath.Join(root, "block-"+mode)
		script := `SLOW=1 SB=1 ENC=none DRV=" ahci" WD=x WDID=x SER=X TANG_URL=x OUT=/dev/null VM=. BOOT=` + mode + "\n" +
			`die() { echo "$*" >&2; exit 1; }; vmroot() { cat > "` + block + `"; }` + string(m)
		c := exec.Command(dash, "-euc", script)
		c.Dir = root
		if out, err := c.CombinedOutput(); err != nil {
			t.Fatalf("%s: %v\n%s", mode, err, out)
		}
		b, _ := os.ReadFile(block)
		for _, want := range []string{`if [ "` + mode + `" = bios ]; then`, `[ "` + mode + `" = bios ] || check "shim accepts every kernel`} {
			if !strings.Contains(string(b), want) {
				t.Errorf("%s: the check block lacks %q", mode, want)
			}
		}
	}
}

// TestGateSlow: gate.sh's factor on its waits, and the watchdog it expects, for the VM that vm.sh starts on each kind of host.
// An arm64 Linux machine emulates its VM (#1161), which is the slowest.
func TestGateSlow(t *testing.T) {
	dash, err := exec.LookPath("dash")
	if err != nil {
		t.Skip("dash not installed")
	}
	src, err := os.ReadFile("gate.sh")
	if err != nil {
		t.Fatal(err)
	}
	vm, err := filepath.Abs("vm.sh")
	if err != nil {
		t.Fatal(err)
	}
	m := regexp.MustCompile(`(?m)^case \$BOOT in uefi\) SLOW=1 (?:.*\n)+?case \$BOOT/\$\(uname .*\n`).Find(src)
	if m == nil {
		t.Fatal("no lines that set SLOW in gate.sh")
	}
	for _, c := range []struct{ host, boot, want string }{
		{"Darwin arm64", "uefi", "1 softdog"},
		{"Darwin arm64", "bios", "5 i6300esb"},
		{"Linux x86_64", "uefi", "5 i6300esb"},
		{"Linux aarch64", "uefi", "20 softdog"},
	} {
		root := t.TempDir()
		b, err := os.ReadFile(vm)
		if err != nil {
			t.Fatal(err)
		}
		os.MkdirAll(filepath.Join(root, "hack"), 0o755)
		os.WriteFile(filepath.Join(root, "hack", "vm.sh"), b, 0o755)
		os.WriteFile(filepath.Join(root, "uname"), []byte("#!/bin/sh\necho "+c.host+"\n"), 0o755)
		cmd := exec.Command(dash, "-euc", "MODE=none BOOT="+c.boot+"\n"+string(m)+`echo "$SLOW $WD"`)
		cmd.Dir = root
		cmd.Env = append(os.Environ(), "PATH="+root+":"+os.Getenv("PATH"))
		if out, err := cmd.CombinedOutput(); err != nil || string(out) != c.want+"\n" {
			t.Errorf("%s, %s: %q (%v), want %q", c.host, c.boot, out, err, c.want)
		}
	}
}

// TestGateSecondInstallNote: when vm.sh had to install a second time (#891), gate.sh's results start with a line that says
// so, and otherwise they start empty, whatever an earlier gate left there.
func TestGateSecondInstallNote(t *testing.T) {
	dash, err := exec.LookPath("dash")
	if err != nil {
		t.Skip("dash not installed")
	}
	src, err := os.ReadFile("gate.sh")
	if err != nil {
		t.Fatal(err)
	}
	m := regexp.MustCompile(`(?s)\nhack/vm\.sh install "\$SEED"\n(.*?)hack/vm\.sh boot &\n`).FindSubmatch(src)
	if m == nil {
		t.Fatal("the lines between the install and the first boot not found in gate.sh")
	}
	for _, second := range []bool{false, true} {
		vm := t.TempDir()
		out := filepath.Join(vm, "gate-none.txt")
		os.WriteFile(out, []byte("PASS an earlier gate's\n"), 0o644)
		if second {
			os.WriteFile(filepath.Join(vm, "gate-first-install.log"), nil, 0o644)
		}
		c := exec.Command(dash, "-euc", string(m[1]))
		c.Env = append(os.Environ(), "VM="+vm, "OUT="+out)
		said, err := c.CombinedOutput()
		b, _ := os.ReadFile(out)
		if noted := strings.HasPrefix(string(b), "NOTE a package download stopped the first install"); err != nil || noted != second || string(b) != string(said) || !second && len(b) != 0 {
			t.Errorf("second install %v: %v, prints %q, results %q", second, err, said, b)
		}
	}
}

// TestGateUnwritten runs gate.sh's check of a disk that nothing may write to, under dash, on real qcow2 images: a fresh
// image passes, and an image the guest wrote fails, a Write Zeroes ("data": false) included, as does one qemu-img can't read.
func TestGateUnwritten(t *testing.T) {
	dash, err := exec.LookPath("dash")
	if err != nil {
		t.Skip("dash not installed")
	}
	for _, b := range []string{"qemu-img", "qemu-io"} {
		if _, err := exec.LookPath(b); err != nil {
			t.Skip(b + " not installed")
		}
	}
	src, err := os.ReadFile("gate.sh")
	if err != nil {
		t.Fatal(err)
	}
	fn := regexp.MustCompile(`(?s)\nunwritten\(\) \{.*?\n\}\n`).Find(src)
	if fn == nil {
		t.Fatal("unwritten() not found in gate.sh")
	}
	for _, c := range []struct {
		name, io string // qemu-io command on disk2.qcow2; "" leaves it fresh, "-" removes it
		pass     bool
	}{
		{"fresh", "", true},
		{"zero write", "write -z 0 64k", false},
		{"data write of zeros", "write -P 0 0 64k", false},
		{"data write", "write -P 0xab 1M 4k", false},
		{"discard of nothing written", "discard 0 64k", true},
		{"missing", "-", false},
	} {
		dir := t.TempDir()
		for _, d := range []string{"disk", "disk2"} {
			if out, err := exec.Command("qemu-img", "create", "-q", "-f", "qcow2", filepath.Join(dir, d+".qcow2"), "40G").CombinedOutput(); err != nil {
				t.Fatalf("qemu-img create: %v\n%s", err, out)
			}
		}
		switch c.io {
		case "":
		case "-":
			os.Remove(filepath.Join(dir, "disk2.qcow2"))
		default:
			if out, err := exec.Command("qemu-io", "-f", "qcow2", "-c", c.io, filepath.Join(dir, "disk2.qcow2")).CombinedOutput(); err != nil {
				t.Fatalf("qemu-io %s: %v\n%s", c.io, err, out)
			}
		}
		cmd := exec.Command(dash, "-c", "VM=. n=0"+string(fn)+"unwritten disk disk2; echo n=$n")
		cmd.Dir = dir
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("%s: %v\n%s", c.name, err, out)
		}
		want := "PASS disk2.qcow2 never written"
		if !c.pass {
			want = "FAIL disk2.qcow2 written or unreadable"
		}
		if !strings.Contains(string(out), "PASS disk.qcow2 never written") || !strings.Contains(string(out), want) {
			t.Errorf("%s: want %q\n%s", c.name, want, out)
		}
	}
}

// cliPins is what is wrong with the agent CLIs that the gate scripts in dir put on a box (TestCLIPins).
func cliPins(dir string) []string {
	out, err := exec.Command("sh", "-c", `. "$0/clis.sh"; echo "$CLAUDE $CODEX $OPENCODE"
for a in arm64 amd64; do for c in claude codex opencode; do cli_file "$(cli_spec $c $a)"; done; done`, dir).Output()
	f := strings.Fields(string(out))
	if err != nil || len(f) != 9 {
		return []string{fmt.Sprintf("clis.sh gives %q (%v), want three versions and six packages", out, err)}
	}
	var errs []string
	for i, c := range []string{"claude", "codex", "opencode"} {
		if (taskrun.CLISeen{CLI: c, Version: f[i]}).Below() {
			errs = append(errs, fmt.Sprintf("clis.sh pins %s %s, below its floor %s", c, f[i], taskrun.CLIFloors[c]))
		}
	}
	sums, _ := os.ReadFile(filepath.Join(dir, "SHA256SUMS"))
	for _, p := range f[3:] {
		if !regexp.MustCompile(`(?m)^[0-9a-f]{64}  ` + regexp.QuoteMeta(p) + `$`).Match(sums) {
			errs = append(errs, "SHA256SUMS has no "+p)
		}
	}
	gates, _ := filepath.Glob(filepath.Join(dir, "*-gate.sh"))
	for _, g := range gates {
		if src, _ := os.ReadFile(g); bytes.Contains(src, []byte("npm pack --")) {
			errs = append(errs, filepath.Base(g)+" fetches a package itself, not with clis.sh")
		}
	}
	return errs
}

// TestCLIPins: every gate that runs a real agent CLI takes it from clis.sh, whose versions SHA256SUMS holds for both
// architectures. cli-gate.sh checks the instructions canary and the tool list against that pin (#120), so a Claude Code
// bump that skips it fails there. No pin is below its CLI's floor (taskrun.CLIFloors, #122), as no task would run it.
func TestCLIPins(t *testing.T) {
	for _, e := range cliPins(".") {
		t.Error(e)
	}
	for _, c := range []struct {
		name     string
		files    []string // to change
		from, to string
		wants    string // in cliPins' errors
	}{
		{"a gate with a package of its own", []string{"attach-gate.sh"}, "cli_copy claude", "npm pack --silent", "attach-gate.sh fetches a package itself"},
		{"a version that nobody pinned", []string{"clis.sh"}, "2.1.330", "2.1.331", "SHA256SUMS has no anthropic-ai-claude-code-linux-arm64-2.1.331.tgz"},
		{"no amd64 Codex", []string{"SHA256SUMS"}, "0.171.0-linux-x64", "0.170.0-linux-x64", "SHA256SUMS has no openai-codex-0.171.0-linux-x64.tgz"},
		{"Claude Code 2.1.0", []string{"clis.sh", "SHA256SUMS"}, "2.1.330", "2.1.0", "claude 2.1.0, below its floor"},
		{"Codex 0.1.0", []string{"clis.sh", "SHA256SUMS"}, "0.171.0", "0.1.0", "codex 0.1.0, below its floor"},
		{"opencode 2.2.6", []string{"clis.sh", "SHA256SUMS"}, "2.6.6", "2.2.6", "opencode 2.2.6, below its floor"},
	} {
		dir := t.TempDir()
		for _, f := range []string{"clis.sh", "attach-gate.sh", "SHA256SUMS"} {
			b, err := os.ReadFile(f)
			if err != nil {
				t.Fatal(err)
			}
			if slices.Contains(c.files, f) {
				b = []byte(strings.ReplaceAll(string(b), c.from, c.to))
			}
			os.WriteFile(filepath.Join(dir, f), b, 0o644)
		}
		if errs := cliPins(dir); !strings.Contains(strings.Join(errs, "\n"), c.wants) {
			t.Errorf("%s: cliPins gives %q, want an error with %q", c.name, errs, c.wants)
		}
	}
}

// A gate hands script text to its VM with printf. sh is dash on a Linux host, and dash's echo reads backslashes: the \1 in
// a sed program reaches the VM as the byte 1, and the gate fails on amd64 only.
func TestGatesPrintScriptText(t *testing.T) {
	gates, err := filepath.Glob("*-gate.sh")
	if err != nil {
		t.Fatal(err)
	}
	text := `"\$(\w+|@)"[^|]*\| *(root|guest)\b` // a variable's text, and what follows it, into root or guest
	good, bad := regexp.MustCompile(`printf '%s\\n'[^|]*`+text), regexp.MustCompile(`echo `+text)
	n := 0
	for _, g := range gates {
		b, err := os.ReadFile(g)
		if err != nil {
			t.Fatal(err)
		}
		for i, l := range strings.Split(string(b), "\n") {
			if good.MatchString(l) {
				n++
			}
			if bad.MatchString(l) {
				t.Errorf("%s:%d: echo of a variable in the text for the VM, want printf '%%s\\n': %s", g, i+1, l)
			}
		}
	}
	if n < 30 {
		t.Errorf("found %d lines that pipe a variable's text to a VM, want 30 or more: has root() or guest() another name?", n)
	}
}

// host-gates.yml installs one box with the sockets gate and runs the firewall gate's checks on it, so its install must
// seed the --ssh-from prefixes those checks expect: the ones fw-gate.sh's own install seeds, SSH_FROM.
func TestHostGatesSSHFrom(t *testing.T) {
	fw, err := os.ReadFile("fw-gate.sh")
	if err != nil {
		t.Fatal(err)
	}
	wf, err := os.ReadFile("../.github/workflows/host-gates.yml")
	if err != nil {
		t.Fatal(err)
	}
	want := regexp.MustCompile(`(?m)^SSH_FROM="([^"]+)"$`).FindSubmatch(fw)
	got := regexp.MustCompile(`(?m)^ +- run: hack/sockets-gate\.sh bios install check\n +env:.*\n +SEED_SSH_FROM: '([^']+)'$`).FindSubmatch(wf)
	if want == nil || got == nil {
		t.Fatal("no SSH_FROM in fw-gate.sh, or no SEED_SSH_FROM on host-gates.yml's install step")
	}
	if string(got[1]) != string(want[1]) {
		t.Errorf("host-gates.yml seeds --ssh-from %q, but fw-gate.sh's checks expect %q", got[1], want[1])
	}
}

// TestGateTangLog: vm.sh tang down deletes the Tang container and its log with it, so gate.sh saves the log first: at
// the Tang-down boots and in the exit trap, appending to .vm/gate-<tag>-tang.log, which ci.yml's bios job uploads
// (#128). Under dash with a fake podman and vm.sh: Tang up, the Tang-down step, Tang up again, then the exit trap.
func TestGateTangLog(t *testing.T) {
	dash, err := exec.LookPath("dash")
	if err != nil {
		t.Skip("dash not installed")
	}
	src, err := os.ReadFile("gate.sh")
	if err != nil {
		t.Fatal(err)
	}
	ci, err := os.ReadFile("../.github/workflows/ci.yml")
	if err != nil {
		t.Fatal(err)
	}
	fn := regexp.MustCompile(`(?m)^tang_down\(\) \{.*\}\n`).Find(src)
	cl := regexp.MustCompile(`(?s)\ncleanup\(\) \{.*?\n\}\n`).Find(src)
	if fn == nil || cl == nil {
		t.Fatal("no one-line tang_down() or no cleanup() in gate.sh")
	}
	if n := len(regexp.MustCompile(`(?m)^[^#\n]*vm\.sh tang down`).FindAll(src, -1)); n != 1 {
		t.Errorf("gate.sh runs vm.sh tang down in %d places; only tang_down may, after it saves the log", n)
	}
	root := t.TempDir()
	bin := filepath.Join(root, "bin")
	for _, d := range []string{"hack", "bin", ".vm"} {
		if err := os.Mkdir(filepath.Join(root, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	// n counts the containers tang up made; once tang down removes one, podman logs fails as podman does
	os.WriteFile(filepath.Join(root, "hack", "vm.sh"), []byte(`#!/bin/sh
echo "vm.sh $*" >> calls
case "$*" in "tang up") echo $(($(cat n 2>/dev/null || echo 0) + 1)) > n; touch up ;; "tang down") rm up ;; esac
`), 0o755)
	os.WriteFile(filepath.Join(bin, "podman"), []byte(`#!/bin/sh
for a; do :; done
echo "podman $1 $a" >> calls
[ "$1" = logs ] && [ "$a" = agentbox-tang-3 ] && [ -e up ] || { echo "Error: no container with name or ID \"$a\" found" >&2; exit 125; }
echo "tangd $(cat n): GET /adv => 200"; echo "tangd $(cat n): POST /rec/x => 200" >&2
`), 0o755)
	script := "VM=" + filepath.Join(root, ".vm") + " TAG=tpm2+tang-bios ENC=tpm2+tang SRV= LSN= TYPIST= AGENTBOX_VM_ID=3\n" +
		string(fn) + string(cl) + "hack/vm.sh tang up\ntang_down\nhack/vm.sh tang up\ncleanup\n"
	c := exec.Command(dash, "-euc", script)
	c.Dir, c.Env = root, append(os.Environ(), "PATH="+bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	if out, err := c.CombinedOutput(); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	calls, _ := os.ReadFile(filepath.Join(root, "calls"))
	if want := "vm.sh tang up\npodman logs agentbox-tang-3\nvm.sh tang down\nvm.sh tang up\npodman logs agentbox-tang-3\nvm.sh tang down\n"; string(calls) != want {
		t.Errorf("calls:\n%s\nwant:\n%s", calls, want)
	}
	logs, _ := filepath.Glob(filepath.Join(root, ".vm", "*"))
	if len(logs) != 1 || filepath.Base(logs[0]) != "gate-tpm2+tang-bios-tang.log" {
		t.Fatalf("gate.sh wrote %q, want only .vm/gate-tpm2+tang-bios-tang.log", logs)
	}
	b, _ := os.ReadFile(logs[0])
	if want := "tangd 1: GET /adv => 200\ntangd 1: POST /rec/x => 200\ntangd 2: GET /adv => 200\ntangd 2: POST /rec/x => 200\n"; string(b) != want {
		t.Errorf("the Tang log holds:\n%s\nwant both containers' stdout and stderr:\n%s", b, want)
	}
	job := regexp.MustCompile(`(?m)^  bios:\n(?:(?:    .*)?\n)*`).Find(ci)
	up := false
	for _, g := range regexp.MustCompile(`(?m)^            (\.vm/\S+)$`).FindAllSubmatch(job, -1) {
		if ok, _ := filepath.Match(string(g[1]), ".vm/gate-tpm2+tang-bios-tang.log"); ok {
			up = true
		}
	}
	if !up {
		t.Error("ci.yml's bios job does not upload .vm/gate-tpm2+tang-bios-tang.log")
	}
}

// TestSuites holds hack/suites.json, the list of VM suites that gates.yml runs and that a milestone's last test run takes,
// to the gate scripts: every mode and stage that a script's usage line names is in a suite, so no check is left out of
// both. release is a stage for working on a box, uefi and bios pick the VM (gates.yml's is the default, uefi), and
// apply-gate.sh's install stage runs gate.sh in its own mode, tpm2 among them.
func TestSuites(t *testing.T) {
	b, err := os.ReadFile("suites.json")
	if err != nil {
		t.Fatal(err)
	}
	var suites []struct {
		Name, Run string
		Fails     *string // why gates.yml's weekly run leaves it out: the open issue that fails it on GitHub's runners, or time bounds that need an idle host
	}
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	if err := d.Decode(&suites); err != nil {
		t.Fatal(err)
	}
	names, runs := map[string]bool{}, map[string][]string{}
	for _, s := range suites {
		if names[s.Name] || !regexp.MustCompile(`^[a-z0-9-]+$`).MatchString(s.Name) {
			t.Errorf("suite name %q: used twice, or not of a-z, 0-9 and -", s.Name)
		}
		names[s.Name] = true
		if s.Fails != nil && !regexp.MustCompile(`^(#[0-9]+|time bounds)$`).MatchString(*s.Fails) {
			t.Errorf("%s fails because of %q, not an issue's number or its time bounds", s.Name, *s.Fails)
		}
		m := regexp.MustCompile(`^(?:[A-Z_]+=[a-z0-9.:]+ )*hack/([a-z0-9-]*gate\.sh)((?: [a-z0-9+-]+)*)$`).FindStringSubmatch(s.Run)
		if m == nil {
			t.Errorf("%s runs %q, not one gate script with plain arguments", s.Name, s.Run)
			continue
		}
		runs[m[1]] = append(runs[m[1]], append(strings.Fields(m[2]), "")...) // "": the script ran at all
	}
	wf, err := os.ReadFile("../.github/workflows/gates.yml")
	if err != nil {
		t.Fatal(err)
	}
	pr := regexp.MustCompile(`'pull_request' && '\^\(([a-z0-9|-]+)\)\$'`).FindSubmatch(wf)
	if pr == nil {
		t.Fatal("gates.yml picks no suites by name for a pull request")
	}
	for _, n := range strings.Split(string(pr[1]), "|") {
		if !names[n] {
			t.Errorf("gates.yml runs %s on a pull request, and no suite has that name", n)
		}
	}
	scripts, _ := filepath.Glob("*gate.sh")
	for _, f := range scripts {
		src, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		if runs[f] == nil {
			t.Errorf("%s is in no suite", f)
		}
		if fi, err := os.Stat(f); err != nil || fi.Mode()&0o111 == 0 {
			t.Errorf("%s is no executable file, so no suite can run it: %v", f, err)
		}
		usage := regexp.MustCompile("(?m)^#   hack/"+regexp.QuoteMeta(f)+" (.*)$").FindAllStringSubmatch(string(src), -1)
		if usage == nil {
			t.Errorf("%s has no usage line", f)
		}
		for _, u := range usage {
			args, _, _ := strings.Cut(u[1], "   ") // then what they do, or the default
			for _, w := range regexp.MustCompile(`[a-z][a-z0-9+-]*`).FindAllString(args, -1) {
				if !slices.Contains([]string{"uefi", "bios", "release"}, w) && !slices.Contains(runs[f], w) && f+w != "gate.shtpm2" {
					t.Errorf("%s %s is in no suite", f, w)
				}
			}
		}
	}
}
