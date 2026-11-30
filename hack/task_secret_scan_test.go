package hack

import (
	"encoding/base64"
	"encoding/hex"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"agentbox/internal/task"
)

// scanMounts is task-secret-scan.sh's MOUNTS table: mount point, type, root glob, mode, from.
func scanMounts(t *testing.T) [][]string {
	src, err := os.ReadFile("task-secret-scan.sh")
	if err != nil {
		t.Fatal(err)
	}
	m := regexp.MustCompile(`(?s)\nMOUNTS='\n(.*?)\n'\n`).FindSubmatch(src)
	if m == nil {
		t.Fatal("task-secret-scan.sh: no MOUNTS table")
	}
	var rows [][]string
	for _, l := range strings.Split(string(m[1]), "\n") {
		f := strings.Fields(l)
		if len(f) != 5 || !slices.Contains([]string{"argv", "argv?", "podman", "podman?"}, f[4]) || f[3] != "ro" && f[3] != "rw" {
			t.Fatalf("task-secret-scan.sh: bad MOUNTS row %q", l)
		}
		rows = append(rows, f)
	}
	return rows
}

// TestTaskSecretScanMounts holds the scan's MOUNTS table to task.Argv: each mount the launch gives a task, and only
// those, is an argv row with the same mode, so a mount added to task.go fails here until the scan expects it. The
// stub image's host /usr mounts are argv? rows: the full task image has none.
func TestTaskSecretScanMounts(t *testing.T) {
	usr := task.HostUsr()
	a := task.Argv(task.Spec{Task: "task_01TEST", Agent: "gt", UID: 70001, GID: 70001, Runtime: time.Minute, Workspace: "/ws",
		Seccomp: "/s.json", Image: "img", HostUsr: usr, Witness: "/w"})
	got := map[string]string{}
	flags := []string{"-v", "--volume", "--tmpfs", "--mount"}
	for i := 0; i < len(a); i++ {
		v, val := a[i], ""
		if k, x, ok := strings.Cut(v, "="); ok && slices.Contains(flags, k) { // --volume=SRC:DST and the like
			v, val = k, x
		} else if slices.Contains(flags, v) && i+1 < len(a) {
			i++
			val = a[i]
		}
		switch v {
		case "--read-only":
			got["/"] = "ro"
		case "--tmpfs":
			got[strings.Split(val, ":")[0]] = "rw"
		case "--mount":
			d, mode := "", "rw"
			for _, o := range strings.Split(val, ",") {
				if k, x, _ := strings.Cut(o, "="); slices.Contains([]string{"destination", "dst", "target"}, k) {
					d = x
				} else if o == "ro" || o == "readonly" || o == "readonly=true" {
					mode = "ro"
				}
			}
			got[d] = mode
		case "-v", "--volume":
			f := strings.Split(val, ":")
			mode := "rw"
			if len(f) == 3 && f[2] == "ro" {
				mode = "ro"
			}
			got[f[1]] = mode
		}
	}
	want := map[string]string{}
	for _, r := range scanMounts(t) {
		switch r[4] {
		case "argv":
			want[r[0]] = r[3]
		case "argv?":
			if slices.Contains(usr, r[0]) {
				want[r[0]] = r[3]
			}
		}
	}
	for p, m := range got {
		if want[p] != m {
			t.Errorf("task.Argv mounts %s %s, task-secret-scan.sh's MOUNTS has %q", p, m, want[p])
		}
	}
	for p := range want {
		if _, ok := got[p]; !ok {
			t.Errorf("task-secret-scan.sh's MOUNTS has %s, which task.Argv does not mount", p)
		}
	}
}

// TestTaskSecretScan runs task-secret-scan.sh under dash on a fake task tree (TSS_ROOT): a mountinfo with every
// expected mount passes, and one with an extra, missing, moved, read-write or repeated mount fails. With a needles
// file, each needle is found raw, in hex and in base64 or base64url at each offset, in files, in a podman mask and in
// a process's environ or cmdline, but not in the needles file itself or in the rest of /proc; and no command the scan
// ran had a needle in its argv.
func TestTaskSecretScan(t *testing.T) {
	dash, err := exec.LookPath("dash")
	if err != nil {
		t.Skip("dash not installed")
	}
	script, err := filepath.Abs("task-secret-scan.sh")
	if err != nil {
		t.Fatal(err)
	}
	// one mountinfo line per row, a real-looking one for each glob
	var mi []string
	for i, r := range scanMounts(t) {
		if r[4] == "argv?" || r[4] == "podman?" {
			continue
		}
		root := strings.NewReplacer("*/", "/@gen-1/", "task_*", "task_01TEST", "/*", "/gt").Replace(r[2])
		mi = append(mi, strings.Join([]string{"1" + strings.Repeat("0", i), "1", "0:1", root, r[0], r[3] + ",nosuid", "shared:1", "-", r[1], "src", "rw"}, " "))
	}
	mi = append(mi, "900 1 0:30 / /proc/acpi ro,relatime - tmpfs tmpfs ro") // an optional mask
	mi0 := strings.Join(mi, "\n") + "\n"
	// each tool the scan runs logs its argv first, and is otherwise the real one
	bin := t.TempDir()
	log := filepath.Join(bin, "argv.log")
	for _, tool := range []string{"grep", "od", "base64", "cut", "tr", "wc"} {
		p, err := exec.LookPath(tool)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(bin, tool), []byte("#!/bin/sh\nprintf '%s\\n' \"$0 $*\" >> "+log+"\nexec "+p+" \"$@\"\n"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	run := func(t *testing.T, mountinfo string, files map[string]string, args ...string) (string, int) {
		t.Helper()
		root := t.TempDir()
		files["proc/self/mountinfo"] = mountinfo
		for p, c := range files {
			mode := os.FileMode(0o644)
			if q, ok := strings.CutPrefix(p, "!"); ok { // a file the scan can't read
				p, mode = q, 0
			}
			p = filepath.Join(root, p)
			if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(p, []byte(c), mode); err != nil {
				t.Fatal(err)
			}
		}
		c := exec.Command(dash, append([]string{script}, args...)...)
		c.Env = append(os.Environ(), "TSS_ROOT="+root)
		if len(args) > 0 { // the needle half runs the tools; on macOS each exec of a new script is slow
			c.Env = append(c.Env, "PATH="+bin+":"+os.Getenv("PATH"))
		}
		out, err := c.CombinedOutput()
		code := 0
		if e, ok := err.(*exec.ExitError); ok {
			code = e.ExitCode()
		} else if err != nil {
			t.Fatal(err)
		}
		argv, _ := os.ReadFile(log)
		for _, n := range needles {
			for _, f := range forms(n) {
				if strings.Contains(string(argv), f) || strings.Contains(string(out), f) {
					t.Errorf("a form of needle %q is in an argv or in the output:\n%s\n%s", n, argv, out)
				}
			}
		}
		return strings.ReplaceAll(string(out), root, "R"), code
	}

	t.Run("mounts", func(t *testing.T) {
		for _, c := range []struct {
			name, mountinfo, want string
			code                  int
		}{
			{"clean", mi0, "clean: ", 0},
			{"extra", mi0 + "901 1 0:31 /credentials /run/secrets ro - tmpfs tmpfs rw\n",
				"mount /run/secrets tmpfs /credentials ro: not one of the task's mounts", 1},
			{"missing", regexp.MustCompile(`(?m)^.* /workspace .*\n`).ReplaceAllString(mi0, ""), "mount /workspace: missing", 1},
			{"moved", strings.Replace(mi0, "/@gen-1/workspaces/gt /workspace", "/@gen-1/control /workspace", 1),
				"mount /workspace btrfs /@gen-1/control rw,nosuid: not one of the task's mounts", 1},
			{"writable", strings.Replace(mi0, " /opt/agentbox/exports ro,", " /opt/agentbox/exports rw,", 1),
				"mount /opt/agentbox/exports btrfs /@gen-1/control/exports/gt rw,nosuid: not one of the task's mounts", 1},
			{"twice", mi0 + "902 1 0:32 / /tmp rw - tmpfs tmpfs rw\n", "mount /tmp tmpfs /: a second mount at this mount point", 1},
		} {
			out, code := run(t, c.mountinfo, map[string]string{})
			if code != c.code || !strings.Contains(out, c.want) {
				t.Errorf("%s: exit %d, want %d and %q:\n%s", c.name, code, c.code, c.want, out)
			}
		}
	})

	t.Run("needles", func(t *testing.T) {
		n1, n2 := needles[0], needles[1]
		files := map[string]string{
			"workspace/.needles":         n1 + "\n" + n2 + "\n",
			"workspace/src/a.go":         "package a // " + n1,                            // raw
			"home/agent/.config/x.json":  `{"auth":"` + b64(".."+n2+"tail", false) + `"}`, // base64 at offset 2, inside longer text
			"etc/basic":                  "Authorization: Basic " + b64("u:"+n1, false),   // offset 2
			"dev/shm/blob":               b64("x"+n1+"y", true),                           // base64url at offset 1
			"var/tmp/h":                  strings.ToUpper(hex.EncodeToString([]byte(n2))),
			"usr/share/doc/h":            "id " + hex.EncodeToString([]byte(n1)) + " end",
			"opt/agentbox/exports/b":     b64(n2, false), // offset 0
			"proc/acpi/leak":             n2,             // in a podman mask, which the mountinfo lists
			"proc/7/environ":             "HOME=/home/agent\x00KEY=" + n1 + "\x00",
			"proc/8/cmdline":             "curl\x00-H\x00x-api-key: " + n2 + "\x00",
			"proc/9/status":              n1,                        // not environ or cmdline
			"sys/kernel/x":               n1,                        // /sys is not walked
			"workspace/clean.txt":        "nothing here " + n1[:10], // a part of a needle is no hit
			"run/agentbox/llm/notes.txt": "",
			"home/agent/.netrc":          "machine github.com password ghp_canary",
		}
		out, code := run(t, mi0, files, "/workspace/.needles")
		var hits []string
		for _, l := range strings.Split(out, "\n") {
			if h, ok := strings.CutPrefix(l, "hit "); ok {
				hits = append(hits, h)
			}
		}
		slices.Sort(hits)
		want := []string{"R/dev/shm/blob", "R/etc/basic", "R/home/agent/.config/x.json", "R/opt/agentbox/exports/b",
			"R/proc/7/environ", "R/proc/8/cmdline", "R/proc/acpi/leak", "R/usr/share/doc/h", "R/var/tmp/h", "R/workspace/src/a.go"}
		if code != 1 || !slices.Equal(hits, want) || !strings.Contains(out, "FAIL: 10 findings") {
			t.Errorf("exit %d, hits %q, want 1 and %q:\n%s", code, hits, want, out)
		}
		clean := map[string]string{"workspace/.needles": n1 + "\n", "home/agent/x": "nothing", "proc/1/environ": "HOME=/home/agent\x00", "proc/acpi/x": ""}
		if out, code := run(t, mi0, clean, "/workspace/.needles"); code != 0 || !strings.Contains(out, "clean: ") || !strings.Contains(out, "1 needle(s)") {
			t.Errorf("clean tree: exit %d, want 0 and clean:\n%s", code, out)
		}
		if os.Geteuid() != 0 { // root reads a mode 000 file
			// a file no task process can read is skipped and counted; a process's environ the scan can't read is a finding
			clean["!home/agent/locked"] = n1
			if out, code := run(t, mi0, clean, "/workspace/.needles"); code != 0 || !strings.Contains(out, "; 1 unreadable paths skipped") {
				t.Errorf("an unreadable file: exit %d, want 0 and 1 unreadable:\n%s", code, out)
			}
			clean["!proc/5/environ"] = n1
			if out, code := run(t, mi0, clean, "/workspace/.needles"); code != 1 || !strings.Contains(out, "error R/proc/5/environ: Permission denied") {
				t.Errorf("an unreadable environ: exit %d, want 1 and its error:\n%s", code, out)
			}
		}
		for _, c := range []struct{ name, needles, want string }{
			{"short", "short-needle\n", "shorter than 16 bytes"},
			{"empty line", n1 + "\n\n", "shorter than 16 bytes"},
			{"no needle", "", "holds no needle"},
		} {
			if out, code := run(t, mi0, map[string]string{"workspace/.needles": c.needles}, "/workspace/.needles"); code != 2 || !strings.Contains(out, c.want) {
				t.Errorf("%s: exit %d, want 2 and %q:\n%s", c.name, code, c.want, out)
			}
		}
		if out, code := run(t, mi0, map[string]string{}, "/workspace/missing"); code != 2 {
			t.Errorf("a missing needles file: exit %d, want 2:\n%s", code, out)
		}
	})
}

var needles = []string{"fake-gate-needle-one-0123456789abcdef", "fake-gate-needle-two+/=:0123456789"}

func b64(s string, url bool) string {
	if url {
		return base64.URLEncoding.EncodeToString([]byte(s))
	}
	return base64.StdEncoding.EncodeToString([]byte(s))
}

// forms are the strings the scan must never pass on: the needle and its hex and base64 forms at offset 0.
func forms(n string) []string {
	return []string{n, hex.EncodeToString([]byte(n)), strings.ToUpper(hex.EncodeToString([]byte(n))), b64(n, false)[:16], b64(n, true)[:16]}
}
