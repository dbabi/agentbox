package hack

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// TestGuestLogVerbatim runs every gate's read loop over the box's output, guest() in most gates, under sh: the shell
// the gates run in, bash in POSIX mode on macOS and dash on Linux. Each line that is not a PASS or FAIL line reaches the
// gate log as the box printed it. echo there turned an escaped name, such as the attach gate's OSC 52 path that rootd
// prints as \x1b]52;c;ZXZpbA==\a, back into the terminal controls it stood for, and dropped a backslash of \\ (#502).
func TestGuestLogVerbatim(t *testing.T) {
	sh, err := exec.LookPath("sh")
	if err != nil {
		t.Fatal(err)
	}
	box := []string{`x\x1b]52;c;ZXZpbA==\a`, `a\\b \033[2J \c cut`, "-n", "-e", "\t tab and  spaces \\t ", "fails=0"}
	in := strings.Join(box, "\n") + "\nPASS a check\nFAIL another check\n"
	loop := regexp.MustCompile(`(?m)^ *while IFS= read -r l; do case \$l in .* esac; done <"\$VM/guest\.out"$`)
	passFail := regexp.MustCompile(`^PASS (.* )?a check\nFAIL (.* )?another check\n$`) // pending-gate.sh names its stage
	files, err := filepath.Glob("*.sh")
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, f := range files {
		src, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		loops := loop.FindAll(src, -1)
		if reads := strings.Count(string(src), `<"$VM/guest.out"`); reads != len(loops) {
			t.Errorf("%s: %d loops read guest.out, and %d of them have the form this test runs", f, reads, len(loops))
		}
		for _, l := range loops {
			n++
			dir := t.TempDir()
			if err := os.WriteFile(filepath.Join(dir, "guest.out"), []byte(in), 0o644); err != nil {
				t.Fatal(err)
			}
			script := "VM=" + dir + " LOG=" + dir + "/log OUT=" + dir + "/out\nlog() { printf '%s\\n' \"$*\" >> \"$OUT\"; }\n" + string(l) + "\n"
			if out, err := exec.Command(sh, "-c", script).CombinedOutput(); err != nil {
				t.Fatalf("%s: %v\n%s", f, err, out)
			}
			got, _ := os.ReadFile(filepath.Join(dir, "log"))
			if want := strings.Join(box, "\n") + "\n"; string(got) != want {
				t.Errorf("%s: the gate log holds\n%q\nwant the box's lines byte for byte\n%q", f, got, want)
			}
			if b, _ := os.ReadFile(filepath.Join(dir, "out")); !passFail.Match(b) {
				t.Errorf("%s: the PASS and FAIL lines did not reach log(): %q", f, b)
			}
		}
	}
	if n == 0 {
		t.Fatal("no read loop over guest.out found in hack/*.sh")
	}
}

// systemctl is-active A B ends with 0 when one of the two is active, and is-enabled does the same, so a check that wants both asks
// for each by itself (#1022). A ! before the call holds only if none of them is, and what reads the words sees one for each unit.
func TestGatesAskForEachUnit(t *testing.T) {
	var files []string
	for _, p := range []string{"*.sh", "*/*.sh"} {
		fs, err := filepath.Glob(p)
		if err != nil {
			t.Fatal(err)
		}
		files = append(files, fs...)
	}
	inner := regexp.MustCompile(`\$\(\([^()]*\)\)|\$\([^()]*\)`) // one word, and what it runs is read
	call := regexp.MustCompile(`(! *)?systemctl(?: +-\S+)* +is-(?:active|enabled)((?: +[^\s;|&()"']+)*)( *\|)?`)
	n := 0
	for _, f := range files {
		src, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		for i, l := range strings.Split(string(src), "\n") {
			for _, m := range call.FindAllStringSubmatch(inner.ReplaceAllString(l, "x"), -1) {
				n++
				units := slices.DeleteFunc(strings.Fields(m[2]), func(w string) bool { return strings.HasPrefix(w, "-") || strings.Contains(w, ">") })
				if m[1] == "" && m[3] == "" && len(units) > 1 {
					t.Errorf("%s:%d: %q passes with only one of them up", f, i+1, m[0])
				}
			}
		}
	}
	if n < 200 {
		t.Errorf("only %d calls found in hack/", n)
	}
}

// A gate's own shell takes the script that it runs on its VM as text, so a slip in one shows only there, once an install
// is done. sh parses each of them here.
func TestGuestScriptsParse(t *testing.T) {
	files, err := filepath.Glob("*-gate.sh")
	if err != nil {
		t.Fatal(err)
	}
	doc := regexp.MustCompile(`(?ms)<<'EOF'[^\n]*\n(.*?)^EOF$`)
	n := 0
	for _, f := range files {
		src, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range doc.FindAllSubmatchIndex(src, -1) {
			n++
			sh := exec.Command("sh", "-n")
			sh.Stdin = bytes.NewReader(src[m[2]:m[3]])
			if out, err := sh.CombinedOutput(); err != nil {
				t.Errorf("%s: the script after line %d: %v\n%s", f, bytes.Count(src[:m[2]], []byte("\n")), err, out)
			}
		}
	}
	if n < 400 {
		t.Errorf("only %d scripts found in hack/*-gate.sh", n)
	}
}
