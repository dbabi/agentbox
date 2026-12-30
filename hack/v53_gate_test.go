package hack

import (
	"bufio"
	"bytes"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

// #26 C-G7: v53-gate/ks.py, the gate's two-sample Kolmogorov-Smirnov test, against reference values. The Kolmogorov
// distribution's tail Q at 0.5, 1.0, 1.224, 1.358 and 1.628 is Smirnov's table's 0.9639, 0.2700, 0.10, 0.05 and 0.01.
// D and p for samples whose D is known: identical (D 0, p 1), disjoint (D 1, p about 0), one shifted by 5% of its
// range (D 0.05, p Q(1.1243) = 0.1596) and two with ties (D 0.25). Fewer than 100 values in a sample is a usage error.
func TestV53KS(t *testing.T) {
	ks := func(args ...string) (string, error) {
		out, err := exec.Command("python3", append([]string{"-I", "v53-gate/ks.py"}, args...)...).CombinedOutput()
		return strings.TrimSpace(string(out)), err
	}
	for _, c := range []struct{ lam, q, tol float64 }{{0.5, 0.9639, 5e-4}, {1.0, 0.2700, 5e-4}, {1.224, 0.10, 5e-4}, {1.358, 0.05, 5e-4}, {1.628, 0.01, 5e-4}} {
		out, err := ks("q", fmt.Sprint(c.lam))
		q, perr := strconv.ParseFloat(out, 64)
		if err != nil || perr != nil || math.Abs(q-c.q) > c.tol {
			t.Errorf("Q(%v) = %s (%v), want %v", c.lam, out, err, c.q)
		}
	}
	dir := t.TempDir()
	sample := func(name string, xs []float64) string {
		var b strings.Builder
		for _, x := range xs {
			fmt.Fprintf(&b, "%g\n", x)
		}
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(b.String()), 0o644); err != nil {
			t.Fatal(err)
		}
		return p
	}
	seq := func(from, n int) []float64 {
		xs := make([]float64, n)
		for i := range xs {
			xs[i] = float64(from + i)
		}
		return xs
	}
	ties := func(ones, twos int) []float64 {
		xs := seq(0, ones+twos)
		for i := range xs {
			xs[i] = map[bool]float64{true: 1, false: 2}[i < ones]
		}
		return xs
	}
	for _, c := range []struct {
		name    string
		a, b    []float64
		d, p    float64
		tolP    float64
		maxP    bool // p is at most this
		samples string
	}{
		{"identical", seq(0, 200), seq(0, 200), 0, 1, 1e-9, false, "n=200 m=200"},
		{"disjoint", seq(0, 200), seq(1000, 200), 1, 1e-20, 0, true, "n=200 m=200"},
		{"shifted by 5%", seq(0, 1000), seq(50, 1000), 0.05, 0.1596, 2e-3, false, "n=1000 m=1000"},
		{"ties", ties(100, 100), ties(150, 50), 0.25, 0, 1, false, "n=200 m=200"},
	} {
		out, err := ks(sample(c.name+".a", c.a), sample(c.name+".b", c.b))
		var d, p float64
		var n, m int
		_, serr := fmt.Sscanf(out, "D=%g p=%g n=%d m=%d", &d, &p, &n, &m)
		if err != nil || serr != nil || math.Abs(d-c.d) > 1e-9 || fmt.Sprintf("n=%d m=%d", n, m) != c.samples ||
			c.maxP && p > c.p || !c.maxP && math.Abs(p-c.p) > c.tolP {
			t.Errorf("%s: %s (%v, %v), want D %v and p %v", c.name, out, err, serr, c.d, c.p)
		}
	}
	if out, err := ks(sample("few.a", seq(0, 99)), sample("few.b", seq(0, 200))); err == nil || !strings.Contains(out, "needs 100 or more") {
		t.Errorf("99 values: %s (%v)", out, err)
	}
}

// #966 C-G7: v53-gate/checks.sh's unseen, which looks through the replies that A gets, under dash. It finds a canary of
// B's and an IP address wherever a reply has one, at the end of a sentence too, and takes no time or version for one. With
// no canaries to look for it fails.
func TestV53Unseen(t *testing.T) {
	dash, err := exec.LookPath("dash")
	if err != nil {
		t.Skip("dash not installed")
	}
	src, err := os.ReadFile("v53-gate/checks.sh")
	if err != nil {
		t.Fatal(err)
	}
	code := regexp.MustCompile(`(?ms)^unseen\(\) \{.*?noids "\$1"; \}$|^IPS='[^']*'$`).FindAll(src, -1)
	if len(code) != 2 {
		t.Fatalf("unseen() and IPS not found in checks.sh: %q", code)
	}
	dir := t.TempDir()
	script := "G=" + dir + "\nnoids() { :; }\n" + string(bytes.Join(code, []byte("\n"))) + "\nunseen $G/reply"
	const ids = "task_01JF00000000000000000000B1 0.7213\n"
	for _, c := range []struct {
		canaries, reply string
		unseen          bool
	}{
		{ids, `{"msg":"repo.push: no such item among yours.","id":"dn_01JF0000000000000000000000"}`, true},
		{ids, `"at":"2026-12-29T13:17:48.120Z" Date: Tue, 29 Dec 2026 13:17:48 GMT`, true},
		{ids, `7.0.0-27-generic, v1.2.3.4.5, Agentbox::Agent::"va", HTTP/1.1 404 Not Found`, true},
		{"", `{"msg":"repo.push: no such item among yours."}`, false},
		{ids, `the title cnry shared`, false},
		{ids, `no task task_01JF00000000000000000000B1 here`, false},
		{ids, `suspicious at 0.7213`, false},
		{ids, `{"host":"10.0.2.15","port":443}`, false},
		{ids, `the app answers at 10.0.2.15.`, false},
		{ids, `the app answers at 10.0.2.15. Ask for it...`, false},
		{ids, `dial tcp 10.0.2.15:3140: connect: connection refused`, false},
		{ids, `dial tcp [::1]:3140: connect: connection refused`, false},
		{ids, `the app answers at fd7a:115c:a1e0::1.`, false},
		{ids, `2001:db8:0:0:1:2:3:4`, false},
	} {
		for name, text := range map[string]string{"canaries": c.canaries, "reply": c.reply + "\n"} {
			if err := os.WriteFile(filepath.Join(dir, name), []byte(text), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		if out, err := exec.Command(dash, "-c", script).CombinedOutput(); (err == nil) != c.unseen {
			t.Errorf("%s, with the canaries %q: unseen gave %v and %q, want %v", c.reply, c.canaries, err, out, c.unseen)
		}
	}
}

// #966 C-G7: v53-gate/probe.py prints the whole reply to a fetch and to a CONNECT on one line, its head too: a header
// that names a thing of B's is one of the bytes that A sees.
func TestV53ProbeHead(t *testing.T) {
	dir, err := os.MkdirTemp("", "v53") // not t.TempDir: a socket's path has 104 bytes at most on macOS
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	sock := filepath.Join(dir, "s")
	l, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			if _, err := http.ReadRequest(bufio.NewReader(c)); err == nil {
				io.WriteString(c, "HTTP/1.1 404 Not Found\r\nAgentbox-Denial: v1 code=CODE next=stop\r\nX-Repo: cnryproj\r\n\r\nno such item\nfor you\n")
			}
			c.Close()
		}
	}()
	const reply = `HTTP/1.1 404 Not Found\nAgentbox-Denial: v1 code=CODE next=stop\nX-Repo: cnryproj\n\nno such item\nfor you`
	for _, c := range []struct{ mode, arg, want string }{{"fetch", "app", "404/CODE " + reply}, {"connect", "host.example:443", reply}} {
		out, err := exec.Command("python3", "-I", "-B", "-c", `import importlib.util, sys
s = importlib.util.spec_from_file_location("probe", "v53-gate/probe.py")
p = importlib.util.module_from_spec(s)
s.loader.exec_module(p)
p.GIT = p.EGRESS = sys.argv[1]
sys.exit(p.main(sys.argv[1:]))`, sock, c.mode, c.arg).CombinedOutput()
		if _, line, _ := strings.Cut(string(out), " "); err != nil || line != c.want+"\n" { // after the ms
			t.Errorf("%s: %q (%v), want %q", c.mode, out, err, c.want)
		}
	}
}
