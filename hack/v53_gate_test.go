package hack

import (
	"fmt"
	"math"
	"os"
	"os/exec"
	"path/filepath"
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
