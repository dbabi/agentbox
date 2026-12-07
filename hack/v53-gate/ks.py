"""The two-sample Kolmogorov-Smirnov test of hack/v53-gate.sh (C-G7): do two samples of reply times come from one
distribution? Asymptotic, as Numerical Recipes' kstwo gives it, for samples of 100 or more each, as the gate's are.

  python3 -I ks.py A B   each file one number a line: prints "D=<d> p=<p> n=<n> m=<m>"
  python3 -I ks.py q L   the Kolmogorov distribution's tail Q(L), the p of a statistic whose scaled D is L

The gate takes p > 0.01 as no sign that the two differ. hack/v53_gate_test.go checks it against reference values.
"""
import math
import sys


def q(lam):
    """Q_KS(lam) = 2 sum_{j>=1} (-1)^(j-1) exp(-2 j^2 lam^2), 1 below where the series stops converging."""
    if lam < 0.2:
        return 1.0
    s, sign = 0.0, 1.0
    for j in range(1, 101):
        t = sign * 2.0 * math.exp(-2.0 * j * j * lam * lam)
        s += t
        if abs(t) <= 1e-10 * abs(s) or abs(t) < 1e-300:
            return max(0.0, min(1.0, s))
        sign = -sign
    return 1.0


def ks(a, b):
    """D, the largest gap between the two samples' empirical distributions, and its p."""
    a, b = sorted(a), sorted(b)
    n, m = len(a), len(b)
    i = j = 0
    d = 0.0
    while i < n and j < m:
        x = min(a[i], b[j])
        while i < n and a[i] == x:  # ties: both sides step past the value before the gap is read
            i += 1
        while j < m and b[j] == x:
            j += 1
        d = max(d, abs(i / n - j / m))
    en = math.sqrt(n * m / (n + m))
    return d, q((en + 0.12 + 0.11 / en) * d)


def read(path):
    with open(path) as f:
        return [float(l) for l in f if l.strip()]


def main(argv):
    if len(argv) == 3 and argv[1] == "q":
        print("%.6g" % q(float(argv[2])))
        return 0
    if len(argv) != 3:
        print(__doc__.strip(), file=sys.stderr)
        return 2
    a, b = read(argv[1]), read(argv[2])
    if min(len(a), len(b)) < 100:
        print("ks.py: %d and %d values: the asymptotic test needs 100 or more each" % (len(a), len(b)), file=sys.stderr)
        return 2
    d, p = ks(a, b)
    print("D=%.6f p=%.6g n=%d m=%d" % (d, p, len(a), len(b)))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
