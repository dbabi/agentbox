#!/bin/bash
# diag only, never merged, pass 2: #696's old and new tests and the new one on a time.Sleep floor, and #427's old and
# new tests, in turn, while go test ./... loads the runner as the unit job's plain step does
set -u
cd "$(dirname "$0")/.."
B=$RUNNER_TEMP/diag
mkdir -p "$B"
go test -c -o "$B/git.test" ./internal/git
go test -c -o "$B/witness.test" ./internal/rootd/witness
cp internal/git/server.go "$B/server.go"
sed -i 's|alarm.Sleep(time.Until(receipt.Add(notFoundDelay)))|time.Sleep(time.Until(receipt.Add(notFoundDelay)))|' internal/git/server.go
printf '\nvar _ = alarm.Sleep\n' >>internal/git/server.go
grep -c 'time.Sleep(time.Until(receipt' internal/git/server.go
go test -c -o "$B/git-sleep.test" ./internal/git
cp "$B/server.go" internal/git/server.go
(while :; do go test -count=1 ./... >/dev/null 2>&1; done) &
sleep 60
run() { # run <log> <dir> <bin> <test>
  (cd "$2" && "$B/$3" -test.run "^$4\$" -test.count=1 -test.v -test.timeout=20m 2>&1) >>"$B/$1.log"
}
date; uptime
for i in $(seq 40); do
  run 696-old internal/git git.test TestDiagOld696
  run 696-new internal/git git.test TestServe404FloorThroughGC
  run 696-sleep internal/git git-sleep.test TestServe404FloorThroughGC
done
for i in $(seq 50); do
  run 427-old internal/rootd/witness witness.test TestDiagOld427
  run 427-new internal/rootd/witness witness.test TestWitnessFloodCheap
done
date; uptime
kill %1 2>/dev/null
python3 - "$B" <<'PY'
import re, sys
B = sys.argv[1]
def ms(x):
    for u, f in (('µs', 1e-3), ('ns', 1e-6), ('ms', 1), ('s', 1e3)):
        if x.endswith(u):
            return float(x[:-len(u)]) * f
for l in ('696-old', '696-new', '696-sleep', '427-old', '427-new'):
    t = open(f'{B}/{l}.log').read()
    p, f = t.count('--- PASS'), t.count('--- FAIL')
    print(f'== {l}: {p} pass, {f} fail')
    if l.startswith('696'):
        runs = [sorted(ms(x) for x in m.split()) for m in re.findall(r"floor: \[([^\]]*)\]", t)]
        fa = sorted(r[0] for r in runs); se = sorted(r[1] for r in runs)
        print(f'   fastest: max {fa[-1]:.2f} ms, median {fa[len(fa)//2]:.2f}; second fastest: max {se[-1]:.2f} ms, over 5 ms in {sum(x > 5 for x in se)} of {len(se)}')
    else:
        rs = []
        for m in re.findall(r"rootd's reader (\[[^\]]*\]|\S+), a copy (\[[^\]]*\]|\S+)", t):
            a = [ms(x) for x in m[0].strip('[]').split()]; b = [ms(x) for x in m[1].strip('[]').split()]
            rs.append(min(a) / (8 * min(b) + 100))
        rs.sort()
        print(f'   took/bound: max {rs[-1]:.2f}, median {rs[len(rs)//2]:.2f}')
    for e in re.findall(r'_test.go:\d+: (?:the|64 MiB of).*', t)[:4]:
        print('  ', e[:200])
PY
exit 0
