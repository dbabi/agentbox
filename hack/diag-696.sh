#!/bin/bash
# diag only, never merged (#696), pass 3: the new test takes 18 requests for each of the two paths it compares and 9
# for each of the other four. plain:
# TestServe404Floor as on main, the new one, and the new one with 3 ms more on the floor of another agent's repo or of
# a missing one, in turn, while go test ./... loads the runner as the unit job's plain step does. race: the old and new
# ones under -race, while go test -race ./... loads it as the race step does
set -u
cd "$(dirname "$0")/.."
B=$RUNNER_TEMP/diag
mkdir -p "$B"
nproc; uptime
if [ "$1" = race ]; then
  go test -race -c -o "$B/git-race.test" ./internal/git
else
  go test -c -o "$B/git.test" ./internal/git
  cp internal/git/server.go "$B/server.go"
  for p in secret nosuch; do
    sed -i 's|receipt.Add(notFoundDelay)))|receipt.Add(notFoundDelay + diagExtra(r))))|' internal/git/server.go
    printf '\nfunc diagExtra(r *http.Request) time.Duration {\n\tif strings.HasPrefix(r.URL.Path, "/%s/") {\n\t\treturn 3 * time.Millisecond\n\t}\n\treturn 0\n}\n' "$p" >>internal/git/server.go
    grep -c 'notFoundDelay + diagExtra(r)' internal/git/server.go
    go test -c -o "$B/git-$p.test" ./internal/git
    cp "$B/server.go" internal/git/server.go
  done
  git status --short
fi
flags=
if [ "$1" = race ]; then flags=-race; fi
(while :; do go test $flags -count=1 ./... >/dev/null 2>&1; done) &
sleep 90
run() { # run <log> <bin> <test>
  (cd internal/git && "$B/$2" -test.run "^$3\$" -test.count=1 -test.v -test.timeout=20m 2>&1) >>"$B/$1.log"
}
date; uptime
if [ "$1" = race ]; then
  for i in $(seq 25); do
    run race-old git-race.test TestDiagOld404Floor
    run race-new git-race.test TestServe404Floor
    run race-new git-race.test TestServe404Floor
  done
else
  for i in $(seq 30); do
    run old git.test TestDiagOld404Floor
    run new git.test TestServe404Floor
    run secret3 git-secret.test TestServe404Floor
    run new git.test TestServe404Floor
    run nosuch3 git-nosuch.test TestServe404Floor
  done
fi
date; uptime
kill %1 2>/dev/null
python3 - "$B" <<'PY'
import os, re, sys
B = sys.argv[1]
def ms(x):
    for u, f in (('µs', 1e-3), ('ns', 1e-6), ('ms', 1), ('s', 1e3)):
        if x.endswith(u):
            return float(x[:-len(u)]) * f
    raise ValueError(x)
NOS, SEC = '/nosuch/info/refs?service=git-upload-pack', '/secret/info/refs?service=git-upload-pack'
for name in ('old', 'new', 'secret3', 'nosuch3', 'race-old', 'race-new'):
    if not os.path.exists(f'{B}/{name}.log'):
        continue
    bs = open(f'{B}/{name}.log').read().split('=== RUN')[1:]
    print(f"== {name}: {sum('--- PASS' in b for b in bs)} pass, {sum('--- FAIL' in b for b in bs)} fail of {len(bs)}")
    es = [l.strip() for b in bs for l in b.splitlines() if re.search(r'_test\.go:\d+:', l) and ' sent [' not in l and 'old fastest' not in l]
    for e in es[:6]:
        print('  ', e[:220])
    if name.endswith('old'):
        sk = []
        for b in bs:
            m = re.search(r'old fastest: (\S+) (\S+)', b)
            if m:
                sk.append(ms(m[1]) - ms(m[2]))
        if sk:
            print(f'   skew, missing minus other agent: min {min(sk):.2f} max {max(sk):.2f} ms, over 2 ms in {sum(abs(x) > 2 for x in sk)} of {len(sk)}')
        continue
    runs = []
    for b in bs:
        d = {p: [ms(x) - 200 for x in v.split()] for p, v in re.findall(r': (/\S+): sent \[([^\]]*)\] after receipt', b)}
        if len(d) == 6:
            runs.append(d)
    if not runs:
        continue
    a = sorted(x for r in runs for v in r.values() for x in v)
    print(f'   {len(a)} 404s past the floor: median {a[len(a)//2]:.2f} ms, p90 {a[int(len(a)*.9)]:.2f}, p99 {a[int(len(a)*.99)]:.2f}, max {a[-1]:.2f}; over 2 ms {sum(x > 2 for x in a)}, over 5 ms {sum(x > 5 for x in a)}')
    for n in (3, 6, 9, 12, 18):  # the first n rounds: n requests of each path compared, (n+1)//2 of each other one
        sk = [min(r[NOS][:n]) - min(r[SEC][:n]) for r in runs]
        ce = [max(min(v[:n] if p in (NOS, SEC) else v[:(n + 1) // 2]) for p, v in r.items()) for r in runs]
        print(f"   first {n} rounds: skew min {min(sk):.2f} max {max(sk):.2f} ms, over 2 ms in {sum(abs(x) > 2 for x in sk)} of {len(sk)}; the slowest path's fastest: max {max(ce):.2f} ms, over 5 ms in {sum(x > 5 for x in ce)}")
PY
exit 0
