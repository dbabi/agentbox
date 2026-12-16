#!/bin/bash
# diag only, never merged (#696): on 4 CPUs beside 8 busy loops, TestServe404Floor as on main, the new one, and the
# new one with 3 ms more on the floor of another agent's repo, in turn
set -u
cd "$(dirname "$0")/.."
B=${TMPDIR:-/tmp}/diag-stress
mkdir -p "$B"
go test -c -o "$B/git.test" ./internal/git || exit 1
cp internal/git/server.go "$B/server.go"
sed -i 's|receipt.Add(notFoundDelay)))|receipt.Add(notFoundDelay + diagExtra(r))))|' internal/git/server.go
printf '\nfunc diagExtra(r *http.Request) time.Duration {\n\tif strings.HasPrefix(r.URL.Path, "/secret/") {\n\t\treturn 3 * time.Millisecond\n\t}\n\treturn 0\n}\n' >>internal/git/server.go
go test -c -o "$B/git-secret.test" ./internal/git
st=$?
cp "$B/server.go" internal/git/server.go
[ "$st" -eq 0 ] || exit 1
pids=
for i in 1 2 3 4 5 6 7 8; do taskset -c 0-3 sh -c 'while :; do :; done' & pids="$pids $!"; done
run() { # run <log> <bin> <test>
  (cd internal/git && taskset -c 0-3 "$B/$2" -test.run "^$3\$" -test.count=1 -test.v 2>&1) >>"$OUT/$1.log"
}
for i in $(seq 20); do
  run stress-old git.test TestDiagOld404Floor
  run stress-new git.test TestServe404Floor
  run stress-secret3 git-secret.test TestServe404Floor
done
kill $pids
