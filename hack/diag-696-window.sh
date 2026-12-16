#!/bin/bash
# diag only, never merged (#696): the failure in #696 was one path's three 404s in a row all late. This builds the git
# tests with 2.5 ms more on the floors of three requests in a row, the ones $DIAG_K to $DIAG_K+2 in the order they
# come, and runs TestServe404Floor as on main and the new one with that stretch at each place it can be.
set -u
cd "$(dirname "$0")/.."
B=${TMPDIR:-/tmp}/diag-window
mkdir -p "$B"
cp internal/git/server.go "$B/server.go"
sed -i 's|receipt.Add(notFoundDelay)))|receipt.Add(notFoundDelay + diagExtra())))|' internal/git/server.go
cat >>internal/git/server.go <<'GO'

var diagN atomic.Int64

// diagExtra is 2.5 ms for the requests $DIAG_K to $DIAG_K+2, counted from 0 in the order the handler takes them
func diagExtra() time.Duration {
	k, _ := strconv.ParseInt(os.Getenv("DIAG_K"), 10, 64)
	if n := diagN.Add(1) - 1; n >= k && n < k+3 {
		return 2500 * time.Microsecond
	}
	return 0
}
GO
grep -q '"sync/atomic"' internal/git/server.go || sed -i 's|^import (|import (\n\t"sync/atomic"|' internal/git/server.go
grep -c 'notFoundDelay + diagExtra()' internal/git/server.go
go test -c -o "$B/git-window.test" ./internal/git
st=$?
cp "$B/server.go" internal/git/server.go
[ "$st" -eq 0 ] || exit 1
: >"$B/window.txt"
for t in TestDiagOld404Floor:16 TestServe404Floor:70; do
  name=${t%:*} n=${t#*:}
  for k in $(seq 0 $((n - 1))); do
    out=$(cd internal/git && DIAG_K=$k "$B/git-window.test" -test.run "^$name\$" -test.count=1 -test.v 2>&1)
    v=PASS; case $out in *"--- FAIL"*) v=FAIL ;; esac
    echo "$name k=$k $v $(printf '%s\n' "$out" | grep -E 'a missing repo|ceiling' | head -1 | sed 's/^ *//')" | tee -a "$B/window.txt"
  done
done
grep -c ' FAIL' "$B/window.txt"
