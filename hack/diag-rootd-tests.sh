#!/bin/bash
# diag only, never merged: the #520 group's tests as on main beside the new ones, in turn, while go test ./... loads the
# runner as the unit job's plain step does
set -u
cd "$(dirname "$0")/.."
B=$RUNNER_TEMP/diag
mkdir -p "$B"
go test -c -o "$B/git.test" ./internal/git
go test -c -o "$B/witness.test" ./internal/rootd/witness
go test -c -o "$B/rootd.test" ./internal/rootd
go test -c -race -o "$B/rootd.race.test" ./internal/rootd
go test -c -race -o "$B/attach.race.test" ./internal/rootd/attach
(while :; do go test -count=1 ./... >/dev/null 2>&1; done) &
sleep 60
run() { # run <log> <dir> <bin> <test> <count> [flags]
  (cd "$2" && "$B/$3" -test.run "^$4\$" -test.count="$5" -test.v -test.timeout=40m "${@:6}" 2>&1) >>"$B/$1.log"
}
summ() {
  for l in "$@"; do
    f=$B/$l.log
    echo "== $l: $(grep -c -- '--- PASS' "$f") pass, $(grep -c -- '--- FAIL' "$f") fail, $(grep -c 'WARNING: DATA RACE' "$f") races, $(grep -c 'panic: test timed out' "$f") timeouts"
    grep -E -- '--- FAIL|_test.go:[0-9]+: |panic: test timed out' "$f" | cut -c1-400 | head -8
  done
}
alt() { # alt <label> <dir> <bin> <old> <new> <rounds> <count> [flags]
  for i in $(seq "$6"); do run "$1-old" "$2" "$3" "$4" "$7" "${@:8}"; run "$1-new" "$2" "$3" "$5" "$7" "${@:8}"; done
  summ "$1-old" "$1-new"
  grep -h 'time past\|64 MiB' "$B/$1-old.log" "$B/$1-new.log" | cut -c1-400 | head -6
}
date; uptime
alt 696 internal/git git.test TestDiagOld696 TestServe404FloorThroughGC 30 1
alt 427 internal/rootd/witness witness.test TestDiagOld427 TestWitnessFloodCheap 25 2
date; uptime
run 520-new internal/rootd rootd.race.test TestDrainAnswers 500
run 520-old internal/rootd rootd.race.test TestDiagOld520 300
summ 520-new 520-old
alt 518 internal/rootd rootd.race.test TestDiagOld518 TestSnapshotRowAfterSubvolume 10 10
alt 695 internal/rootd rootd.test TestDiagOld695 TestPolicyReloadPaths 10 2
alt 695race internal/rootd rootd.race.test TestDiagOld695 TestPolicyReloadPaths 5 2
alt 405 internal/rootd/attach attach.race.test TestDiagOld405 TestSeenKeepsRotatedTokens 10 10
alt 423 internal/rootd rootd.test TestDiagOld423 TestRunAsBounded 10 5
date; uptime
kill %1 2>/dev/null
exit 0
