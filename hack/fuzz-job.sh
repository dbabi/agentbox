#!/bin/sh
# hack/fuzz-job.sh is a nightly fuzz job's step (.github/workflows/fuzz.yml): it fuzzes TARGET in package PKG for
# FUZZTIME, with its corpus in DIR, tees go test's output, and then logs the corpus size and go test's CPU time even if
# go test failed, so every job's CPU time can count toward the 24 h gate (docs/wiki/Testing-and-Gates.md). A failure
# whose error is only "context deadline exceeded" passes with a warning if go test logged no failing input and wrote
# none under the target's testdata/fuzz/: go1.26.11 can end -fuzztime with that error (golang/go#75804, issue #337).
# go1.26.12 has the fix; the check stays, since a job that ends this way still found no crash.
# Every other failure fails the job, so the workflow uploads the input. Each new input is first replayed once, alone,
# so the log says whether it fails again (a crash) or passes (a hang: the fuzz worker hung or died, issue #367).
# A watchdog logs the memory and disk the runner has left every 5 min. If either falls under 1 GiB, it stops go test,
# and the job fails as stopped early: not a crash or a hang, and not a clean night (issue #673). A job whose runner
# GitHub loses takes this script with it and leaves no log; the workflow's lost job names it as GitHub infra.
set -eu
inputs=$(go list -f '{{.Dir}}' "$PKG")/testdata/fuzz/$TARGET
log=$(mktemp)
trap 'rm -f "$log" "$log.rc" "$log.before" "$log.new" "$log.stop"' EXIT
# rss prints the memory of process $1 and all its descendants in MiB: go test, the fuzz coordinator and its workers
rss() {
	ps -A -o pid= -o ppid= -o rss= | awk -v g="$1" '{ p[$1] = $2; r[$1] = $3 }
		END { for (i in p) { j = i; n = 0; while (j != g && (j in p) && n++ < 64) j = p[j]; if (j == g) s += r[i] }; print int(s / 1024) }'
}
# watch is go test's watchdog (issue #673). Every 10 s it reads the memory available and the free disk under the
# checkout, TMPDIR and DIR, and every 5 min it logs them. Under 1 GiB of either, it sends SIGINT to go test's child, the
# fuzz coordinator, as ^C does: the workers stop, go test ends, the workflow saves the corpus, and the runner keeps
# enough memory and disk to report the job. From the fourth check under, it sends SIGKILL. It signals no process
# group: a step shares its group and session with the runner agent. A runner that runs out instead loses its job and
# its log. Tests set MEMINFO in place of /proc/meminfo, and WATCH_S in place of the 10 s
watch() {
	t0=$(date +%s) i=0 s=0
	while :; do
		mem=$(awk '$1 == "MemAvailable:" { print int($2 / 1024) }' "${MEMINFO:-/proc/meminfo}" 2>/dev/null) || mem=
		disk=$(df -Pk . "${TMPDIR:-/tmp}" "$DIR" 2>/dev/null | awk 'NR > 1 && (m == "" || $4 < m) { m = $4 } END { if (m != "") print int(m / 1024) }')
		low=
		[ -z "$mem" ] || [ "$mem" -ge 1024 ] || low="memory available $mem MiB"
		[ -z "$disk" ] || [ "$disk" -ge 1024 ] || low="${low:+$low, }disk free $disk MiB"
		m=$((($(date +%s) - t0) / 60))
		if [ -n "$low" ] || [ $((i % 30)) -eq 0 ]; then
			echo "fuzz-job: $m min: memory available ${mem:-?} MiB, go test and its workers $(rss "$1") MiB; disk free ${disk:-?} MiB; corpus $(find "$DIR" -type f 2>/dev/null | wc -l | tr -d ' ') entries"
		fi
		if [ -n "$low" ]; then
			[ -s "$log.stop" ] || echo "at $m min, with $low" >"$log.stop"
			s=$((s + 1)) sig=INT
			[ "$s" -le 3 ] || sig=KILL
			pkill -"$sig" -P "$1" || true
		fi
		i=$((i + 1))
		sleep "${WATCH_S:-10}" >/dev/null 2>&1 # no pipe of the step stays open behind a stopped watchdog
	done
}
find "$inputs" -type f 2>/dev/null | sort >"$log.before"
echo "corpus at start: $(find "$DIR" -type f 2>/dev/null | wc -l) entries"
{
	go test -run='^$' -fuzz="^$TARGET\$" -fuzztime="$FUZZTIME" "$PKG" 2>&1 &
	g=$!
	watch "$g" &
	w=$!
	if wait "$g"; then rc=0; else rc=$?; fi
	kill "$w" 2>/dev/null || true
	echo "$rc" >"$log.rc"
} | tee "$log"
echo "corpus at end: $(find "$DIR" -type f | wc -l) entries; the second line is go test's CPU time (user, sys):"
times # not in a pipeline or $(...): a subshell has no children to count
rc=$(cat "$log.rc")
if [ -s "$log.stop" ]; then
	echo "::error::$TARGET: the watchdog stopped go test early, $(cat "$log.stop"), under the 1 GiB the runner needs to save the corpus and report the job. Not a crash or a hang, but not a clean night: until its cause is found, it counts as a crash for the 24 h gate (issue #673)"
	exit 1
fi
[ "$rc" -ne 0 ] || exit 0
find "$inputs" -type f 2>/dev/null | sort | comm -13 "$log.before" - >"$log.new"
# go1.26.11 also returns the deadline for a crash it was minimizing, after writing (or failing to write) its input
if grep -qx '[[:space:]]*context deadline exceeded' "$log" && ! grep -qi 'failing input' "$log" &&
	[ ! -s "$log.new" ]; then
	echo "::warning::$TARGET: go test ended in context deadline exceeded with no failing input, which is not a crash (golang/go#75804, issue #337)"
	exit 0
fi
# each new input runs once more, alone (go test reads /dev/null: the loop reads the list). A panic or the timeout prints
# every goroutine's stack, so a replay that deadlocks shows where
while read -r f; do
	id=${f##*/}
	if GOTRACEBACK=all go test -count=1 -run="^$TARGET\$/^$id\$" -timeout=60s "$PKG" </dev/null; then
		echo "::error::$TARGET: $id passes when replayed alone: a hang, which counts as a crash until its cause is found (issue #367)"
	else
		echo "::error::$TARGET: $id fails again when replayed alone: a crash"
	fi
done <"$log.new"
exit "$rc"
