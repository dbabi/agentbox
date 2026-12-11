#!/bin/sh
# hack/fuzz-job.sh is a nightly fuzz job's step (.github/workflows/fuzz.yml): it fuzzes TARGET in package PKG for
# FUZZTIME, with its corpus in DIR, tees go test's output, and then logs the corpus size and go test's CPU time even if
# go test failed, so every job's CPU time can count toward the 24 h gate (docs/wiki/Testing-and-Gates.md). A failure
# whose error is only "context deadline exceeded" passes with a warning if go test logged no failing input and wrote
# none under the target's testdata/fuzz/: go1.26.11 can end -fuzztime with that error (golang/go#75804, issue #337).
# go1.26.12 has the fix; the check stays, since a job that ends this way still found no crash.
# Every other failure fails the job, so the workflow uploads the input. Each new input is first replayed once, alone,
# so the log says whether it fails again (a crash) or passes (a hang: the fuzz worker hung or died, issue #367).
set -eu
inputs=$(go list -f '{{.Dir}}' "$PKG")/testdata/fuzz/$TARGET
log=$(mktemp)
trap 'rm -f "$log" "$log.rc" "$log.before" "$log.new"' EXIT
find "$inputs" -type f 2>/dev/null | sort >"$log.before"
echo "corpus at start: $(find "$DIR" -type f 2>/dev/null | wc -l) entries"
{
	if go test -run='^$' -fuzz="^$TARGET\$" -fuzztime="$FUZZTIME" "$PKG" 2>&1; then rc=0; else rc=$?; fi
	echo "$rc" >"$log.rc"
} | tee "$log"
echo "corpus at end: $(find "$DIR" -type f | wc -l) entries; the second line is go test's CPU time (user, sys):"
times # not in a pipeline or $(...): a subshell has no children to count
rc=$(cat "$log.rc")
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
