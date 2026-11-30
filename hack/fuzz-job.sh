#!/bin/sh
# hack/fuzz-job.sh is a nightly fuzz job's step (.github/workflows/fuzz.yml): it fuzzes TARGET in package PKG for
# FUZZTIME, with its corpus in DIR, tees go test's output, and then logs the corpus size and go test's CPU time even if
# go test failed, so every job's CPU time can count toward the 24 h gate (docs/wiki/Testing-and-Gates.md). A failure
# whose error is only "context deadline exceeded" passes with a warning if go test logged no failing input and wrote
# none under the target's testdata/fuzz/: go1.26.11 can end -fuzztime with that error (golang/go#75804, issue #337).
# Every other failure fails the job, so the workflow uploads the input.
set -eu
inputs=$(go list -f '{{.Dir}}' "$PKG")/testdata/fuzz/$TARGET
before=$(find "$inputs" -type f 2>/dev/null | wc -l)
log=$(mktemp)
trap 'rm -f "$log" "$log.rc"' EXIT
echo "corpus at start: $(find "$DIR" -type f 2>/dev/null | wc -l) entries"
{
	if go test -run='^$' -fuzz="^$TARGET\$" -fuzztime="$FUZZTIME" "$PKG" 2>&1; then rc=0; else rc=$?; fi
	echo "$rc" >"$log.rc"
} | tee "$log"
echo "corpus at end: $(find "$DIR" -type f | wc -l) entries; the second line is go test's CPU time (user, sys):"
times # not in a pipeline or $(...): a subshell has no children to count
rc=$(cat "$log.rc")
[ "$rc" -ne 0 ] || exit 0
# go1.26.11 also returns the deadline for a crash it was minimizing, after writing (or failing to write) its input
if grep -qx '[[:space:]]*context deadline exceeded' "$log" && ! grep -qi 'failing input' "$log" &&
	[ "$(find "$inputs" -type f 2>/dev/null | wc -l)" -eq "$before" ]; then
	echo "::warning::$TARGET: go test ended in context deadline exceeded with no failing input, which is not a crash (golang/go#75804, issue #337)"
	exit 0
fi
exit "$rc"
