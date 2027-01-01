#!/bin/sh
# docs-lint.sh: check reader-facing docs against docs/STYLE.md. Prints file:line: rule for each problem, and
# file: missing or unreadable for a page it can't read.
# Usage: hack/docs-lint.sh [file.md ...]
# With no files it checks the pages STYLE.md covers, plus the privacy rules on docs/design/.
# These are regression guards: they catch known jargon, broken links, stale test counts and unlisted test packages,
# not bad prose.
set -u

root=$(cd "$(dirname "$0")/.." && pwd) || exit 2
if [ $# -eq 0 ]; then
	cd "$root" || exit 2
	set -- README.md SECURITY.md docs/THREAT-MODEL.md docs/wiki/*.md docs/demo/README.md mascot/README.md setup/PLAYBOOK.md
	design=$(find docs/design -name '*.md' | sort)
else
	design=
fi

# name, grep flags (i = ignore case, - = exact case), scope (all, private or evidence), POSIX ERE
rules=$(cat <<'EOF'
plan-version	i	all	(plan|design)[[:space:][:punct:]]+v[0-9]+([.][0-9]+)*
staffing	i	all	(^|[^[:alnum:]_])([0-9]+|one|two|three|four|five)[[:space:]-]+engineers?([^[:alnum:]_]|$)
schedule	i	all	[0-9]+-week[[:space:]]+plan|[0-9]+[[:space:]]+weeks[[:space:]]+(of[[:space:]]+)?build[[:space:]]+work|^[|][[:space:]]*Weeks[[:space:]]*[|]
phase-weeks	i	all	rows[^.!?]*phases|phases,[[:space:]]*not[[:space:]]+(calendar[[:space:]]+)?weeks
proposal-letter	-	all	[Pp]roposals?[[:space:]]+[(]?[A-Z](-[A-Z])?([)]|[^[:alnum:]_]|$)
planning-record	-	all	(^|[^[:alnum:]_])(LEDGER|PROPOSALS)([.]md)?([^[:alnum:]_]|$)
finding-id	i	all	(^|[^[:alnum:]_])(finding|round)[-_][0-9]+([^[:alnum:]_]|$)
plan-section	i	all	(plan|design)[[:space:]]+§[[:space:]]*[0-9]+([.][0-9]+)*
author-path	-	private	/Users/[[:alnum:]_.-]+/
private-key	-	private	-----BEGIN ([A-Z]+ )?PRIVATE KEY-----
commit-evidence	i	evidence	(^|[^[:alnum:]_])(commit|revision|at)[[:space:]:]+`[[:xdigit:]]{7,40}`
suite-id	i	evidence	(^|[^[:alnum:]_])(w[0-9]+-[[:alnum:]_-]+|gate[-_][0-9]+)([^[:alnum:]_-]|$)
gate-count	i	evidence	(^|[^[:alnum:]_])[0-9]+(/[0-9]+)?[[:space:]]+(gate[[:space:]]+)?(checks|gates|suites)[[:space:]]+(passed|passing|green)([^[:alnum:]_]|$)
EOF
)
tab=$(printf '\t')
bad=0 tests='' fuzz=''
tmp=$(mktemp) || exit 2
trap 'rm -f "$tmp" "$tmp.links" "$tmp.heads" "$tmp.counts" "$tmp.rows" "$tmp.pkgs"' EXIT

# check <file> <scopes>: run the rules whose scope is in <scopes>
check() {
	# the evidence rules and the link check skip fenced code blocks; blank those lines to keep line numbers
	awk '/^[[:space:]]*(```|~~~)/ { f = !f; print ""; next } { print (f ? "" : $0) }' "$1" > "$tmp"
	while IFS=$tab read -r name flags scope re; do
		case " $2 " in *" $scope "*) ;; *) continue ;; esac
		in=$1
		[ "$scope" = evidence ] && in=$tmp
		if [ "$flags" = i ]; then hits=$(LC_ALL=C grep -En -i -e "$re" "$in"); else hits=$(LC_ALL=C grep -En -e "$re" "$in"); fi
		for n in $(printf '%s\n' "$hits" | cut -d: -f1); do
			echo "$1:$n: $name"
			bad=1
		done
	done <<EOF
$rules
EOF
}

# links <file>: every relative link, image and reference definition must name a file that exists, and what stands after a #
# a heading of that page, in the form that GitHub gives it
links() {
	dir=$(dirname "$1")
	awk '{
		s = $0
		while (match(s, /\]\([^)[:space:]]+\)/)) { print NR "\t" substr(s, RSTART + 2, RLENGTH - 3); s = substr(s, RSTART + RLENGTH) }
		s = $0
		while (match(s, /(src|href)="[^"]+"/)) { t = substr(s, RSTART, RLENGTH); sub(/^[a-z]+="/, "", t); sub(/"$/, "", t); print NR "\t" t; s = substr(s, RSTART + RLENGTH) }
		if (match($0, /^\[[^]]+\]:[[:space:]]+[^[:space:]]+/)) { t = $0; sub(/^\[[^]]+\]:[[:space:]]+/, "", t); sub(/[[:space:]].*/, "", t); print NR "\t" t }
	}' "$tmp" > "$tmp.links"
	while IFS=$tab read -r n target; do
		case $target in http://* | https://* | mailto:* | '#'*) continue ;; esac
		path=${target%%#*}
		[ -e "$dir/$path" ] && continue
		echo "$1:$n: broken-link $target"
		bad=1
	done < "$tmp.links"
	LC_ALL=C awk -F "$tab" -v dir="$dir" -v page="$1" '
		function headings(f,   s, code, n, r) {
			while ((r = (getline s < f)) > 0) {
				if (s ~ /^[[:space:]]*(```|~~~)/) { code = !code; continue }
				if (code || s !~ /^#+[[:space:]]/) continue
				sub(/^#+[[:space:]]+/, "", s); sub(/[[:space:]]+$/, "", s)
				while (match(s, /\]\([^)]*\)/)) s = substr(s, 1, RSTART - 1) substr(s, RSTART + RLENGTH)
				s = tolower(s); gsub(/[^a-z0-9_ -]/, "", s); gsub(/ /, "-", s)
				n = seen[f, s]++
				has[f, n ? s "-" n : s] = 1
			}
			close(f)
			return r < 0 ? 2 : 1 # 2: there is no such file, which is said above
		}
		$2 !~ /^[a-z]+:/ && (i = index($2, "#")) {
			f = i > 1 ? dir "/" substr($2, 1, i - 1) : page
			if (f !~ /\.md$/) next
			if (!known[f]) known[f] = headings(f)
			if (known[f] == 1 && !((f, substr($2, i + 1)) in has)) print
		}' "$tmp.links" > "$tmp.heads"
	while IFS=$tab read -r n target; do
		echo "$1:$n: broken-link $target"
		bad=1
	done < "$tmp.heads"
	rm -f "$tmp.links" "$tmp.heads"
}

# gofuncs <prefix> <type>: how many top-level tests of one kind the code under $root has, as go test finds them:
# func <prefix>X(*testing.<type>), X not starting lowercase, in _test.go files outside testdata, vendor and . or _ names
gofuncs() {
	(cd "$root" && find . \( -name '.?*' -o -name '_*' -o -name testdata -o -name vendor \) -prune -o -type f -name '*_test.go' \
		-exec env LC_ALL=C grep -h -E "^func $1([A-Z0-9_][[:alnum:]_]*)?\(([[:alnum:]_]+ )?\*testing\.$2\)" {} +) | awk 'END { print NR }'
}

# numbers sets the two counts a page may state. The tests are rounded down to a hundred: with the exact count, every pull
# request that added a test conflicted on that line with every other one (#880).
numbers() {
	[ -n "$tests" ] && return
	tests=$(gofuncs Test T) fuzz=$(gofuncs Fuzz F)
	tests=$((tests - tests % 100))
}

# counts <file>: each "<n> top-level tests and <m> fuzz tests" outside code blocks must be numbers' two (#214).
# Testing-and-Gates.md gets countline's stricter rule instead.
counts() {
	case $1 in Testing-and-Gates.md | */Testing-and-Gates.md) countline "$1"; return ;; esac
	awk '{ s = $0; while (match(s, /[0-9]+ top-level tests and [0-9]+ fuzz tests/)) {
		split(substr(s, RSTART, RLENGTH), w, " "); print NR "\t" w[1] "\t" w[5]; s = substr(s, RSTART + RLENGTH) } }' "$tmp" > "$tmp.counts"
	[ ! -s "$tmp.counts" ] || numbers
	while IFS=$tab read -r n t z; do
		[ "$t" = "$tests" ] && [ "$z" = "$fuzz" ] && continue
		echo "$1:$n: test-count (the code has at least $tests top-level tests and $fuzz fuzz tests)"
		bad=1
	done < "$tmp.counts"
}

# countline <file>: Testing-and-Gates.md states the code's counts once, in a line that starts with the sentence below
# and then ends or goes on after a space or tab. Outside code blocks no other line mentions top-level tests: top at the
# start of a word, then level and test, in any case, with no ASCII letter between them. So its count line can't be
# mangled, dropped or doubled and still pass (#609).
countline() {
	numbers
	want="There are at least $tests top-level tests and $fuzz fuzz tests."
	LC_ALL=C awk -v want="$want" '{ sub(/\r$/, ""); s = tolower($0); n = gsub(/(^|[^a-z])top[^a-z]*level[^a-z]*test/, "", s) }
		n { i = index($0, want); print NR "\t" n "\t" (n == 1 && i == 1 && substr($0, i + length(want)) ~ /^([ \t]|$)/) }' \
		"$tmp" > "$tmp.counts"
	k=0
	while IFS=$tab read -r n m ok; do
		k=$((k + m))
		[ "$ok" = 1 ] && continue
		echo "$1:$n: test-count (start the line with: $want)"
		bad=1
	done < "$tmp.counts"
	[ "$k" -eq 1 ] && return
	echo "$1: test-count (the page holds $k counts, not 1: $want)"
	bad=1
}

# gopkgs: each directory under $root that holds a test file, as go test finds them (gofuncs' rules), one per line
gopkgs() {
	(cd "$root" && find . \( -name '.?*' -o -name '_*' -o -name testdata -o -name vendor \) -prune -o -type f -name '*_test.go' -print) |
		sed -e 's|/[^/]*$||' -e 's|^\./||' | LC_ALL=C sort -u
}

# unitrows <file>: on a page with a "## Unit tests" section, the first column of its table names each package with tests
# (#456)
unitrows() {
	grep -q '^## Unit tests[[:space:]]*$' "$tmp" || return 0
	awk '/^##? / { u = ($0 ~ /^## Unit tests[[:space:]]*$/) }
		u && /^\|/ { split($0, c, "|"); s = c[2]; while (match(s, /`[^`]+`/)) { print substr(s, RSTART + 1, RLENGTH - 2); s = substr(s, RSTART + RLENGTH) } }' \
		"$tmp" > "$tmp.rows"
	gopkgs > "$tmp.pkgs"
	while IFS= read -r p; do
		grep -qxF -e "$p" "$tmp.rows" && continue
		echo "$1: unit-row $p"
		bad=1
	done < "$tmp.pkgs"
	rm -f "$tmp.rows" "$tmp.pkgs"
}

for f do
	[ -f "$f" ] && [ -r "$f" ] || { echo "$f: missing or unreadable"; bad=1; continue; }
	case $f in
	*Testing-and-Gates.md) check "$f" "all private"; unitrows "$f" ;;
	*) check "$f" "all private evidence" ;;
	esac
	links "$f"
	counts "$f"
done
for f in $design; do
	[ -f "$f" ] && [ -r "$f" ] || { echo "$f: missing or unreadable"; bad=1; continue; }
	check "$f" private
done
exit $bad
