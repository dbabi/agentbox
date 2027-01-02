#!/bin/sh
# The seed's error-commands run this as root in the live installer when an install fails, and every console shows what
# it prints (ARCHITECTURE.md §3.1): the step that failed, apt's last errors, and whether a package download failed.
# The installer's log can hold the LUKS key and the whole seed. So a line is never printed for what it lacks, only when
# it has, from its first byte to its last, a form that apt itself writes. Such a line is printable ASCII, too.
# hack/vm.sh installs once more after the last line below, and after no other failure (#891).
# $1: the PID of subiquity's server, which ends its journal identifiers.
export LC_ALL=C
q() { t=$1; shift; journalctl -q -b -o cat --no-pager "$@" | sed "s/^/$t /"; }
journalctl --sync # the log's last lines are the ones that count
echo '--- the last warnings'; journalctl -q -b -p warning -o short-monotonic --no-pager | tail -n 40 | cut -c1-230
echo '--- networkd, netplan, udev'; journalctl -q -b -o short-monotonic --no-pager | grep -iE 'netplan|networkd|udevd|timed out|timeout' | tail -n 60 | cut -c1-230
echo '--- load'; uptime; systemctl --no-pager --no-legend list-jobs | head -n 20
{
  q finish -t "subiquity_event.$1" SUBIQUITY_EVENT_TYPE=finish
  q start -t "subiquity_event.$1" SUBIQUITY_EVENT_TYPE=start
  q log -t "subiquity_log.$1"
} | awk '
BEGIN {
  Q = "\047"; host = "[a-z0-9.-]+"; to = host ":(https?|[0-9]+)"; ip = "[0-9a-f.:]+"
  url = "https?://" host "(:[0-9]+)?(/([A-Z]?[a-z0-9][a-z0-9.+~%_-]*|InRelease|by-hash/[.][.][.]))+"
  why = "(Connection (failed|timed out)" \
    "|Unable to connect to " to ":" \
    "|(Could not connect|Cannot initiate the connection) to " to " [(]" ip "[)](, connection timed out|[.])" \
    "|(Could not resolve|(Temporary failure|System error) resolving) " Q host "(:[a-z0-9]+)?" Q \
    "|Error reading from server([.] Remote end closed connection)?|Could not wait for server fd" \
    "|(403  Forbidden|404  Not Found|429  Too Many Requests|500  Internal Server Error|502  Bad Gateway)" \
    "|(503  (Service Unavailable|Backend fetch failed)|504  Gateway Time-?out)" \
    "|Hash Sum mismatch|(File has unexpected size [(][0-9]+ != [0-9]+[)][.] Mirror sync in progress[?] ?)+" \
    "|Clearsigned file isn" Q "t valid, got " Q "NOSPLIT" Q " [(]does the network require authentication[?][)])" \
    "( - (connect|select|read|write) [(][0-9]+: (Broken pipe|Cannot assign requested address|Network is (down|unreachable)" \
    "|Connection (refused|reset by peer|timed out)|No route to host|Resource temporarily unavailable)[)])?( ?[[]IP: " ip " [0-9]+[]])?"
  form = "^[EW]: (Failed to fetch " url "  " why \
    "|Some (index files failed to download[.] They have been ignored, or old ones used instead[.]|files failed to download)" \
    "|Unable to fetch some archives, maybe run apt(-get)? update or try with --fix-missing[?]" \
    "|The repository " Q url " [a-z-]+ (In)?Release" Q " (is (not|no longer) signed|(does not have|no longer has) a Release file)[.]" \
    "|Release file for " url " is (not valid yet [(]invalid for another|expired [(]invalid since) [0-9dhmins ]+[)][.]" \
    " Updates for this repository will not be applied[.]" \
    "|Unable to locate package [a-z0-9][a-z0-9.+-]*|Package " Q "[a-z0-9][a-z0-9.+-]*" Q " has no installation candidate" \
    "|Unable to correct problems, you have held broken packages[.]" \
    "|You don" Q "t have enough free space in /var/cache/apt/archives/[.]" \
    "|Sub-process /usr/bin/dpkg returned an error code [(][0-9]+[)])$"
  hidden = "(not shown here: see journalctl -b)"
}
# a run of digits, or of letters and digits, longer than one in the name of a package, a file or a step: a key has one
function key(s) { return s ~ /[0-9]{16}|[A-Za-z0-9]{24}/ }
# what the console shows of an error line; nothing of a file that apt gives no reason for, as it does for each other
# file of an index that failed
function safe(s) {
  gsub(/\/by-hash\/[A-Z0-9]+\/[0-9a-f]+/, "/by-hash/...", s)
  if (s ~ "^[EW]: Failed to fetch " url "$") return ""
  if (s ~ form && !key(s)) return s
  if (match(s, "^[EW]: Failed to fetch " url "  ") && !key(substr(s, 1, RLENGTH))) return substr(s, 1, RLENGTH) hidden
  return substr(s, 1, 3) hidden
}
function add(s) { s = substr(s, 1, 320); if (s != "" && s != e[n]) e[++n] = s }
# A step that fails ends with another text than it began with. So the last start that no finish repeats is the step that
# failed, and the last start below it is where it stopped. subiquity/Error is this script and the crash report.
$1 != "log" {
  if (!match($0, /^(start|finish) +subiquity\/[A-Za-z_]+(\/[a-z0-9._+-]+)*\/?:/) || $2 ~ /^subiquity\/Error/) next
  if (/\/: Installing packages on target system: /) next # curtin gives this part of a step no name: the step has one
  name = substr($0, 1, RLENGTH - 1); sub(/.* /, "", name); text = substr($0, length($1) + 2)
  if ($1 == "finish") { same[text]; ended[name]; next }
  if (!(text in same) && name in ended) open = name
  if (open != "" && index(name "/", open "/") == 1) step = name
  next
}
{ sub(/^log /, ""); sub(/[ \r]+$/, "") }
/^(Get|Hit|Ign|Err):[0-9]+ / { n = err = failed = stale = 0 } # apt reads the archive again
/^Reading package lists/ { err = failed = 0; if (!stale) n = 0 }
/^W: (Failed to fetch|Some index files failed) / { stale = 1; add(safe($0)) } # an update without them still exits 0
/^E: / {
  err = 1; add(safe($0))
  if (/^E: (Failed to fetch|Some (index )?files failed|Unable to fetch some archives)/) failed = 1
  if (stale && /^E: (Unable to locate package|Package .* has no installation candidate)/) failed = 1
}
END {
  print "agentbox: the install failed" (step == "" || key(step) ? "" : " at " substr(step, 1, 200))
  if (err) for (i = n > 8 ? n - 7 : 1; i <= n; i++) print "agentbox: apt: " e[i]
  if (failed) print "agentbox: a package download failed; start the install again"
}'
