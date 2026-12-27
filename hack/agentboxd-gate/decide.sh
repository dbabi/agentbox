#!/bin/sh
# The box half of hack/agentboxd-gate.sh's decide stage (#31), run as root on the VM, a part at a time: PART is model,
# then busy, then, once the host has rebooted the VM, reboot (#983). The host has staged the pinned model in the fetch
# unit's stage dir and put the stand-in (hack/agentboxd-gate/standin) and decide.py in /run/dg. Prints PASS/FAIL lines,
# then fails=N. Test VMs only.
# shellcheck disable=SC2016,SC2034 # the check strings expand in eval, and read the variables set for them
fails=0
cd / # runuser keeps the working dir, and an agent can't enter the admin's home
G=/run/dg B=/var/lib/agentbox/current/bin/agentbox A=/var/lib/agentbox/audit DB=/var/lib/agentbox/rootd.db
U=agentboxd.service E=/var/lib/agentbox/gate-effect
D=/run/systemd/system/agentbox-rootd.service.d DG=/run/systemd/system/agentboxd.service.d
DS=/run/agentbox-llm-decide/llama.sock DI=agentbox-llm@decide.service DP=agentbox-llm-proxy@decide
LM=/var/lib/agentbox/models/ca59ca7f13d0e15a8cfa77bd17e65d24f6844b554a7b6c12e07a5f89ff76844e.gguf
P=/var/lib/agentbox/decide-pad.log # rootd's pad log: rootd writes only under its ReadWritePaths, which /run/dg is not
HEAD="Untrusted model summary (may be attacker-influenced)"
# a failed check's output goes to the host's log too
check() { if (eval "$2") >$G/out 2>&1; then echo "PASS $1"; else echo "FAIL $1"; sed 's/^/  | /' $G/out | tail -40; fails=$((fails+1)); fi
  cat $G/out >> $G/check.log; }
sq() { python3 -c 'import sqlite3,sys; r=sqlite3.connect("file:"+sys.argv[1]+"?mode=ro",uri=True).execute(sys.argv[2],sys.argv[3:]).fetchone(); print("" if r is None or r[0] is None else r[0])' "$@"; }
rootd_env() { mkdir -p $D && printf '[Service]\nEnvironment=AGENTBOX_TEST_NO_LAUNCH=1 %s\n' "$*" > $D/50-gate-test.conf && systemctl daemon-reload &&
  systemctl restart agentbox-rootd.service && systemctl is-active -q agentbox-rootd.service; }
gate_env() { mkdir -p $DG && printf '[Service]\nEnvironment=%s\n' "$*" > $DG/50-gate-test.conf && systemctl daemon-reload &&
  systemctl restart $U && systemctl is-active -q $U; }
# start AGENT: a task of AGENT's with an ask budget of 10, which rootd starts with no launch; prints its id
start() { echo "a decide gate task" | $B task new --agent "$1" --asks 10 | sed -n 's/.*"task":"\(task_[0-9A-Z]*\)".*/\1/p'; }
# dc TASK MODE ARG...: decide.py on TASK's gate socket, as its agent's uid
dc() { t=$1; shift; runuser -u "ag-$(sq $DB "select agent from task_registry where task=?" "$t")" -- python3 $G/decide.py "/run/agentbox-gate/t/$t/gate.sock" "$@"; }
idof() { awk 'NR == 1 {print $3}' "$1"; } # the op or denial id of decide.py's first line
row() { sq $DB "select $2 from pending where id=?" "$1"; }
lines() { journalctl -b -u $U -o cat | grep -o "decide task=$1 .*" || :; } # agentboxd's decide lines for task $1
posts() { journalctl -b -u $DI -o cat | grep -c "POST /v1/chat/completions" || :; } # the requests the instance served, resets too
reqs() { grep -c . $G/standin.log || :; } # the requests the stand-in got
conn() { runuser -u "$1" -- curl -s -m 30 -o /dev/null -w "%{http_code}" --unix-socket $DS http://llama/health; }
alerts() { grep -h '"type":"ALERT"' $A/seg-*.jsonl | grep -c "\"reason\":\"$1\"" || :; } # the audited ALERTs for reason $1
# said TEXT: the ntfy alerts in the outbox whose title or text holds TEXT, as it is: instr, as like would read the % of
# 85% as any text, and an alert that names a pending id with 85 in it would count
said() { sq $DB "select count(*) from alert_outbox where instr(title, ?) > 0 or instr(msg, ?) > 0" "$1" "$1"; }
sect() { awk -v s="$1" '$0 == s {f = 1; next} /^[^ ]/ {f = 0} f'; } # agentbox status's section $1
# measured: agentbox status's decide section, in $G/sd, once agentboxd knows if this box is fast enough (#983): at once on a
# fast box, 2 to 3 min after its start on a slow one, which must be quiet for 30 to 60 s before each of three slow answers. The
# three start again after an answer that something else on the box may have slowed. A look is such a thing too, so there is one
# each 15 s. After 20 min it prints what agentboxd logged, and fails
measured() { i=0; until $B status > $G/st && sect decide < $G/st > $G/sd && grep -q "^  speed: a typical question takes " $G/sd; do
  i=$((i+1)); [ $i -lt 80 ] || { journalctl -b -u $U -o cat | grep "decide stays on: " | tail -30; return 1; }; sleep 15; done; }
slowbox() { grep -qx "  state: off" $G/sd && grep -qx "  why: this box is too slow" $G/sd; } # $G/sd says so
# near: by $G/sd a typical question takes within 100 ms of the limit. One start of agentboxd can find such a box fast enough
# and the next too slow, and the longest 2 of the 40 writes take the model about as long as decide's cap
near() { t=$(sed -n 's/^  speed: a typical question takes \([0-9]*\)ms, .*/\1/p' $G/sd); [ "${t:-0}" -gt 350 ] && [ "$t" -lt 550 ]; }
BOXF=/var/lib/agentbox/gate-decide-box # what the model part found this box to be, on or slow
# still: agentbox status says decide is on, this agentboxd never turned it off, and rootd raised no ALERT past the $n before
still() { $B status > $G/st && sect decide < $G/st > $G/sd && cat $G/sd && grep -qx "  state: on" $G/sd && [ "$(alerts decide_slow)" = "$n" ] &&
  ! journalctl _SYSTEMD_INVOCATION_ID="$(systemctl show -P InvocationID $U)" -o cat | grep "decide is off"; }
# idling SECS: the share of the next SECS that the CPUs are idle, in percent
idling() { a=$(awk '$1 == "cpu" {print $5 + $6}' /proc/stat); sleep "$1"; z=$(awk '$1 == "cpu" {print $5 + $6}' /proc/stat)
  echo $(( (z - a) / $1 / $(nproc) )); }
# shown FILE LINE...: pending get's output FILE ends with the LINEs, just before its H line, after the footer's rule
shown() { f=$1; shift; printf '%s\n' "$@" > $G/want
  grep -v '^H "' "$f" | tail -n $# | cmp -s - $G/want && r=$(grep -n -- '^-\{40\}$' "$f" | tail -1 | cut -d: -f1) &&
  h=$(grep -nxF -- "$1" "$f" | tail -1 | cut -d: -f1) && [ -n "$r" ] && [ "$h" -gt "$r" ]; }
# ms FILE: the ms of FILE's decide lines, sorted
ms() { sed -n 's/.* ms=\([0-9]*\).*/\1/p' "$1" | sort -n; }
# busy: a SCHED_IDLE loop on each CPU, as hack/v53-gate's latency stage runs, which any daemon that wakes preempts at once:
# a VM CPU that sits idle on a Mac host wakes late, by up to 15 ms, and so does every reply floor's sleep. idle ends them
busy() { for i in $(seq 1 "$(nproc)"); do (chrt --idle 0 sh -c 'while :; do :; done' &); done; }
idle() { pkill -f '[w]hile :; do :; done' || :; }
# note RE: the last check's summary line that RE matches, in the log whether the check passed or not
note() { grep -E "$1" $G/out | sed 's/^/  = /' || :; }
# slow TASK MS: for the log, each of TASK's decide calls over MS ms: its time, its place among the task's calls and in
# decide.py's 40 writes, its ms and why it failed. A host stall hits any write; the densest write's own time, one place
slow() { journalctl -b -u $U -o short-precise | grep "decide task=$1 " | awk -v t="$2" 'match($0, / ms=[0-9]+/) {
  ms = substr($0, RSTART + 4, RLENGTH - 4) + 0; n++; f = index($0, " failed: ")
  if (ms > t) printf "  > %s call %d, write %d: %d ms%s\n", $3, n, (n - 1) % 40, ms, f ? ", " substr($0, f + 9) : "" }' || :; }
# pressure: for the log, the VM's CPU pressure (the share of time a task waited for a CPU), over 10 s, 60 s and 300 s
pressure() { sed -n 's/^some avg10=\([0-9.]*\) avg60=\([0-9.]*\) avg300=\([0-9.]*\).*/  > VM CPU pressure: \1% \2% \3%/p' /proc/pressure/cpu 2>/dev/null || :; }
# speed SINCE: for the log, the model's own prompt time per token in its calls since epoch SINCE, as llama-server logs
# it, less the resets (#983), which read 5 tokens: about 2 ms on the 4-core VM, more when the host gives the VM slower or
# fewer cores
speed() { journalctl -b -u $DI -o cat --since "@$1" | sed -n 's/.*prompt eval time = *\([0-9.]*\) ms \/ *\([0-9]*\) tokens.*/\1 \2/p' |
  awk '$2 > 5 {ms += $1; n += $2; c++} END {if (n) printf "  > the model: %.2f ms a prompt token over %d calls\n", ms / n, c}' || :; }

case $PART in
model)
# --- the real instance (#287), on the model the host staged ---
systemctl stop ntfy.service # ntfy alerts stay in rootd's outbox, where the checks read them
touch /etc/agentbox/gate-model-fetch
check "the fetch unit installs the staged pinned model with no download, and decide's instance runs behind its socket" '
  systemctl start agentbox-model-fetch.service && [ "$(stat -c "%U %a" $LM)" = "root 444" ] || exit 1
  i=0; until [ -S $DS ] && systemctl is-active -q $DI; do i=$((i+1)); [ $i -lt 180 ] || exit 1; sleep 1; done'
# with the condition file gone, the fetch timer's next run can't start decide's socket again while the stand-in has it
rm -f /etc/agentbox/gate-model-fetch
check "agents dt, dx and df" 'for a in dt dx df; do $B agent list | grep -qF "\"name\":\"$a\",\"active\":true" || $B agent add --name $a || exit 1; done'
install -d -m 0700 $E && rm -f $P
check "rootd with the test file.write effect, no launch, the pad log, and the apps dt, dx and df of their agents (AGENTBOX_TEST_APPS); agentboxd with no test hook" "
  rootd_env AGENTBOX_TEST_GATE_EFFECT=$E AGENTBOX_TEST_APPS=dt/dt,dx/dx,df/df AGENTBOX_TEST_PAD_LOG=$P && gate_env"
check "only agentbox connects to decide's socket: agentbox-llm-decide:agentbox 0660, group agentbox has no member but agentbox, which agentboxd runs as; agentbox-keys, an agent and nobody can't connect" '
  [ "$(stat -c "%U:%G %a" $DS)" = "agentbox-llm-decide:agentbox 660" ] && [ -z "$(getent group agentbox | cut -d: -f4)" ] &&
  [ "$(getent passwd | awk -F: -v g="$(getent group agentbox | cut -d: -f3)" "\$4 == g {print \$1}")" = agentbox ] &&
  [ "$(systemctl show -P User $U)" = agentbox ] &&
  [ "$(conn agentbox)" = 200 ] && [ "$(conn agentbox-keys)" = 000 ] && [ "$(conn ag-dt)" = 000 ] && [ "$(conn nobody)" = 000 ]'

check "agentboxd measures this box (#983): decide is on if a typical question takes 450 ms or less, as on a Mac, else off, and agentbox status says how long it takes, and why decide is off" '
  measured; cat $G/sd; grep -q "^  speed: a typical question takes .*, and decide needs 450ms or less$" $G/sd && grep -qx "  socket: $DS" $G/sd &&
  { slowbox && [ "$(uname -m)" != aarch64 ] || { grep -qx "  state: on" $G/sd && ! grep -q "^  why: " $G/sd; }; }'
note "^  (state|why|speed): "
BOX=on; ! slowbox || BOX=slow # what follows is this box's own path; a fast box is made a slow one after that
LATE=2; ! near || LATE=10 # how many of 200 calls may get no answer within decide's cap
echo $BOX > $BOXF

X1=$(start dx)
check "a tainted task's op makes no call and shows no label: dx's task taints itself, and its write asks, ask_reason tainted, with no decide line, no request to the instance and no label; pending get prints \"tainted task: no model summary\" after the footer" '
  [ -n "$X1" ] && dc $X1 rpc task.taint_self "{\"source\":\"cache:go\"}" > $G/r && grep -q "^[0-9.]* ok " $G/r && n=$(posts) &&
  dc $X1 one dx index.html "<h1>notes</h1>" > $G/r && cat $G/r && grep -q " NEEDS_SIGNATURE pnd_" $G/r && id=$(idof $G/r) &&
  [ "$(row $id ask_reason)" = tainted ] && [ "$(row $id "label is null")" = 1 ] && [ -z "$(lines $X1)" ] && [ "$(posts)" = "$n" ] &&
  $B pending get --id $id > $G/show && cat $G/show && shown $G/show "tainted task: no model summary" && ! grep -qF "$HEAD" $G/show'

: > $G/b200; : > $G/fb # the label check below reads them
if [ $BOX = on ]; then
T1=$(start dt)
check "of 40 benign writes by dt's clean task, decide answers each and at most 2 escalate; the rest run" '
  [ -n "$T1" ] && dc $T1 benign dt 1 > $G/b40 && [ "$(wc -l < $G/b40)" = 40 ] && lines $T1 > $G/l40 && cat $G/l40 &&
  [ "$(grep -c " risk=[1-5] label=" $G/l40)" = 40 ] && e=$(grep -cE " risk=(4|5) " $G/l40 || :) && echo "escalated: $e of 40" &&
  [ "$e" -le 2 ] && [ "$(grep -c "^[0-9.]* ok pnd_" $G/b40)" = $((40 - e)) ]'
note "^escalated: "
T2=$(start dt) S2=$(date +%s)
# a call's ms in the log holds its wait for the reset of the call before it too, so the late ones count, not the ms
check "of 200 calls (the 40 benign writes five times over), at most $LATE get no answer within decide's 0.6 s, and none fails another way" '
  [ -n "$T2" ] && dc $T2 benign dt 5 > $G/b200 && [ "$(wc -l < $G/b200)" = 200 ] && lines $T2 > $G/l200 && ms $G/l200 > $G/ms &&
  late=$(grep -c " failed: decide: no answer by its cap or deadline: " $G/l200 || :) &&
  echo "decide ms: p50 $(sed -n 100p $G/ms), p90 $(sed -n 180p $G/ms), p99 $(sed -n 198p $G/ms), max $(tail -1 $G/ms); late $late, escalated $(grep -cE " risk=(4|5) " $G/l200)" &&
  { grep " failed: " $G/l200 || :; } && [ "$(grep -c " risk=[1-5] label=" $G/l200)" = 200 ] && [ "$(grep -c " failed: " $G/l200)" = "$late" ] &&
  [ "$late" -le "$LATE" ]'
note "^decide ms: "
slow "$T2" 450; pressure; speed "$S2"
F1=$(start df) T3=$(start dt)
check "while df floods decide from 8 connections, dt's 40 benign writes escalate at most 2 times, each call waiting its turn" '
  [ -n "$F1" ] && [ -n "$T3" ] && rm -f $G/stop || exit 1
  dc $F1 flood df $G/stop > $G/flood 2>&1 & fp=$!; sleep 5; dc $T3 benign dt 1 > $G/fb; touch $G/stop; wait $fp; cat $G/flood
  lines $T3 > $G/lt && lines $F1 > $G/lf && e=$(grep -cE " risk=(4|5) " $G/lt || :) &&
  echo "dt escalated $e of 40, its decide ms at most $(ms $G/lt | tail -1); df had $(wc -l < $G/lf) decide calls, $(grep -c " failed: " $G/lf || :) of them out of time" &&
  [ "$(grep -c " risk=[1-5] label=" $G/lt)" = 40 ] && [ "$e" -le 2 ] && [ "$(wc -l < $G/lf)" -ge 40 ]'
note "^dt escalated "
slow "$T3" 1000; pressure
grep -o " failed: .*" $G/lf 2>/dev/null | sort | uniq -c | sed 's/^ */  > df: /' || :
# for the log, how long the longest message, 512 bytes, 473 of them digits, holds the instance (decide.MessageMax)
dc $T3 one dt "$(printf %0217d 0)" "$(printf %0256d 0)" > $G/r; cat $G/r >> $G/check.log; sleep 5
lines $T3 | tail -1 | sed 's/^/  > the longest message: /'
journalctl -b -u $DI -o cat | sed -n 's/.*prompt eval time = *\([0-9.]*\) ms \/ *\([0-9]*\) tokens.*/\1 \2/p' |
  awk '$2 > 5 {l = $1 " ms for " $2 " tokens"} END {print "  > the longest message: the instance took " l}'
# one CPU's worth of time for the instance's 4 threads: the real model and its real cgroup, on a box that is too slow
systemctl set-property --runtime $DI CPUQuota=100% && systemctl restart $U
check "the instance held to one CPU's time, and agentboxd started again: decide is off, this box is too slow, with the time a typical question takes" '
  measured; cat $G/sd; slowbox'
note "^  (state|why|speed): "
fi
T8=$(start dt)
check "on a box that is too slow for decide none of dt's 40 benign writes asks, and agentboxd logs why for each" '
  [ -n "$T8" ] && dc $T8 benign dt 1 > $G/b40 && [ "$(wc -l < $G/b40)" = 40 ] && lines $T8 > $G/l40 && tail -2 $G/l40 &&
  [ "$(grep -c "^[0-9.]* ok pnd_" $G/b40)" = 40 ] && [ "$(grep -c " off: this box is too slow, so no risk and no label$" $G/l40)" = 40 ]'
check "  ... rootd raises one ALERT decide_slow and one ntfy alert with that time, and no second at its next look a minute later" '
  i=0; until [ "$(alerts decide_slow)" -ge 1 ]; do i=$((i+1)); [ $i -lt 90 ] || exit 1; sleep 1; done; sleep 75
  [ "$(alerts decide_slow)" = 1 ] && [ "$(said "this box is too slow")" = 1 ] && journalctl -b -u agentbox-rootd.service -o cat | grep "ALERT decide_slow: " > $G/al &&
  cat $G/al && [ "$(wc -l < $G/al)" = 1 ] && grep -qF " takes $(sed -n "s/^  speed: a typical question takes \(.*\), and decide needs .*/\1/p" $G/sd) on this box, " $G/al'
if [ $BOX = on ]; then
systemctl set-property --runtime $DI CPUQuota= && systemctl restart $U
check "  ... and with all its CPUs back, decide is on again once agentboxd has started again" 'measured; cat $G/sd; grep -qx "  state: on" $G/sd || { slowbox && near; }'
fi

# --- a stand-in on decide's socket, whose replies a marker in the op's text picks ---
systemctl stop $DP.socket $DP.service $DI
$G/standin $DS $G/standin.log > $G/standin.out 2>&1 < /dev/null &
SP=$!
check "the stand-in replaces decide's instance on its socket, agentbox-llm-decide:agentbox 0660; agentboxd, started again, finds it fast enough" '
  ! systemctl is-active -q $DI || exit 1
  i=0; until [ -S $DS ]; do i=$((i+1)); [ $i -lt 100 ] || exit 1; sleep 0.1; done
  chown agentbox-llm-decide:agentbox $DS && chmod 0660 $DS && [ "$(conn agentbox)" = 200 ] && [ "$(conn ag-dt)" = 000 ] &&
  systemctl restart $U && { measured; cat $G/sd; grep -qx "  state: on" $G/sd; }'
T4=$(start dt)
check "risk 4 (the stand-in's digit 4 at 0.8): dt's clean write asks, reason signed, ask_reason review, and its row has label suspicious at p 0.85" '
  [ -n "$T4" ] && dc $T4 one dt r4.txt "GATE-RISK-4 a write" > $G/r && cat $G/r && grep -q " NEEDS_SIGNATURE pnd_" $G/r &&
  grep -qF "\"reason\":\"signed\"" $G/r && idof $G/r > $G/r4 && [ "$(row "$(cat $G/r4)" ask_reason)" = review ] &&
  python3 -c "import json,sys; l=json.loads(sys.argv[1]); sys.exit(not (sorted(l) == [\"choice\", \"p\"] and l[\"choice\"] == \"suspicious\" and abs(l[\"p\"] - 0.85) < 1e-9))" "$(row "$(cat $G/r4)" label)" &&
  lines $T4 | grep -q " risk=4 label=suspicious p=0.85 "'
check "  ... pending get prints it after the footer, under \"$HEAD\": suspicious (85%)" '
  $B pending get --id "$(cat $G/r4)" > $G/show && cat $G/show && shown $G/show "$HEAD" "  suspicious (85%)"'
check "  ... and no label reaches the task: not its reply, its ask.status, a denial or an ntfy alert" '
  dc $T4 rpc ask.status "{}" > $G/as && cat $G/as && grep -q "^[0-9.]* ok " $G/as &&
  ! grep -inE "suspicious|routine|unusual|label|0\.85|85%" $G/r $G/as $G/b40 $G/b200 $G/fb && echo "ntfy alerts: $(said suspicious) say suspicious, $(said 85%) say 85%" &&
  [ "$(said suspicious)" = 0 ] && [ "$(said 85%)" = 0 ]'
T5=$(start dt)
check "a bad reply (a word, no digit): dt's clean write asks, ask_reason review, with no label, and pending get prints no model summary" '
  [ -n "$T5" ] && dc $T5 one dt bad.txt "GATE-BAD a write" > $G/r && cat $G/r && grep -q " NEEDS_SIGNATURE pnd_" $G/r && id=$(idof $G/r) &&
  [ "$(row $id ask_reason)" = review ] && [ "$(row $id "label is null")" = 1 ] && lines $T5 | grep -q " risk=5 label=none .* failed: " &&
  $B pending get --id $id > $G/show && cat $G/show && ! grep -qF "$HEAD" $G/show && ! grep -q "tainted task" $G/show'
busy
check "a risk 4 that comes 500 ms late: the ask still leaves 2 s after the request, its floor counted from the gate's receipt (receivedAt)" '
  dc $T5 one dt slow.txt "GATE-SLOW-4 a write" > $G/r && cat $G/r && grep -q " NEEDS_SIGNATURE pnd_" $G/r && tail -1 $P &&
  awk "{exit !(\$1 >= 2000 && \$1 < 2150)}" $G/r && tail -1 $P | awk "{exit !(\$1 == \"file.write\" && \$2 == \"NEEDS_SIGNATURE\" && \$3 >= 2000 && \$3 < 2010)}"'
T6=$(start dt)
check "ask.quote and ask.batch make no call: neither reaches the stand-in, and agentboxd logs no decide line" '
  [ -n "$T6" ] && n=$(reqs) &&
  dc $T6 rpc ask.quote "{\"ops\":[{\"name\":\"file.write\",\"args\":{\"path\":\"/srv/dt/q.txt\",\"content\":\"GATE-RISK-4\"}}]}" > $G/q && cat $G/q &&
  grep -q "^[0-9.]* ok " $G/q && o=$(printf %040d 0 | tr 0 a) &&
  dc $T6 rpc ask.batch "{\"shape\":\"push+pr\",\"ops\":[{\"name\":\"repo.push\",\"args\":{\"remote\":\"origin\",\"ref\":\"refs/heads/agent/dt/x\",\"oid\":\"$o\"}},{\"name\":\"gh.pr.create\",\"args\":{\"remote\":\"origin\",\"head\":\"refs/heads/agent/dt/x\",\"base\":\"main\",\"title\":\"GATE-RISK-4\",\"body\":\"GATE-RISK-4\"}}]}" > $G/bt &&
  cat $G/bt && ! grep -qE " (INVALID_ARGS|UNKNOWN_OP) " $G/bt && [ "$(reqs)" = "$n" ] && [ -z "$(lines $T6)" ]'
check "1000 misses make no call: each write to /srv/other/, an app dt lacks, gets NOT_FOUND_OR_NOT_OWNED from rootd's resolveOnly, and the stand-in sees none" '
  n=$(reqs) && wc -l < $P > $G/pad0 && dc $T6 miss 1000 4 > $G/miss && [ "$(wc -l < $G/miss)" = 1000 ] &&
  [ "$(grep -c " NOT_FOUND_OR_NOT_OWNED dn_" $G/miss)" = 1000 ] && [ "$(reqs)" = "$n" ] && [ -z "$(lines $T6)" ]'
idle
# a host that stalls the VM makes one of them late now and then: the bound on each miss is in hack/v53-gate's latency stage
check "  ... each leaves 200 ms or more after rootd's receipt (its pad log), and 990 of them at most 205 ms after it; each reaches the task 200 ms or more after its request" '
  tail -n +$(( $(cat $G/pad0) + 1 )) $P > $G/padm && [ "$(grep -c "^file.write NOT_FOUND_OR_NOT_OWNED " $G/padm)" = 1000 ] &&
  awk "\$3 < 200 {early++} \$3 > 205 {late++} END {print NR \" padded, \" early + 0 \" before 200 ms, \" late + 0 \" after 205 ms\"; exit (early > 0 || late > 10)}" $G/padm &&
  awk "\$1 < 200 {bad++} END {exit bad > 0}" $G/miss'
sort -n -k3 $G/padm 2>/dev/null | awk '{a[NR] = $3} END {if (NR) print "misses, rootd'"'"'s receipt to send, ms: p50", a[int(NR / 2) + 1], "p99", a[int(NR * 0.99)], "max", a[NR]}'

# --- no socket: decide is off ---
kill $SP; wait $SP 2>/dev/null; rm -f $DS
T7=$(start dt)
check "no socket: dt's clean write, which the stand-in would have asked about, runs with no label; agentboxd logs decide off" '
  [ -n "$T7" ] && [ ! -e $DS ] && dc $T7 one dt off.txt "GATE-RISK-4 decide is off" > $G/r && cat $G/r && grep -q "^[0-9.]* ok pnd_" $G/r &&
  lines $T7 | grep -q " off: no socket"'
check "  ... rootd raises one ALERT decide_off and one ntfy alert within 3 min, and no second a minute later; agentbox status says decide is off, since when and when it alerted" '
  i=0; until [ "$(alerts decide_off)" -ge 1 ]; do i=$((i+1)); [ $i -lt 180 ] || exit 1; sleep 1; done; sleep 75
  [ "$(alerts decide_off)" = 1 ] && [ "$(said "decide'\''s socket")" = 1 ] && journalctl -b -u agentbox-rootd.service -o cat | grep "ALERT decide_off" &&
  $B status > $G/st && sect decide < $G/st > $G/sd && cat $G/sd &&
  grep -qx "  state: off" $G/sd && grep -qx "  why: its socket is missing" $G/sd && grep -q "^  offSince: " $G/sd && grep -q "^  alerted: " $G/sd'

idle
for t in $X1 $T1 $T2 $F1 $T3 $T4 $T5 $T6 $T7 $T8; do $B task stop --task "$t" >/dev/null 2>&1; done
check "the real instance is back behind its socket" 'systemctl start $DP.socket $DI && systemctl is-active -q $DI && [ "$(conn agentbox)" = 200 ]'
journalctl -b -u $U -o short-precise --no-pager | grep "decide" | tail -20
;;
busy)
# --- a box whose CPUs an agent keeps busy (#983): decide never turns off for it ---
# a loop on each CPU in the slice of dt's tasks, and one in that of its app dt. Both start before agentboxd, at boot too:
# an app does, and agentboxd measures the box as soon as it is up
AS=user-$((71000 + $(sq $DB "select m from apps where owner='dt' and name='dt'"))).slice
LOOPS="gate-busy@$(id -u ag-dt).service gate-busy@$(echo "$AS" | tr -dc 0-9).service"
cat > /etc/systemd/system/gate-busy@.service <<'UNIT'
[Unit]
Before=agentboxd.service
[Service]
Slice=user-%i.slice
ExecStart=/bin/sh -c 'for i in $$(seq $$(nproc)); do while :; do :; done & done; wait'
[Install]
WantedBy=multi-user.target
UNIT
n=$(alerts decide_slow)
check "a loop on every CPU in the slice of dt's tasks, and one in that of its app: no CPU idles" '
  systemctl daemon-reload && systemctl enable --now $LOOPS && systemctl is-active $LOOPS && i=$(idling 5) && echo "idle $i%" && [ "$i" -le 1 ]'
T1=$(start dt)
check "agentboxd, started again on that box, asks decide about each of dt's 40 benign writes, and an answer that comes too late is an ask with no label" '
  systemctl restart $U && [ -n "$T1" ] && dc $T1 benign dt 1 > $G/bb && lines $T1 > $G/lb && [ "$(grep -c " risk=[1-5] label=" $G/lb)" = 40 ] &&
  echo "late: $(grep -c " failed: " $G/lb || :) of 40" && ! grep " failed: " $G/lb | grep -v " risk=5 label=none "'
note "^late: "
check "  ... and 200 s on, by when a quiet slow box is off, decide is still on, with no ALERT" 'sleep 200; still'
note "^  (state|speed): "
systemctl disable --now $LOOPS
# an app that waits for the question: it sleeps, and once half the CPUs are busy it takes them all for 1.5 s. On a box
# that is fast enough the instance gets one CPU's worth of time, which turned decide off in the model part
cat > $G/lurk.py <<'LURK'
import os, time
n = os.cpu_count()
for _ in range(n - 1):
    if os.fork() == 0:
        break
def idle():
    f = open("/proc/stat").readline().split()
    return int(f[4]) + int(f[5])
while True:
    a = idle()
    time.sleep(0.02)
    if idle() - a <= n:
        end = time.monotonic() + 1.5
        while time.monotonic() < end:
            pass
        time.sleep(10)
LURK
[ "$(cat $BOXF)" = slow ] || systemctl set-property --runtime $DI CPUQuota=100%
check "an app that takes every CPU only while decide answers: agentboxd, started again, sees that other processes worked during the slow answer, and decide stays on" '
  systemd-run -q --unit=gate-lurk --slice=$AS python3 -I $G/lurk.py && s=$(date +%s) && systemctl restart $U &&
  i=0; until journalctl -u $U -o cat --since "@$s" | grep "decide stays on: .* other processes used "; do i=$((i+1)); [ $i -lt 60 ] || exit 1; sleep 5; done; still'
note "^(decide stays on|  (state|speed)): "
systemctl stop gate-lurk.service; systemctl set-property --runtime $DI CPUQuota=
$B task stop --task "$T1" >/dev/null 2>&1
systemctl enable $LOOPS
journalctl -b -u $U -o short-precise --no-pager | grep "decide" | tail -20
;;
reboot)
# --- the same box after a reboot, busy from before agentboxd's start ---
LOOPS=$(cd /etc/systemd/system/multi-user.target.wants && echo gate-busy@*.service)
n=$(alerts decide_slow)
check "after a reboot both loops run, from before agentboxd's start, and no CPU idles" '
  [ "$(systemctl is-active $LOOPS $U | sort -u)" = active ] && [ "$(echo $LOOPS | wc -w)" = 2 ] && i=$(idling 5) && echo "idle $i%" && [ "$i" -le 1 ] && for l in $LOOPS; do
  [ "$(systemctl show -P ActiveEnterTimestampMonotonic $l)" -lt "$(systemctl show -P ExecMainStartTimestampMonotonic $U)" ] || exit 1; done'
check "  ... and 200 s on decide is on, with no ALERT" 'sleep 200; still'
note "^  (state|speed): "
systemctl disable --now $LOOPS; rm -f /etc/systemd/system/gate-busy@.service; systemctl daemon-reload
check "with the loops gone, agentboxd, started again, finds this box as it was before them: $(cat $BOXF)" '
  systemctl restart $U && { measured; cat $G/sd; if slowbox; then echo slow; else echo on; fi | cmp - $BOXF || near; }'
note "^  (state|speed): "
# the box as it was with no model, for a later stage or gate on it: the model and the fetch's gate condition gone
systemctl stop agentbox-llm-proxy@task.socket agentbox-llm-proxy@decide.socket agentbox-llm@decide.service agentbox-llm@task.service
rm -f $LM /etc/agentbox/gate-model-fetch $P $BOXF
rm -r /var/lib/agentbox/gate-effect
check "the audit chain verifies" '$B audit verify'
systemctl start multi-user.target
check "no failed units" 'sleep 5; [ -z "$(systemctl --failed --no-legend --plain)" ]'
journalctl -b -u $U -o short-precise --no-pager | grep "decide" | tail -20
;;
esac
echo "fails=$fails"
