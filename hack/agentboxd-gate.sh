#!/bin/sh
# Week 4 agentboxd gate (PLAN.md row 4; ARCHITECTURE.md §2, §2.1, §5.2, §5.6, §9) on the local QEMU VM, UEFI,
# none mode, through the real agentboxd, rootd and auditd.
#   hack/agentboxd-gate.sh [uefi|bios] [install|checks|cedar|decide ...]   default: install checks, in order
# uefi (default) is the host's arch, bios amd64 (hack/gate.sh's boot modes); only install uses it.
# install  hack/gate.sh none: the unattended install and the release pipeline, so the units and gen/ arrive the real way.
# checks   agentboxd runs with PrivateNetwork and AF_UNIX only. A task that `agentbox task new` starts through rootd's
#          task.start, with the launch skipped (AGENTBOX_TEST_NO_LAUNCH), gets its gate socket, usable by that agent's
#          uid only. With rootd's test effect for file.write (AGENTBOX_TEST_GATE_EFFECT) and gt's app gt, which
#          AGENTBOX_TEST_APPS makes as a deploy would (#746): a valid request is INTENT
#          (body hashed), ACK, effect, RESULT, with the task and agent from the socket and the chain from rootd's
#          registry. A request that fails its schema (rootd's own check, for a live op), spoofs provenance or names an
#          op no agent may call gets a typed agentbox-denial/v1 that passes the in-task check and names no rule, and no
#          INTENT and no effect; a floor denial's rule is only in rootd's journal, under its id. app.status{app:
#          "Bad-Name"} gets INVALID_ARGS at /app from the gate, an app name being the registry's app kind, and rootd sees
#          nothing (#736). app.status of gt's own app is rootd's read of its row, with no INTENT; gc's app and a missing
#          name get the same NOT_FOUND_OR_NOT_OWNED bytes from rootd, 200 ms or more after the request (#746). An op
#          rootd has no executor for, disk.usage, is FLOOR_NEVER{never_available}. With AGENTBOX_TEST_AUDIT_RAW=1 rootd
#          sends the body unhashed: auditd NACKs the INTENT and no effect runs. With no test effect, file.write runs
#          rootd's own executor: the file lands in gt's app store (#28). An INTENT carrying a secret (secret.set's
#          drop-class value) or an unhashed gh.* body is NACKed too, and no RESULT can follow it. No refused value is
#          in the audit dir. A line of 256 MiB gets CAP_REACHED{body_bytes}. A task that holds its gate socket's 8
#          connections gets CAP_REACHED{connections} at once for a ninth, and 200 more each get it or a close; another
#          task's socket still answers, and agentboxd neither restarts nor grows its peak RSS (VmHWM) 64 MiB past its
#          RSS before those checks (#115). A memory.write line a byte over its 64 KiB cap gets CAP_REACHED{body_bytes}
#          from the gate, naming the op. Its denial id, the long line's and the ninth's each have a DENY record by gate
#          (#457). task stop removes the socket. The chain verifies.
# cedar    #348, Cedar on every request, with tasks rootd starts with no launch and its test file.write effect: a clean
#          write to gt's app, /srv/gt/a, runs. #746: every app a request names is the caller's own for Cedar, and rootd
#          resolves the name in the caller's namespace alone: a write to /srv/other/a, gt having no app other, and
#          app.status of gc's app and of a missing name each get rootd's NOT_FOUND_OR_NOT_OWNED, the same bytes, 200 ms
#          or more after the request, and gt's own app.status its fields; disk.usage is FLOOR_NEVER{never_available} from
#          rootd, which has no executor for it. With gt's app hidden missing for Cedar (the strict test hook
#          AGENTBOX_TEST_MISSING_APPS), a clean write to it, which the floor runs, is NEEDS_SIGNATURE reason signed, its
#          ask_reason Cedar's cause; its app.status is NOT_FOUND_OR_NOT_OWNED by cedar 200 ms or more after the request,
#          from agentboxd alone, and app.start the same through rootd, with no INTENT; a day share of 0 (budget set)
#          and AGENTBOX_TEST_RISK_OPS each make a clean write ask, as spend and review; a custom forbid on a tainted
#          repo.create denies it with DENIED_POLICY cedar.custom, the policy id in the DENY record's detail only,
#          task_denials by cedar, and no repo; with auditd stopped, a clean task's repo.create is denied the same way; a
#          client posing as agentboxd on rootd.sock gets bad_request with no cedar object or a gate denial in it, and
#          BUSY with no P for another policy digest; after an agentboxd restart the rebound task's write still runs.
#          #639: under the forbid again, that client's Run of a clean task's repo.create, on the taint epochs
#          agentboxd's Cedar read before the task tainted itself, is BUSY with no P and no repo, and the same request
#          through the task's gate is DENIED_POLICY. The chain verifies.
# decide   #31 and #983 (ARCHITECTURE.md §5.5, §10, Appendix D), agentboxd's decide on the real agentbox-llm@decide: the
#          host stages the pinned model from its cache (hack/llm-gate/model.sh) for the fetch unit's root step to
#          install, and the box half is hack/agentboxd-gate/decide.sh, with tasks rootd starts with no launch, its test
#          file.write effect and the apps AGENTBOX_TEST_APPS makes. Only agentbox can connect to decide's socket.
#          agentboxd measures the box, and agentbox status says that decide is on, or that it is off because this box is
#          too slow, with the time a typical question takes. A tainted task's write makes no call to the instance and
#          its ask has no label; pending get says "tainted task: no model summary". If decide is on: of 40 benign writes
#          (hack/agentboxd-gate/decide.py's, code, docs and config, more than half of them past the 256 bytes decide
#          reads) at most 2 escalate; of 200 calls at most 2 get no answer within decide's 0.6 s, or 10 where a typical
#          question takes over 350 ms, since the longest 2 of the 40 then take about that long, and none fails another
#          way; while another agent floods decide from 8 connections, the 40 escalate at most twice; then an instance
#          held to one CPU's time turns decide off. On a slow box, this one or made so, which a Mac's VM must not be,
#          none of the 40 asks, and rootd raises one ALERT decide_slow and one ntfy alert. Then a stand-in on decide's
#          socket (hack/agentboxd-gate/standin) whose reply a marker in the text picks: risk 4 makes a clean write ask,
#          with label suspicious at p 0.85 in its row only, which pending get prints after the footer under the
#          untrusted heading, and which no task reply, ask.status or ntfy alert holds; a bad reply makes it ask with no
#          label; a risk 4 500 ms late still leaves 2 s after the request (receivedAt); ask.quote, ask.batch and 1,000
#          misses make no call; each miss leaves 200 ms or more after rootd's receipt (its pad log), and 990 of them at
#          most 205 ms after it, since a host that stalls the VM makes one late now and then: the bound on each is in
#          hack/v53-gate.sh's latency stage. With no socket a clean write runs, rootd raises one ALERT decide_off and
#          one ntfy alert, and status says decide is off. On the real instance again, with a loop on every CPU in the
#          slice of an agent's tasks and one in that of its app, agentboxd starts again and decide stays on, a late
#          answer being an ask, and so it does with an app that takes the CPUs only while decide answers. After a reboot
#          with both loops running from before agentboxd's start it is on too. With the loops gone, agentboxd finds the
#          box as it was at first; one within 100 ms of the limit may come out either way each time. The model goes again
#          after. The chain verifies. For a failed latency check, the log lists each slow call, the VM's CPU pressure and
#          the model's time a prompt token, and .vm/decide-hostload.txt the host's load every 10 s.
# After the last stage, agent remove takes gt, gc and decide's dt, dx and df off the box: host-gates runs its later
# gates there, and quota-ntfy's expect no agent.
# PASS/FAIL lines go to .vm/agentboxd-gate.txt, command output to .vm/agentboxd-gate.log; exit 1 on any FAIL.
# AGENTBOX_VM_ID and AGENTBOX_ISO_DIR pass through to vm.sh and gate.sh. Test VMs only (password "x").
set -eu
ROOT=$(cd "$(dirname "$0")/.." && pwd)
cd "$ROOT"
VM="$ROOT/.vm"
BOOT=uefi; case ${1:-} in uefi|bios) BOOT=$1; shift ;; esac
G=none; [ "$BOOT" = uefi ] || G=none-bios # gate.sh writes .vm/gate-$G.txt
[ $# -gt 0 ] || set -- install checks
OUT="$VM/agentboxd-gate.txt" LOG="$VM/agentboxd-gate.log"
mkdir -p "$VM"
: > "$OUT"
! command -v caffeinate >/dev/null || { caffeinate -i -w $$ & }
log() { printf '%s %s\n' "$(date +%H:%M:%S)" "$*" | tee -a "$OUT"; }
die() { log "ABORT $*"; exit 1; }
root() { { echo x; cat; } | hack/vm.sh ssh 'sudo -S -p "" sh -s'; } # stdin: a script run as root on the VM
bootid() { hack/vm.sh ssh cat /proc/sys/kernel/random/boot_id 2>/dev/null || :; }
running() { [ -f "$VM/qemu.pid" ] && kill -0 "$(cat "$VM/qemu.pid")" 2>/dev/null; }
wait_boot() {
  end=$(( $(date +%s) + $2 ))
  while :; do b=$(bootid); [ -n "$b" ] && [ "$b" != "$1" ] && return 0; [ "$(date +%s)" -lt $end ] || return 1; sleep 5; done
}
up() { running || { hack/vm.sh boot >>"$LOG" 2>&1 & }; wait_boot none 900 || die "no SSH (see $VM/boot-*.log)"
  echo '[ "$(timeout 600 systemctl is-system-running --wait)" = running ] || systemctl --failed --no-pager' | root >>"$LOG" 2>&1 || :; }
guest() {
  root >"$VM/guest.out" 2>>"$LOG" || :
  while IFS= read -r l; do case $l in PASS*|FAIL*) log "$l" ;; *) printf '%s\n' "$l" >>"$LOG" ;; esac; done <"$VM/guest.out"
  grep -q '^fails=' "$VM/guest.out" || log "FAIL the check block on the VM did not finish (see $LOG)"
}

for s; do case $s in
install)
  hack/gate.sh none "$BOOT" >>"$LOG" 2>&1 || die "hack/gate.sh none failed; see $VM/gate-$G.txt"
  log "PASS install: hack/gate.sh none (install, release pipeline, firstboot, no failed units)" ;;
checks)
  up
  guest <<'EOF'
fails=0
check() { if (eval "$2") >>/tmp/gate-check.log 2>&1; then echo "PASS $1"; else echo "FAIL $1"; fails=$((fails+1)); fi; }
B=/var/lib/agentbox/current/bin/agentbox
A=/var/lib/agentbox/audit
U=agentboxd.service
E=/var/lib/agentbox/gate-effect
D=/run/systemd/system/agentbox-rootd.service.d DG=/run/systemd/system/agentboxd.service.d
intents() { cat $A/seg-*.jsonl | grep -c '"type":"INTENT"' || :; }
effects() { ls $E | wc -l; }
call() { runuser -u ag-gt -- $B gate call --socket $S "$1" > /tmp/gate-reply; r=$?; cat /tmp/gate-reply; return $r; }
# denied CODE REQ [FIELD]: a -32010 error with that code; its denial passes the in-task check (gate call runs it),
# names no rule, and points at FIELD with a fix remedy; no new INTENT and no effect
denied() { i=$(intents) e=$(effects); call "$2" && grep -qF '"code":-32010' /tmp/gate-reply && grep -qF "\"message\":\"$1\"" /tmp/gate-reply &&
  grep -qF "\"code\":\"$1\"" /tmp/gate-reply && grep -qF '"v":1,"id":"dn_' /tmp/gate-reply && ! grep -qF '"rule":' /tmp/gate-reply &&
  { [ -z "${3:-}" ] || { grep -qF "\"subject\":{\"pointer\":\"$3\"}" /tmp/gate-reply && grep -qF "{\"kind\":\"fix\",\"field\":\"$3\",\"expect\":\"" /tmp/gate-reply; }; } &&
  [ "$(intents)" = "$i" ] && [ "$(effects)" = "$e" ]; }
# logged RULE: the last reply is a floor denial, and rootd's journal has its DENY line with RULE under the same id
logged() { id=$(sed -n 's/.*"id":"\(dn_[0-9A-Z]*\)".*/\1/p' /tmp/gate-reply); [ -n "$id" ] && grep -qF '"by":"floor"' /tmp/gate-reply &&
  for n in 1 2 3 4 5; do journalctl -b -u agentbox-rootd.service -o cat | grep -qF "rule=$1 id=$id" && return 0; sleep 1; done; return 1; }
# rootd_env ENV...: rootd restarted with ENV and AGENTBOX_TEST_NO_LAUNCH=1, which every restart keeps: a live task's
# watch would find no cgroup and stop it
rootd_env() { mkdir -p $D && printf '[Service]\nEnvironment=AGENTBOX_TEST_NO_LAUNCH=1 %s\n' "$*" > $D/50-gate-test.conf && systemctl daemon-reload &&
  systemctl restart agentbox-rootd.service && systemctl is-active -q agentbox-rootd.service; }
# gate_env ENV...: agentboxd restarted with ENV. Every app a request names is the task's agent's own for its Cedar
# pass, but the names AGENTBOX_TEST_MISSING_APPS lists, which Cedar takes as missing (#746)
gate_env() { mkdir -p $DG && printf '[Service]\nEnvironment=%s\n' "$*" > $DG/50-gate-test.conf && systemctl daemon-reload &&
  systemctl restart $U && systemctl is-active -q $U; }
# start AGENT: a task of AGENT's from task new, which rootd starts with no launch; prints its id
start() { echo "a gate task" | $B task new --agent "$1" | sed -n 's/.*"task":"\(task_[0-9A-Z]*\)".*/\1/p'; }

P=$(systemctl show -P MainPID $U)
check "agentboxd is active and matched the op registry" 'systemctl is-active -q $U && journalctl -b -u $U -o cat | grep -q "op registry matches .*/gen: [0-9]* ops, digest [0-9a-f]\{64\}$"'
check "  ... PrivateNetwork=yes and RestrictAddressFamilies=AF_UNIX" '[ "$(systemctl show -P PrivateNetwork $U)" = yes ] && [ "$(systemctl show -P RestrictAddressFamilies $U)" = AF_UNIX ]'
check "  ... in its own network namespace, with only Unix sockets open" '[ "$(readlink /proc/$P/ns/net)" != "$(readlink /proc/1/ns/net)" ] &&
  ! ls -l /proc/$P/fd | grep socket: | while read -r l; do i=${l##*socket:[}; i=${i%]}; cat /proc/$P/net/unix /proc/net/unix | grep -qE " $i( |\$)" || echo $i; done | grep -q .'
check "svc-gate.sock is agentbox:root 0600, rootd.sock agentbox:agentbox 0600" '[ "$(stat -c "%U:%G %a" /run/agentbox-rootd/svc-gate.sock)" = "agentbox:root 600" ] &&
  [ "$(stat -c "%U:%G %a" /run/agentbox-rootd/rootd.sock)" = "agentbox:agentbox 600" ]'
check "systemd-analyze verify: agentboxd and its sockets" 'systemd-analyze verify agentboxd.service agentboxd-svc-gate.socket agentbox-rootd-gate.socket'

check "agents gt and gc" 'for a in gt gc; do $B agent list | grep -qF "\"name\":\"$a\",\"active\":true" || $B agent add --name $a || exit 1; done'
install -d -m 0700 $E
check "rootd with the test file.write effect, and gt's app gt and gc's app web, which AGENTBOX_TEST_APPS makes (#746)" "rootd_env AGENTBOX_TEST_GATE_EFFECT=$E AGENTBOX_TEST_APPS=gt/gt,gc/web"
check "  ... and agentboxd with no test hook: every app a request names is the task agent's own for Cedar (#746)" 'gate_env &&
  ! journalctl -u $U -o cat --since "-1min" | grep -qF "Cedar: the apps"'
G1=$(start gt)
S=/run/agentbox-gate/t/$G1/gate.sock
check "task new starts G1 (agent gt) through task.start; agentboxd lists it on svc-gate.sock" '[ -n "$G1" ] && $B gate list | grep -qF "\"$G1\""'
check "  ... a non-root peer is refused there" '! runuser -u agentbox -- $B gate list'
check "gate.sock is agentbox:ag-gt 0660 in the 2750 dir" '[ "$(stat -c "%U:%G %a" $S)" = "agentbox:ag-gt 660" ]'
check "  ... another uid can't connect, and root's connection is refused by SO_PEERCRED" '! runuser -u nobody -- $B gate call --socket $S "{}" && ! $B gate call --socket $S "{}"'

body="gate-body-$$-plaintext"
sum=$(printf %s "$body" | sha256sum | cut -d" " -f1)
check "a valid file.write: result with its run row's pending id (#351), INTENT then RESULT, the effect ran once" '
  i=$(intents) e=$(effects); call "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"file.write\",\"params\":{\"path\":\"/srv/gt/a\",\"content\":\"$body\"}}" &&
  id=$(sed -n "s/.*\"opId\":\"\(pnd_[0-9A-Z]*\)\".*/\1/p" /tmp/gate-reply) && [ -n "$id" ] && [ "$(cat $E/$id)" = "$body" ] &&
  [ "$(effects)" = $((e+1)) ] && [ "$(intents)" = $((i+1)) ] &&
  cat $A/seg-*.jsonl | grep "\"opId\":\"$id\"" > /tmp/gate-op && [ "$(wc -l < /tmp/gate-op)" = 2 ] &&
  head -1 /tmp/gate-op | grep -q "\"type\":\"INTENT\"" && tail -1 /tmp/gate-op | grep -q "\"type\":\"RESULT\".*\"status\":\"executed\""'
check "  ... the INTENT names task G1 and agent gt from the socket, chain [human:root, agent:gt] from rootd's registry, and holds the body as {sha256, len} only" '
  head -1 /tmp/gate-op | grep -F "\"task\":\"$G1\"" | grep -F "\"agent\":\"gt\"" | grep -F "\"chain\":[\"human:root\",\"agent:gt\"]" | grep -F "\"origin\":\"gate\"" |
  grep -qF "\"content\":{\"len\":${#body},\"sha256\":\"$sum\"}" && ! grep -rqF "$body" $A'
check "schema: a missing field is INVALID_ARGS /content, no INTENT, no effect" 'denied INVALID_ARGS "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"file.write\",\"params\":{\"path\":\"/srv/gt/a\"}}" /content'
check "schema: a wrong type is INVALID_ARGS /content" 'denied INVALID_ARGS "{\"jsonrpc\":\"2.0\",\"id\":3,\"method\":\"file.write\",\"params\":{\"path\":\"/srv/gt/a\",\"content\":7}}" /content'
check "schema: a spoofed task in params is INVALID_ARGS /task" 'denied INVALID_ARGS "{\"jsonrpc\":\"2.0\",\"id\":4,\"method\":\"file.write\",\"params\":{\"path\":\"/srv/gt/a\",\"content\":\"x\",\"task\":\"G2\"}}" /task'
check "schema: a body with the op marker is INVALID_ARGS /body" 'denied INVALID_ARGS "{\"jsonrpc\":\"2.0\",\"id\":5,\"method\":\"gh.pr.comment\",\"params\":{\"remote\":\"r\",\"number\":1,\"body\":\"agentbox-op: x\"}}" /body'
check "an unknown op is UNKNOWN_OP" 'denied UNKNOWN_OP "{\"jsonrpc\":\"2.0\",\"id\":6,\"method\":\"file.delete\",\"params\":{}}"'
check "an admin op (secret.set) is UNKNOWN_OP and its value is never logged" 'denied UNKNOWN_OP "{\"jsonrpc\":\"2.0\",\"id\":7,\"method\":\"secret.set\",\"params\":{\"name\":\"k\",\"value\":\"sk-gate-secret-1\"}}" &&
  ! grep -rqF sk-gate-secret-1 $A && ! journalctl -b -o cat | grep -qF sk-gate-secret-1'
check "a registry op rootd can't run yet is FLOOR_NEVER{never_available} from the floor (rule floor.not_built), relayed" 'denied FLOOR_NEVER "{\"jsonrpc\":\"2.0\",\"id\":8,\"method\":\"disk.usage\",\"params\":{}}" &&
  grep -qF "\"what\":\"never_available\"" /tmp/gate-reply && logged floor.not_built'
# #736: an app name is the registry's app kind, no hyphen or capital: the gate refuses a read whose arg fails its kind,
# at the field and with no value, and never calls rootd
check "app.status{app: Bad-Name} is INVALID_ARGS /app by gate, with no rootd call (#736)" 'n=$(journalctl -b -u agentbox-rootd.service -o cat | grep -c "op=app.status" || :)
  denied INVALID_ARGS "{\"jsonrpc\":\"2.0\",\"id\":10,\"method\":\"app.status\",\"params\":{\"app\":\"Bad-Name\"}}" /app && grep -qF "\"by\":\"gate\"" /tmp/gate-reply &&
  ! grep -qF Bad-Name /tmp/gate-reply && journalctl -b -u $U -o cat | grep -q "DENY by=gate task=$G1 op=app.status code=INVALID_ARGS rule=gate.schema" &&
  [ "$(journalctl -b -u agentbox-rootd.service -o cat | grep -c "op=app.status" || :)" = "$n" ]'
# #746: app.status is rootd's own read of the caller's app row, with no INTENT; it resolves a name in the caller's
# namespace only, so gc's app and a missing name get one NOT_FOUND_OR_NOT_OWNED, 200 ms or more after the request
check "app.status of gt's own app gt: rootd's read of its row, state stopped, exposure none and its time, with no INTENT (#746)" 'i=$(intents)
  call "{\"jsonrpc\":\"2.0\",\"id\":11,\"method\":\"app.status\",\"params\":{\"app\":\"gt\"}}" &&
  python3 -c "import json,sys; r=json.load(open(sys.argv[1]))[\"result\"]; v=r[\"result\"]; sys.exit(0 if r[\"opId\"] == \"\" and sorted(v) == [\"exposure\", \"state\", \"updatedAt\"] and v[\"state\"] == \"stopped\" and v[\"exposure\"] == \"none\" else 1)" /tmp/gate-reply &&
  [ "$(intents)" = "$i" ]'
# timed NAME: gt's app.status of NAME through the gate, its reply in /tmp/gate-reply and its ms in /tmp/gate-ms
timed() { t0=$(date +%s%N); call "{\"jsonrpc\":\"2.0\",\"id\":12,\"method\":\"app.status\",\"params\":{\"app\":\"$1\"}}"; r=$?
  echo $(( ($(date +%s%N) - t0) / 1000000 )) > /tmp/gate-ms; return $r; }
check "app.status of gc's app web and of a missing name: one NOT_FOUND_OR_NOT_OWNED from rootd, the same bytes but the id, 200 ms or more after the request (#746)" '
  timed web; sed "s/dn_[0-9A-Z]*/dn_X/" /tmp/gate-reply > /tmp/gate-web && [ "$(cat /tmp/gate-ms)" -ge 200 ] &&
  grep -qF "\"code\":\"NOT_FOUND_OR_NOT_OWNED\"" /tmp/gate-web && grep -qF "\"by\":\"floor\"" /tmp/gate-web && logged floor.resolve &&
  timed nosuch; [ "$(cat /tmp/gate-ms)" -ge 200 ] && [ "$(sed "s/dn_[0-9A-Z]*/dn_X/" /tmp/gate-reply)" = "$(cat /tmp/gate-web)" ]'
check "  ... and the gate logged a DENY line per refusal of its own; rootd answered the live ops' four schema refusals (#348)" '
  [ "$(journalctl -b -u $U -o cat | grep -c "DENY by=gate task=$G1")" -ge 2 ] &&
  [ "$(journalctl -b -u agentbox-rootd.service -o cat | grep -c "code=INVALID_ARGS rule=floor.schema")" -ge 4 ]'

raw="raw-body-$$-plaintext"
check "rootd sending the body unhashed (AGENTBOX_TEST_AUDIT_RAW=1)" "rootd_env AGENTBOX_TEST_GATE_EFFECT=$E AGENTBOX_TEST_AUDIT_RAW=1"
check "  ... auditd NACKs the INTENT: EFFECT_FAILED, no INTENT, no effect, the body is nowhere in the audit dir" '
  denied EFFECT_FAILED "{\"jsonrpc\":\"2.0\",\"id\":9,\"method\":\"file.write\",\"params\":{\"path\":\"/srv/gt/a\",\"content\":\"$raw\"}}" &&
  logged audit.bad_record && ! grep -rqF "$raw" $A &&
  journalctl -b -u agentbox-auditd.service -o cat | grep -qF "INTENT from rootd NACKed: /args/content: hash-class field not in {sha256, len} form"'
check "an INTENT with a secret (secret.set value) is NACKed BAD_RECORD; no RESULT can follow it" '
  ! $B audit send --socket /run/agentbox-audit/rootd.sock "{\"type\":\"INTENT\",\"opId\":\"gate-sec-1\",\"name\":\"secret.set\",\"origin\":\"admin\",\"args\":{\"name\":\"k\",\"value\":\"sk-gate-secret-2\"}}" > /tmp/gate-a &&
  grep -qF "\"code\":\"BAD_RECORD\"" /tmp/gate-a && grep -qF "/args/value: drop-class field present" /tmp/gate-a &&
  ! $B audit send --socket /run/agentbox-audit/rootd.sock "{\"type\":\"RESULT\",\"opId\":\"gate-sec-1\",\"status\":\"executed\"}" | grep -qF "\"ok\":true" &&
  ! grep -rqF sk-gate-secret-2 $A && ! journalctl -b -o cat | grep -qF sk-gate-secret-2'
check "an INTENT with an unhashed gh.pr.comment body is NACKed BAD_RECORD" '
  ! $B audit send --socket /run/agentbox-audit/rootd.sock "{\"type\":\"INTENT\",\"opId\":\"gate-body-1\",\"name\":\"gh.pr.comment\",\"args\":{\"remote\":\"r\",\"number\":1,\"body\":\"gate-unhashed-3\"}}" > /tmp/gate-a &&
  grep -qF "/args/body: hash-class field not in {sha256, len} form" /tmp/gate-a && ! grep -rqF gate-unhashed-3 $A'

check "rootd back without the test hooks, but for the launch it skips" 'rootd_env'
check "  ... and without the test effect, a valid file.write runs rootd's own executor (#28): the file lands in gt's app store, the app's, with INTENT then RESULT" 'i=$(intents) e=$(effects)
  call "{\"jsonrpc\":\"2.0\",\"id\":10,\"method\":\"file.write\",\"params\":{\"path\":\"/srv/gt/a\",\"content\":\"x\"}}" &&
  id=$(sed -n "s/.*\"opId\":\"\(pnd_[0-9A-Z]*\)\".*/\1/p" /tmp/gate-reply) && [ -n "$id" ] && d=$(dirname /srv/app-*/a) && [ "$(cat $d/a)" = x ] &&
  [ "$(stat -c %U $d/a)" = "app-${d##*-}" ] && [ "$(effects)" = "$e" ] && [ "$(intents)" = $((i+1)) ] &&
  cat $A/seg-*.jsonl | grep "\"opId\":\"$id\"" | tail -1 | grep -q "\"type\":\"RESULT\".*\"status\":\"executed\""'
# --- #115: a task's gate socket at its connection cap ---
cat > /tmp/gate-conns.py <<'PY'
# gate-conns.py SOCK OTHER: a memory.write line a byte over its cap on SOCK, then a line of 256 MiB; 8 served connections
# held on SOCK, then a ninth, then 200 more, each with a line partway; then one on OTHER, another task's socket
import json, socket, sys, time
def conn(p):
    c = socket.socket(socket.AF_UNIX)
    c.settimeout(5)
    c.connect(p)
    return c
def line(c):
    b = b""
    while not b.endswith(b"\n"):
        try:
            d = c.recv(4096)
        except OSError:
            break
        if not d:
            break
        b += d
    return b
def denial(r):
    try:
        return (json.loads(r).get("error") or {}).get("data") or {}
    except ValueError:
        return {}
c = conn(sys.argv[1])
head, tail = b'{"jsonrpc":"2.0","id":1,"method":"memory.write","params":{"body":"', b'"}}'
c.sendall(head + b"x" * ((64 << 10) + 1 - len(head) - len(tail)) + tail + b"\n")
d = denial(line(c))
print("over", d.get("code"), d.get("what"), "limit=%s" % d.get("limit"), "by=%s" % d.get("by"), "op=%s" % d.get("op"), "dn=%s" % d.get("id"))
c.close()
c = conn(sys.argv[1])
mib = b"x" * (1 << 20)
try:
    for i in range(256): # until the gate hangs up
        c.sendall(mib)
except OSError:
    pass
d = denial(line(c))
print("long", d.get("code"), d.get("what"), "limit=%s" % d.get("limit"), "dn=%s" % d.get("id"))
c.close()
held = []
for i in range(8):
    c = conn(sys.argv[1])
    c.sendall(b"not json\n")
    if not line(c):
        print("held", i, "not served")
        sys.exit(1)
    held.append(c)
t0 = time.monotonic()
c = conn(sys.argv[1])
c.sendall(b"not json\n")
r = line(c)
ms = int((time.monotonic() - t0) * 1000)
try:
    rest = c.recv(1)
except OSError:
    rest = b"?"
e = json.loads(r or b"{}")
err = e.get("error") or {}
d = err.get("data") or {}
print("ninth", ms, "id=%s" % json.dumps(e.get("id")), "code=%s" % err.get("code"), d.get("code"), d.get("what"),
      "limit=%s" % d.get("limit"), "by=%s" % d.get("by"), "next=%s" % d.get("next"), "closed" if rest == b"" else "open",
      "dn=%s" % d.get("id"))
flood = []
for i in range(200): # lines partway too, which would each hold a slot and its buffers if they got one
    f = conn(sys.argv[1])
    try:
        f.sendall(b'{"jsonrpc":"2.0"')
    except OSError:
        pass # past the 64: agentboxd closed it already
    flood.append(f)
answered = closed = 0
for f in flood:
    r = line(f)
    d = denial(r)
    if d.get("code") == "CAP_REACHED" and d.get("what") == "connections":
        answered += 1
    elif not r:
        closed += 1
    f.close()
print("flood", answered, closed)
o = conn(sys.argv[2])
o.sendall(b"not json\n")
print("other", "served" if line(o) else "none")
PY
chmod 0644 /tmp/gate-conns.py
G2=$(start gt)
check "task new starts G2 (agent gt): another task's gate socket" '[ -n "$G2" ] && [ -S /run/agentbox-gate/t/$G2/gate.sock ]'
# agentboxd's memory across the checks: its RSS before them, and its peak RSS while they run (VmHWM, reset to the RSS first)
apid=$(systemctl show -P MainPID $U)
echo 5 > /proc/$apid/clear_refs
arss=$(sed -n 's/^VmRSS:[[:space:]]*\([0-9]*\) kB$/\1/p' /proc/$apid/status)
ahwm=$(sed -n 's/^VmHWM:[[:space:]]*\([0-9]*\) kB$/\1/p' /proc/$apid/status)
runuser -u ag-gt -- python3 /tmp/gate-conns.py $S /run/agentbox-gate/t/$G2/gate.sock > /tmp/gate-conns; cat /tmp/gate-conns
apeak=$(sed -n 's/^VmHWM:[[:space:]]*\([0-9]*\) kB$/\1/p' /proc/$apid/status 2>/dev/null)
echo "agentboxd (pid $apid) across the #115 checks: RSS $arss KiB before (peak $ahwm KiB after the reset), peak $apeak KiB"
check "#457 a memory.write line a byte over its 64 KiB cap gets CAP_REACHED{body_bytes} from the gate, limit 65536, naming the op" '
  grep -Eqx "over CAP_REACHED body_bytes limit=65536 by=gate op=memory.write dn=dn_[0-9A-Z]{26}" /tmp/gate-conns'
check "#115 a line of 256 MiB on a task's gate socket gets CAP_REACHED{body_bytes}, limit 524288 (the cap of a line whose method the gate has not read yet), before the gate hangs up" '
  grep -Eqx "long CAP_REACHED body_bytes limit=524288 dn=dn_[0-9A-Z]{26}" /tmp/gate-conns'
check "#115 a task that holds 8 gate connections gets CAP_REACHED{connections} at once for a ninth (id null, limit 8, next retry), which then closes; another task's socket still answers" '
  awk "\$1 == \"ninth\" && \$2 < 1000 && \$3 == \"id=null\" && \$4 == \"code=-32010\" && \$5 == \"CAP_REACHED\" && \$6 == \"connections\" && \$7 == \"limit=8\" && \$8 == \"by=gate\" && \$9 == \"next=retry\" && \$10 == \"closed\" {ok = 1} END {exit !ok}" /tmp/gate-conns &&
  grep -qx "other served" /tmp/gate-conns'
check "  ... with the 8 still held, of 200 more connections each with a line partway, each gets that refusal or (past the 64 that agentboxd answers at once) a close, and at least one gets the refusal" '
  awk "\$1 == \"flood\" && \$2 >= 1 && \$2 + \$3 == 200 {ok = 1} END {exit !ok}" /tmp/gate-conns'
check "  ... agentboxd did not restart, and its peak RSS stayed within 64 MiB of its RSS before those checks" '
  [ "$(systemctl show -P MainPID $U)" = "$apid" ] && [ -n "$arss" ] && [ -n "$apeak" ] &&
  [ $((ahwm - arss)) -le 4096 ] && [ $((apeak - arss)) -le 65536 ]'
check "  ... and agentboxd logged DENY by=gate task=G1 code=CAP_REACHED what=connections" 'journalctl -b -u $U -o cat | grep -q "DENY by=gate task=$G1 code=CAP_REACHED what=connections id=dn_"'
# #457: the gate's own refusals go through agentboxd's DENY sender, as Cedar's do
check "#457 the long line's and the ninth connection's denial ids each have a DENY record by gate in the chain, naming G1 and gt" '
  for w in body_bytes connections; do
    n=$(sed -n "s/^\(long\|ninth\) .* $w .*dn=\(dn_[0-9A-Z]*\)$/\2/p" /tmp/gate-conns) && [ -n "$n" ] || exit 1
    i=0; until grep -h "\"type\":\"DENY\"" $A/seg-*.jsonl | grep -F "\"id\":\"$n\"" | grep -F "\"what\":\"$w\"" | grep -F "\"by\":\"gate\"" |
      grep -F "\"task\":\"$G1\"" | grep -qF "\"agent\":\"gt\""; do i=$((i+1)); [ $i -lt 25 ] || exit 1; sleep 0.2; done
  done'
check "#457 the memory.write line's denial id has a DENY record by gate in the chain, naming G1, gt and memory.write" '
  n=$(sed -n "s/^over .*dn=\(dn_[0-9A-Z]*\)$/\1/p" /tmp/gate-conns) && [ -n "$n" ] || exit 1
  i=0; until grep -h "\"type\":\"DENY\"" $A/seg-*.jsonl | grep -F "\"id\":\"$n\"" | grep -F "\"what\":\"body_bytes\"" | grep -F "\"by\":\"gate\"" |
    grep -F "\"task\":\"$G1\"" | grep -F "\"agent\":\"gt\"" | grep -qF "\"op\":\"memory.write\""; do i=$((i+1)); [ $i -lt 25 ] || exit 1; sleep 0.2; done'
$B task stop --task $G2 >/dev/null 2>&1
check "task stop G1: the socket is gone and a connect fails" '$B task stop --task $G1 && [ ! -e $S ] && ! call "{}"'
check "the audit chain verifies" '$B audit verify'
systemctl start multi-user.target
check "no failed units" 'sleep 5; [ -z "$(systemctl --failed --no-legend --plain)" ]'
journalctl -b -u $U -o short-precise --no-pager | tail -40
journalctl -b -u agentbox-auditd.service -o short-precise --no-pager | grep NACK | tail -10
rm -f $D/50-gate-test.conf $DG/50-gate-test.conf; systemctl daemon-reload; rm -rf $E /tmp/gate-*
echo "fails=$fails"
EOF
  ;;
cedar)
  up
  guest <<'EOF'
fails=0
check() { if (eval "$2") >>/tmp/gate-check.log 2>&1; then echo "PASS $1"; else echo "FAIL $1"; fails=$((fails+1)); fi; }
B=/var/lib/agentbox/current/bin/agentbox A=/var/lib/agentbox/audit DB=/var/lib/agentbox/rootd.db
U=agentboxd.service E=/var/lib/agentbox/gate-effect T=/tmp/gate-cedar GIT=/var/lib/agentbox/git
D=/run/systemd/system/agentbox-rootd.service.d DG=/run/systemd/system/agentboxd.service.d
mkdir -p $T
sq() { python3 -c 'import sqlite3,sys; r=sqlite3.connect("file:"+sys.argv[1]+"?mode=ro",uri=True).execute(sys.argv[2],sys.argv[3:]).fetchone(); print("" if r is None else r[0])' "$@"; }
rootd_env() { mkdir -p $D && printf '[Service]\nEnvironment=AGENTBOX_TEST_NO_LAUNCH=1 %s\n' "$*" > $D/50-gate-test.conf && systemctl daemon-reload &&
  systemctl restart agentbox-rootd.service && systemctl is-active -q agentbox-rootd.service; }
gate_env() { mkdir -p $DG && printf '[Service]\nEnvironment=%s\n' "$*" > $DG/50-gate-test.conf && systemctl daemon-reload &&
  systemctl restart $U && systemctl is-active -q $U; }
# start AGENT: a task of AGENT's, which rootd starts with no launch; prints its id. Every task of an agent mounts the
# agent's one workspace, so a task that taints itself taints every later task of its agent: gt stays clean, and gc
# taints itself
start() { echo "a cedar gate task" | $B task new --agent "$1" | sed -n 's/.*"task":"\(task_[0-9A-Z]*\)".*/\1/p'; }
# line.py SOCK LINE...: each line on its own connection; prints the ms from the request to its reply, and the reply
cat > $T/line.py <<'PY'
import socket, sys, time
for l in sys.argv[2:]:
    c = socket.socket(socket.AF_UNIX)
    c.settimeout(30)
    c.connect(sys.argv[1])
    t = time.monotonic()
    c.sendall(l.encode() + b"\n")
    b = b""
    while not b.endswith(b"\n"):
        d = c.recv(65536)
        if not d:
            break
        b += d
    print("%d %s" % ((time.monotonic() - t) * 1000, b.decode().strip()))
    c.close()
PY
chmod 0644 $T/line.py
# rpc TASK METHOD PARAMS: one JSON-RPC request on TASK's gate socket as its agent's uid, timed, into $T/r; checked: the
# same request through agentbox gate call, which runs the in-task check of a denial
ag() { sq $DB "select agent from task_registry where task=?" "$1"; }
rpc() { runuser -u "ag-$(ag "$1")" -- python3 $T/line.py /run/agentbox-gate/t/$1/gate.sock "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"$2\",\"params\":$3}" > $T/r; cat $T/r; }
checked() { runuser -u "ag-$(ag "$1")" -- $B gate call --socket /run/agentbox-gate/t/$1/gate.sock "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"$2\",\"params\":$3}"; }
fake() { runuser -u agentbox -- python3 $T/line.py /run/agentbox-rootd/rootd.sock "$@"; }
# epochs TASK: TASK's taint epochs as agentboxd's Cedar context reads them, auditd's taint.get on agentboxd's socket:
# the taintEpochs of the cedar object a fake task.op carries (#639)
epochs() { runuser -u agentbox -- python3 $T/line.py /run/agentbox-audit/agentboxd.sock "{\"type\":\"taint.get\",\"holder\":\"task:$1\"}" |
  python3 -c 'import json, sys; v = json.loads(sys.stdin.read().split(" ", 1)[1])["view"]; print(json.dumps({s["subject"]: s["epoch"] for s in v["subjects"]}, separators=(",", ":")))'; }
ms() { cut -d" " -f1 $T/r; }
has() { cut -d" " -f2- $T/r | grep -qF -- "$1"; }
# denyrec ID: the DENY records of denial ID in audit, one JSON body a line
denyrec() { python3 - $A "$1" <<'PY'
import glob, json, sys
for f in sorted(glob.glob(sys.argv[1] + "/seg-*.jsonl")):
    for l in open(f, encoding="utf-8", errors="replace"):
        try:
            r = json.loads(l)
        except ValueError:
            continue
        if r.get("type") == "DENY" and r.get("body", {}).get("id") == sys.argv[2]:
            print(json.dumps(r["body"], sort_keys=True))
PY
}
# did: the id of the denial in the last reply; rec ID: its DENY records, into $T/rec, once the coalescer sent them
did() { sed -n 's/.*"id":"\(\(dn\|pnd\)_[0-9A-Z]*\)".*/\1/p' $T/r | head -1; }
rec() { for i in 1 2 3 4 5; do denyrec "$1" > $T/rec; [ -s $T/rec ] && return 0; sleep 1; done; return 1; }
ask() { sq $DB "select coalesce(ask_reason,'') || ' ' || kind from pending where id=?" "$1"; }
pending() { sq $DB "select count(*) from pending where task=?" "$1"; }
ran() { ls $E | wc -l; }
intents() { cat $A/seg-*.jsonl | grep -c '"type":"INTENT"' || :; }
rootdlines() { journalctl -b -u agentbox-rootd.service -o cat | grep -c "op=$1" || :; }

check "agents gt and gc" 'for a in gt gc; do $B agent list | grep -qF "\"name\":\"$a\",\"active\":true" || $B agent add --name $a || exit 1; done'
install -d -m 0700 $E
check "rootd with the test file.write effect, no launch, and the apps gt and hidden of gt's and web of gc's (AGENTBOX_TEST_APPS); agentboxd with no test hook" "
  rootd_env AGENTBOX_TEST_GATE_EFFECT=$E AGENTBOX_TEST_APPS=gt/gt,gt/hidden,gc/web && gate_env"
WT="workspace:gt#$(( $(id -u ag-gt) - 70000 ))" TDB=$A/taint.db
C1=$(start gt)
check "task new starts C1, clean" '[ -n "$C1" ] && [ -S /run/agentbox-gate/t/$C1/gate.sock ]'
check "Cedar runs gt's clean write to /srv/gt/a, and the floor does: INTENT, effect, RESULT" '
  n=$(ran); rpc $C1 file.write "{\"path\":\"/srv/gt/a\",\"content\":\"one\"}" && has "\"opId\":\"pnd_" && [ "$(ran)" = $((n+1)) ]'
# #746 (apps-96): every app a request names is the caller's own for Cedar, and rootd resolves the name in the caller's
# namespace alone, so a miss is rootd's, at receipt + 200 ms, whether another agent has the name or none does
check "  ... /srv/other/a, gt having no app other: Cedar runs it as gt's own, and rootd's resolver misses it: NOT_FOUND_OR_NOT_OWNED by floor, 200 ms or more after the request, no ask, no effect" '
  n=$(ran) p=$(pending $C1); rpc $C1 file.write "{\"path\":\"/srv/other/a\",\"content\":\"two\"}" && has "\"code\":\"NOT_FOUND_OR_NOT_OWNED\"" && has "\"by\":\"floor\"" &&
  [ $(ms) -ge 200 ] && [ "$(ran)" = $n ] && [ "$(pending $C1)" = $p ] && [ "$(sq $DB "select by from task_denials where task=? and id=?" $C1 "$(did)")" = floor ]'
check "app.status of gt's own app gt: rootd's read of its row, state stopped and exposure none, with no INTENT and no M or uid" 'i=$(intents)
  rpc $C1 app.status "{\"app\":\"gt\"}" && has "\"state\":\"stopped\"" && has "\"exposure\":\"none\"" && has "\"updatedAt\":" && ! has "app-" &&
  checked $C1 app.status "{\"app\":\"gt\"}" | grep -qF "\"state\":\"stopped\"" && [ "$(intents)" = "$i" ]'
check "app.status of gc's app web and of a missing name: one NOT_FOUND_OR_NOT_OWNED by floor, the same bytes but the id, each 200 ms or more after the request" '
  rpc $C1 app.status "{\"app\":\"web\"}" && has "\"code\":\"NOT_FOUND_OR_NOT_OWNED\"" && has "\"by\":\"floor\"" && [ $(ms) -ge 200 ] &&
  cut -d" " -f2- $T/r | sed "s/dn_[0-9A-Z]*/dn_X/g" > $T/r-web && rpc $C1 app.status "{\"app\":\"nosuch\"}" && [ $(ms) -ge 200 ] &&
  [ "$(cut -d" " -f2- $T/r | sed "s/dn_[0-9A-Z]*/dn_X/g")" = "$(cat $T/r-web)" ] && checked $C1 app.status "{\"app\":\"nosuch\"}" | grep -qF NOT_FOUND_OR_NOT_OWNED'
check "  ... its DENY record by floor holds its subject, through the coalescer" 'rec "$(did)" && grep -F "\"by\": \"floor\"" $T/rec | grep -F "\"op\": \"app.status\"" | grep -qF "\"subject\": {\"app\": \"nosuch\"}"'
check "disk.usage: Cedar runs it, and rootd, which has no executor for it, answers FLOOR_NEVER{never_available}" '
  rpc $C1 disk.usage "{}" && has "\"code\":\"FLOOR_NEVER\"" && has "\"what\":\"never_available\"" && has "\"by\":\"floor\"" &&
  ! journalctl -b -u $U -o cat | grep -q "DENY by=cedar task=$C1 op=disk.usage"'
# the strict test hook keeps Cedar's missing-permit checks: with gt's app hidden missing for Cedar, Cedar has no permit
# for it, while rootd has the app and would run the write
check "agentboxd with gt's app hidden missing for Cedar (AGENTBOX_TEST_MISSING_APPS=hidden)" 'gate_env AGENTBOX_TEST_MISSING_APPS=hidden &&
  journalctl -u $U -o cat --since "-1min" | grep -qF "Cedar: the apps [hidden] are missing"'
check "  ... a clean write to /srv/hidden/a, which the floor runs, asks where Cedar has no permit: NEEDS_SIGNATURE reason signed, 2 s or more after the request, with Cedar's cause review in ask_reason only" '
  n=$(ran); rpc $C1 file.write "{\"path\":\"/srv/hidden/a\",\"content\":\"two\"}" && has "\"code\":\"NEEDS_SIGNATURE\"" && has "\"reason\":\"signed\"" &&
  [ $(ms) -ge 2000 ] && [ "$(ask "$(did)")" = "review ask" ] && ! has review && [ "$(ran)" = $n ]'
check "  ... app.status of hidden: NOT_FOUND_OR_NOT_OWNED by cedar 200 ms or more after the request, which never reached rootd" 'l=$(rootdlines app.status)
  rpc $C1 app.status "{\"app\":\"hidden\"}" && has "\"code\":\"NOT_FOUND_OR_NOT_OWNED\"" && has "\"by\":\"cedar\"" && [ $(ms) -ge 200 ] &&
  checked $C1 app.status "{\"app\":\"hidden\"}" | grep -qF NOT_FOUND_OR_NOT_OWNED &&
  [ "$(rootdlines app.status)" = "$l" ] && [ -z "$(sq $DB "select id from task_denials where id=?" "$(did)")" ]'
check "  ... its DENY record by cedar holds its subject, through the coalescer" 'rec "$(did)" && grep -F "\"by\": \"cedar\"" $T/rec | grep -F "\"op\": \"app.status\"" | grep -qF "\"subject\": {\"app\": \"hidden\"}"'
check "  ... app.start of hidden: Cedar misses it too, and rootd, which would run it, answers Cedar's NOT_FOUND_OR_NOT_OWNED, 200 ms or more after the request, with no INTENT" 'i=$(intents)
  rpc $C1 app.start "{\"app\":\"hidden\"}" && has "\"code\":\"NOT_FOUND_OR_NOT_OWNED\"" && has "\"by\":\"cedar\"" && [ $(ms) -ge 200 ] && [ "$(intents)" = "$i" ] &&
  journalctl -b -u $U -o cat | grep -q "DENY by=cedar task=$C1 op=app.start code=NOT_FOUND_OR_NOT_OWNED"'
check "  ... and agentboxd back with no test hook" 'gate_env'

C2=$(start gt)
printf 'keys.day_cap_cents = 100\nkeys.agent_day_share.gt = 0\n' > $T/budgets.toml
check "budget hook: with gt's day share 0 (budget set), Cedar asks about its clean write, cause spend, reason signed" '[ -n "$C2" ] &&
  $B budget set --file $T/budgets.toml && n=$(ran) && rpc $C2 file.write "{\"path\":\"/srv/gt/b\",\"content\":\"three\"}" &&
  has "\"code\":\"NEEDS_SIGNATURE\"" && has "\"reason\":\"signed\"" && [ "$(ask "$(did)")" = "spend ask" ] && [ "$(ran)" = $n ]'
: > $T/none.toml
check "  ... and with the budgets back to their defaults, the same write runs" '$B budget set --file $T/none.toml &&
  rpc $C2 file.write "{\"path\":\"/srv/gt/b\",\"content\":\"four\"}" && has "\"opId\":\"pnd_"'
check "risk hook: agentboxd with AGENTBOX_TEST_RISK_OPS=file.write,ask.quote asks about a clean write, cause review" '
  gate_env AGENTBOX_TEST_RISK_OPS=file.write,ask.quote && n=$(ran) &&
  journalctl -u $U -o cat --since "-1min" | grep -qF "Cedar: riskEscalated for [file.write ask.quote]" &&
  rpc $C2 file.write "{\"path\":\"/srv/gt/c\",\"content\":\"five\"}" && has "\"code\":\"NEEDS_SIGNATURE\"" && has "\"reason\":\"signed\"" &&
  [ "$(ask "$(did)")" = "review ask" ] && [ "$(ran)" = $n ]'
check "  ... and without it, a clean write runs again" 'gate_env && rpc $C2 file.write "{\"path\":\"/srv/gt/c\",\"content\":\"six\"}" && has "\"opId\":\"pnd_"'

cat > $T/forbid.cedar <<'X'
@id("gate-no-tainted-create") forbid(principal, action == Agentbox::Action::"repo.create", resource) when { context.tainted };
X
C3=$(start gc)
check "a custom forbid on a tainted repo.create (policy set); gc's task C3 taints itself (task.taint_self)" '[ -n "$C3" ] && $B policy set --file $T/forbid.cedar &&
  rpc $C3 task.taint_self "{\"source\":\"cache:go\"}" && has "\"result\":{}"'
check "  ... its repo.create is DENIED_POLICY by cedar, rule cedar.custom, with no policy id in the reply, kept in task_denials by cedar, and no repo" '
  rpc $C3 repo.create "{\"name\":\"cedarlib\"}" && has "\"code\":\"DENIED_POLICY\"" && has "\"by\":\"cedar\"" && has "\"rule\":\"cedar.custom\"" &&
  ! has gate-no-tainted-create && [ "$(sq $DB "select code || by from task_denials where task=? and id=?" $C3 "$(did)")" = DENIED_POLICYcedar ] &&
  [ ! -e $GIT/gc/cedarlib.git ] && [ "$(pending $C3)" = 0 ]'
check "  ... the policy id is in the DENY record's detail only" 'rec "$(did)" && grep -F "\"code\": \"DENIED_POLICY\"" $T/rec | grep -F "\"by\": \"cedar\"" |
  grep -F "\"detail\": \"" | grep -qF "forbid gate-no-tainted-create" && ! journalctl -b -u $U -u agentbox-rootd.service -o cat | grep -qF gate-no-tainted-create'
C4=$(start gt)
check "with auditd stopped, Cedar takes gt's clean task C4 as tainted, so its repo.create is denied by the forbid, and nothing runs" '[ -n "$C4" ] &&
  [ "$(sq $TDB "select tainted from taint where subject=?" "$WT")" != 1 ] && [ "$(sq $TDB "select tainted from taint where subject=?" task:$C4)" != 1 ] &&
  systemctl stop agentbox-auditd.service "agentbox-auditd-*.socket" && rpc $C4 repo.create "{\"name\":\"cedarlib2\"}"; r=$?
  systemctl start "agentbox-auditd-*.socket" agentbox-auditd.service; [ $r = 0 ] && has "\"code\":\"DENIED_POLICY\"" && has "\"rule\":\"cedar.custom\"" &&
  [ ! -e $GIT/gt/cedarlib2.git ] && [ "$(pending $C4)" = 0 ]'
check "the default policies again (policy set --file /dev/null)" '$B policy set --file /dev/null'

PD=$($B policy check | sed -n 's/.*"policyDigest":"\([0-9a-f]\{64\}\)".*/\1/p')
C5=$(start gt)
W="{\"path\":\"/srv/gt/d\",\"content\":\"seven\"}"
check "a client posing as agentboxd on rootd.sock: a task.op with no cedar object is bad_request" '[ -n "$C5" ] && [ -n "$PD" ] &&
  fake "{\"op\":\"task.op\",\"name\":\"file.write\",\"task\":\"$C5\",\"agent\":\"gt\",\"args\":$W}" > $T/r && has "{\"ok\":false,\"reason\":\"bad_request\"}"'
check "  ... one naming another policy digest is BUSY, with no P and no effect" 'n=$(ran) &&
  fake "{\"op\":\"task.op\",\"name\":\"file.write\",\"task\":\"$C5\",\"agent\":\"gt\",\"args\":$W,\"cedar\":{\"outcome\":\"run\",\"cause\":\"\",\"denial\":null,\"policyDigest\":\"$(printf %064d 0)\",\"taintEpochs\":$(epochs $C5)}}" > $T/r &&
  has "\"code\":\"BUSY\"" && [ "$(pending $C5)" = 0 ] && [ "$(ran)" = $n ]'
check "  ... one whose Deny carries a gate denial is bad_request" '
  checked $C5 file.delete "{}" > $T/g; python3 -c "import json,sys; print(json.dumps(json.loads(open(sys.argv[1]).read())[\"error\"][\"data\"]))" $T/g > $T/gd &&
  grep -qF "\"by\": \"gate\"" $T/gd &&
  fake "{\"op\":\"task.op\",\"name\":\"file.write\",\"task\":\"$C5\",\"agent\":\"gt\",\"args\":$W,\"cedar\":{\"outcome\":\"deny\",\"cause\":\"\",\"denial\":$(cat $T/gd),\"policyDigest\":\"$PD\",\"taintEpochs\":$(epochs $C5)}}" > $T/r &&
  has "{\"ok\":false,\"reason\":\"bad_request\"}"'
check "  ... and the same write with rootd's own digest and Run runs" 'n=$(ran) &&
  fake "{\"op\":\"task.op\",\"name\":\"file.write\",\"task\":\"$C5\",\"agent\":\"gt\",\"args\":$W,\"cedar\":{\"outcome\":\"run\",\"cause\":\"\",\"denial\":null,\"policyDigest\":\"$PD\",\"taintEpochs\":$(epochs $C5)}}" > $T/r &&
  has "\"opId\":\"pnd_" && [ "$(ran)" = $((n+1)) ]'
check "an agentboxd restart: C1 is rebound with its provenance, and its clean write to /srv/gt/e still runs" '
  p=$(systemctl show -P MainPID $U) && systemctl restart $U && systemctl is-active -q $U && [ "$(systemctl show -P MainPID $U)" != "$p" ] &&
  for i in 1 2 3 4 5; do [ -S /run/agentbox-gate/t/$C1/gate.sock ] && break; sleep 1; done; [ -S /run/agentbox-gate/t/$C1/gate.sock ] &&
  ! journalctl -u $U -o cat --since "-1min" | grep -qF "rebind:" && rpc $C1 file.write "{\"path\":\"/srv/gt/e\",\"content\":\"eight\"}" && has "\"opId\":\"pnd_"'
# #639: a taint between agentboxd's taint.get and the floor's own, played by a fake agentboxd whose Cedar read the
# epochs before the task tainted itself. Last: C6's taint_self taints gt's workspace, so no later task of gt is clean
C6=$(start gt) E6=
[ -z "$C6" ] || E6=$(epochs "$C6")
PF=$($B policy check --file $T/forbid.cedar | sed -n 's/.*"policyDigest":"\([0-9a-f]\{64\}\)".*/\1/p')
check "#639: the forbid on a tainted repo.create again; gt's clean task C6, whose epochs agentboxd's Cedar reads, then taints itself" '
  [ -n "$E6" ] && [ -n "$PF" ] && $B policy set --file $T/forbid.cedar && rpc $C6 task.taint_self "{\"source\":\"cache:go\"}" && has "\"result\":{}" &&
  [ "$(sq $TDB "select tainted from taint where subject=?" task:$C6)" = 1 ] && [ "$(epochs $C6)" != "$E6" ]'
check "  ... a fake agentboxd's Run of its repo.create on the epochs from before the taint is BUSY, with no P and no repo" '
  fake "{\"op\":\"task.op\",\"name\":\"repo.create\",\"task\":\"$C6\",\"agent\":\"gt\",\"args\":{\"name\":\"cedarlib3\"},\"cedar\":{\"outcome\":\"run\",\"cause\":\"\",\"denial\":null,\"policyDigest\":\"$PF\",\"taintEpochs\":$E6}}" > $T/r &&
  has "\"code\":\"BUSY\"" && [ "$(pending $C6)" = 0 ] && [ ! -e $GIT/gt/cedarlib3.git ]'
check "  ... the same repo.create through C6's gate meets the forbid on the new taint: DENIED_POLICY, rule cedar.custom, no P and no repo" '
  rpc $C6 repo.create "{\"name\":\"cedarlib3\"}" && has "\"code\":\"DENIED_POLICY\"" && has "\"rule\":\"cedar.custom\"" &&
  [ "$(pending $C6)" = 0 ] && [ ! -e $GIT/gt/cedarlib3.git ]'
check "  ... the default policies again" '$B policy set --file /dev/null'
for t in $C1 $C2 $C3 $C4 $C5 $C6; do $B task stop --task $t >/dev/null 2>&1; done
check "the audit chain verifies" '$B audit verify'
systemctl start multi-user.target
check "no failed units" 'sleep 5; [ -z "$(systemctl --failed --no-legend --plain)" ]'
journalctl -b -u $U -o short-precise --no-pager | grep -E "Cedar|DENY by=cedar|policy" | tail -40
rm -f $D/50-gate-test.conf $DG/50-gate-test.conf; systemctl daemon-reload; rm -rf $E $T
echo "fails=$fails"
EOF
  ;;
decide)
  up
  # shellcheck source=hack/llm-gate/model.sh
  . hack/llm-gate/model.sh
  model_cache || die "the pinned model: no copy on the host that matches the pin ($MODEL_CACHE)"
  model_stage || die "copying the pinned model into the box's stage dir"
  GA=$(cat "$VM/arch")
  GOOS=linux GOARCH=$GA CGO_ENABLED=0 go build -o "$VM/decide-standin" ./hack/agentboxd-gate/standin || die "build the decide stand-in"
  { echo x; cat "$VM/decide-standin"; } |
    hack/vm.sh ssh 'sudo -S -p "" sh -c "mkdir -p /run/dg && cat > /run/dg/standin && chmod 0755 /run/dg/standin"' || die "copy the stand-in"
  # the host's load every 10 s while the box half runs, in UTC as the box's journal is: its latency checks need a quiet
  # host, and a failed one is read against this. It ends with the stage, or with this script
  while kill -0 $$ 2>/dev/null; do printf '%s load %s; busiest: %s\n' "$(date -u +%H:%M:%S)" "$(uptime | sed 's/.*load average[s]*: //')" \
    "$(ps -A -o pcpu= -o comm= | sort -rn | head -3 | awk '{c = $0; sub(/^ *[0-9.]+ +/, "", c); n = split(c, p, "/"); printf "%s %s%%  ", p[n], $1}')"; sleep 10; done \
    > "$VM/decide-hostload.txt" 2>&1 &
  hl=$!
  for part in model busy reboot; do
    [ $part != reboot ] || { b=$(bootid); echo 'systemctl reboot' | root >/dev/null 2>&1 || :; wait_boot "$b" 900 || die "no SSH after the reboot"; }
    { printf 'mkdir -p /run/dg && cat > /run/dg/decide.py <<"DGEOF"\n'; cat hack/agentboxd-gate/decide.py; printf 'DGEOF\nPART=%s\n' $part
      cat hack/agentboxd-gate/decide.sh; } | guest
  done
  { kill $hl && wait $hl; } 2>/dev/null || : # the shell reports a killed job on stderr: not for the log
  ;;
*) die "unknown stage $s (install, checks, cedar or decide)" ;;
esac; done
# the agents checks, cedar and decide add go after the last stage, since cedar takes over checks' gt
! running || guest <<'EOF'
fails=0
check() { if (eval "$2") >>/tmp/gate-check.log 2>&1; then echo "PASS $1"; else echo "FAIL $1"; fails=$((fails+1)); fi; }
B=/var/lib/agentbox/current/bin/agentbox
check "agent remove gt, gc, dt, dx and df: no agent is left active" 'for a in gt gc dt dx df; do
  ! $B agent list | grep -qF "\"name\":\"$a\",\"active\":true" || $B agent remove --name $a || exit 1; done; ! $B agent list | grep -qF "\"active\":true"'
echo "fails=$fails"
EOF
echo 'systemctl poweroff' | root >/dev/null 2>&1 || :
while running; do sleep 2; done # a gate run next on this disk must not find the box still shutting down
grep -q '^[0-9:]* FAIL' "$OUT" && { echo "agentboxd gate: FAIL; see $OUT"; exit 1; }
grep -q 'ABORT' "$OUT" && exit 1
echo "agentboxd gate: all checks passed"
