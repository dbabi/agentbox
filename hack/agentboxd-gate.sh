#!/bin/sh
# Week 4 agentboxd gate (PLAN.md row 4; ARCHITECTURE.md §2, §2.1, §5.2, §5.6, §9) on the local QEMU VM, arm64 UEFI,
# none mode, through the real agentboxd, rootd and auditd.
#   hack/agentboxd-gate.sh [uefi|bios] [install|checks ...]   default: both, in order
# uefi (default) is the arm64 VM, bios the amd64 one (hack/gate.sh's boot modes); only install uses it.
# install  hack/gate.sh none: the unattended install and the release pipeline, so the units and gen/ arrive the real way.
# checks   agentboxd runs with PrivateNetwork and AF_UNIX only. A task that `agentbox task new` starts through rootd's
#          task.start, with the launch skipped (AGENTBOX_TEST_NO_LAUNCH), gets its gate socket, usable by that agent's
#          uid only. With rootd's test effect for file.write (AGENTBOX_TEST_GATE_EFFECT): a valid request is INTENT
#          (body hashed), ACK, effect, RESULT, with the task and agent from the socket and the chain from rootd's
#          registry. A request that fails its schema, spoofs provenance or names an op no agent may
#          call gets a typed agentbox-denial/v1 that passes the in-task check and names no rule, and no INTENT and no
#          effect; a floor denial's rule is only in rootd's journal, under its id. With AGENTBOX_TEST_AUDIT_RAW=1 rootd
#          sends the body unhashed: auditd NACKs the INTENT and no effect runs. An INTENT carrying a secret (secret.set's
#          drop-class value) or an unhashed gh.* body is NACKed too, and no RESULT can follow it. No refused value is
#          in the audit dir. A line of 256 MiB gets CAP_REACHED{body_bytes}. A task that holds its gate socket's 8
#          connections gets CAP_REACHED{connections} at once for a ninth, and 200 more each get it or a close; another
#          task's socket still answers, and agentboxd neither restarts nor grows its peak RSS (VmHWM) 64 MiB past its
#          RSS before those checks (#115). task stop removes the socket. The chain verifies.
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
  while IFS= read -r l; do case $l in PASS*|FAIL*) log "$l" ;; *) echo "$l" >>"$LOG" ;; esac; done <"$VM/guest.out"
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
D=/run/systemd/system/agentbox-rootd.service.d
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

check "agent gt" '$B agent list | grep -q "\"name\":\"gt\"" || $B agent add --name gt'
install -d -m 0700 $E
check "rootd with the test file.write effect" "rootd_env AGENTBOX_TEST_GATE_EFFECT=$E"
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
check "a registry op rootd can't run yet is FLOOR_NEVER{never_available} from the floor (rule floor.not_built), relayed" 'denied FLOOR_NEVER "{\"jsonrpc\":\"2.0\",\"id\":8,\"method\":\"app.start\",\"params\":{\"app\":\"a\"}}" &&
  grep -qF "\"what\":\"never_available\"" /tmp/gate-reply && logged floor.not_built'
check "  ... and the gate logged a DENY line per refusal" '[ "$(journalctl -b -u $U -o cat | grep -c "DENY by=gate task=$G1")" -ge 6 ]'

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
check "  ... and without an effect a valid file.write is FLOOR_NEVER (rule floor.not_built), no INTENT" 'denied FLOOR_NEVER "{\"jsonrpc\":\"2.0\",\"id\":10,\"method\":\"file.write\",\"params\":{\"path\":\"/srv/gt/a\",\"content\":\"x\"}}" &&
  logged floor.not_built'
# --- #115: a task's gate socket at its connection cap ---
cat > /tmp/gate-conns.py <<'PY'
# gate-conns.py SOCK OTHER: a line of 256 MiB on SOCK; 8 served connections held on SOCK, then a ninth, then 200 more,
# each with a line partway; then one on OTHER, another task's socket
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
mib = b"x" * (1 << 20)
try:
    for i in range(256): # until the gate hangs up
        c.sendall(mib)
except OSError:
    pass
d = denial(line(c))
print("long", d.get("code"), d.get("what"), "limit=%s" % d.get("limit"))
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
      "limit=%s" % d.get("limit"), "by=%s" % d.get("by"), "next=%s" % d.get("next"), "closed" if rest == b"" else "open")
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
check "#115 a line of 256 MiB on a task's gate socket gets CAP_REACHED{body_bytes}, limit 65536, before the gate hangs up" '
  grep -qx "long CAP_REACHED body_bytes limit=65536" /tmp/gate-conns'
check "#115 a task that holds 8 gate connections gets CAP_REACHED{connections} at once for a ninth (id null, limit 8, next retry), which then closes; another task's socket still answers" '
  awk "\$1 == \"ninth\" && \$2 < 1000 && \$3 == \"id=null\" && \$4 == \"code=-32010\" && \$5 == \"CAP_REACHED\" && \$6 == \"connections\" && \$7 == \"limit=8\" && \$8 == \"by=gate\" && \$9 == \"next=retry\" && \$10 == \"closed\" {ok = 1} END {exit !ok}" /tmp/gate-conns &&
  grep -qx "other served" /tmp/gate-conns'
check "  ... with the 8 still held, of 200 more connections each with a line partway, each gets that refusal or (past the 64 that agentboxd answers at once) a close, and at least one gets the refusal" '
  awk "\$1 == \"flood\" && \$2 >= 1 && \$2 + \$3 == 200 {ok = 1} END {exit !ok}" /tmp/gate-conns'
check "  ... agentboxd did not restart, and its peak RSS stayed within 64 MiB of its RSS before those checks" '
  [ "$(systemctl show -P MainPID $U)" = "$apid" ] && [ -n "$arss" ] && [ -n "$apeak" ] &&
  [ $((ahwm - arss)) -le 4096 ] && [ $((apeak - arss)) -le 65536 ]'
check "  ... and agentboxd logged DENY by=gate task=G1 code=CAP_REACHED what=connections" 'journalctl -b -u $U -o cat | grep -q "DENY by=gate task=$G1 code=CAP_REACHED what=connections id=dn_"'
$B task stop --task $G2 >/dev/null 2>&1
check "task stop G1: the socket is gone and a connect fails" '$B task stop --task $G1 && [ ! -e $S ] && ! call "{}"'
check "the audit chain verifies" '$B audit verify'
systemctl start multi-user.target
check "no failed units" 'sleep 5; [ -z "$(systemctl --failed --no-legend --plain)" ]'
journalctl -b -u $U -o short-precise --no-pager | tail -40
journalctl -b -u agentbox-auditd.service -o short-precise --no-pager | grep NACK | tail -10
rm -f $D/50-gate-test.conf; systemctl daemon-reload; rm -rf $E /tmp/gate-*
echo "fails=$fails"
EOF
  ;;
*) die "unknown stage $s (install or checks)" ;;
esac; done
echo 'systemctl poweroff' | root >/dev/null 2>&1 || :
while running; do sleep 2; done # a gate run next on this disk must not find the box still shutting down
grep -q '^[0-9:]* FAIL' "$OUT" && { echo "agentboxd gate: FAIL; see $OUT"; exit 1; }
grep -q 'ABORT' "$OUT" && exit 1
echo "agentboxd gate: all checks passed"
