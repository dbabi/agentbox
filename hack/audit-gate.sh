#!/bin/sh
# agentbox-auditd gates (PLAN.md milestone row 3, ARCHITECTURE.md §9, §5.2 taint fence) on the local QEMU VM.
#   hack/audit-gate.sh [uefi|bios] [install] [audit]   default: both, in order
# uefi (default) is the host's arch, bios amd64 (hack/gate.sh's boot modes); only install uses it.
# install  hack/gate.sh none: the unattended install, then firstboot installs the release that ships auditd, its
#          producer sockets and rootd, which seals (make release, install.sh, systemd/), from --dev release URLs.
# audit    on that box, as root: socket owners and modes, SO_PEERCRED; auditd down (stopped, or hung with a producer
#          waiting) means the test producer's effect never runs; the taint write rules from every producer socket; a
#          clear only as a rootd admin taint.clear INTENT that an approver signed, then RESULT, after which the row stays
#          with its epoch moved;
#          taint.get names task or session per writer; disk full (fallocate) refuses everything but rootd admin ops, and
#          taint.clear and agent.remove still run; a torn tail, a backward clock step across UTC midnight, and SIGKILL
#          at each of the four seal steps (auditd after close and after the seal, rootd's seal after +i and after
#          creating the next segment), and rootd's after +i and mid-create with auditd restarted at once, don't stop
#          ACKs; then a reboot rotates, and its shutdown stopped rootd before auditd (#273); `agentbox audit verify`
#          passes after each. After the reboot, `agentbox audit denial` finds, across every segment the gate made, the
#          DENY record of a name rootd refused at the start, and the five test DENY records under one id.
#          #342: a pending op's (pnd_) INTENT or RESULT from agentboxd, the proxy, keys or git is a violation, and so is
#          their audit.head; rootd's INTENT takes h, bound, sig, batch and batchH, its RESULT batch and batchH, and an h
#          without its bound is BAD_RECORD; audit.head on rootd.sock names the newest segment's last record (number, seq,
#          line SHA-256) and writes nothing, also in disk-full mode, after the seal crashes and after the reboot.
#          #736: an app's CONNECT record is ACKed on the proxy's socket only, with exactly its keys and no taint row, and a
#          milestone 7 ALERT reason on rootd's only, with exactly its keys.
#          #951: a taint.clear INTENT with no sig, with no h, bound and sig, with no signer or with an admin's login as its
#          signer is BAD_RECORD, also as root on rootd.sock, and the signed one then clears the same subject. taint.subject
#          on rootd.sock and agentboxd.sock says who and what tainted a workspace whose task is gone, also in disk-full
#          mode; the proxy, keys and git may not ask.
# Checks print PASS/FAIL to .vm/audit-gate.txt, command output goes to .vm/audit-gate.log; exit 1 on any FAIL. The VM is
# powered off at the end. AGENTBOX_VM_ID and AGENTBOX_ISO_DIR pass through to vm.sh and gate.sh. Test VMs only (password "x").
set -eu
ROOT=$(cd "$(dirname "$0")/.." && pwd)
cd "$ROOT"
VM="$ROOT/.vm"
BOOT=uefi; case ${1:-} in uefi|bios) BOOT=$1; shift ;; esac
G=none; [ "$BOOT" = uefi ] || G=none-bios # gate.sh writes .vm/gate-$G.txt
[ $# -gt 0 ] || set -- install audit
OUT="$VM/audit-gate.txt" LOG="$VM/audit-gate.log"
mkdir -p "$VM"
: > "$OUT"; : > "$LOG"
! command -v caffeinate >/dev/null || { caffeinate -i -w $$ & }
log() { printf '%s %s\n' "$(date +%H:%M:%S)" "$*" | tee -a "$OUT"; }
die() { log "ABORT $*"; exit 1; }
root() { { echo x; cat; } | hack/vm.sh ssh 'sudo -S -p "" sh -s'; } # stdin: a script run as root on the VM
running() { [ -f "$VM/qemu.pid" ] && kill -0 "$(cat "$VM/qemu.pid")" 2>/dev/null; }
bootid() { hack/vm.sh ssh cat /proc/sys/kernel/random/boot_id 2>/dev/null || :; }
wait_boot() { end=$(( $(date +%s) + $2 ))
  while :; do b=$(bootid); [ -n "$b" ] && [ "$b" != "$1" ] && return 0; [ "$(date +%s)" -lt $end ] || return 1; sleep 5; done; }
vm_off() { echo 'systemctl poweroff' | root >/dev/null 2>&1 || :; i=0
  while running; do i=$((i+1)); [ $i -lt 60 ] || kill "$(cat "$VM/qemu.pid")"; sleep 2; done; }

# The guest half: every check runs inside the VM, so nothing the guest reports is parsed on the Mac.
guest_lib='
A=/var/lib/agentbox/current/bin/agentbox D=/var/lib/agentbox/audit S=/run/agentbox-audit
fails=0
check() { if (eval "$2") >>/run/audit-gate.log 2>&1; then echo "PASS $1"; else echo "FAIL $1"; fails=$((fails+1)); fi; }
# psend USER PRODUCER JSON...: a test producer that runs as USER on PRODUCER.sock; exit 0 only on an ACK of every record
psend() { _u=$1 _p=$2; shift 2; runuser -u "$_u" -- $A audit send --timeout 20s --socket $S/$_p.sock "$@"; } # _u, _p: the callers use u and p
send() { psend root rootd "$@"; }
# nack CODE USER PRODUCER JSON: refused with CODE
nack() { _c=$1; shift; if out=$(psend "$@"); then echo "ACKed: $out"; return 1; fi; echo "$out"; echo "$out" | grep -q "\"code\":\"$_c\""; }
# row HOLDER SUBJECT TAINTED EPOCH: taint.get on agentboxd.sock shows SUBJECT so; a tainted one also has since (#951)
row() { psend agentbox agentboxd "{\"type\":\"taint.get\",\"holder\":\"$1\"}" | grep -q "{\"subject\":\"$2\",\"tainted\":$3,\"epoch\":$4[,}]"; }
# about USER PRODUCER SUBJECT: what auditd says about SUBJECT on PRODUCER.sock (#951)
about() { psend "$1" "$2" "{\"type\":\"taint.subject\",\"subject\":\"$3\"}"; }
# unsigned SED WHY: rootd.sock refuses the INTENT in /run/gate-clear, changed by SED, and says WHY
unsigned() { nack BAD_RECORD root rootd "$(sed -n "1$1p" /run/gate-clear)" && echo "$out" | grep -q "\"detail\":\"$2\""; }
newest() { ls $D | grep "^seg-[0-9]*\.jsonl$" | tail -n 1; }
nsegs() { ls $D | grep -c "^seg-[0-9]*\.jsonl$"; }
verify() { $A audit verify | tee /run/audit-verify.txt | grep -q "^audit verify: OK"; }
# denid: the id of the DENY record rootd logged for the name denial.gate.test:443, read from the segments
denid() { grep -h "\"type\":\"DENY\"" $D/seg-*.jsonl | grep -F "\"producer\":\"rootd\"" | grep -F "\"host\":\"denial.gate.test\",\"port\":443" |
  grep -o "\"id\":\"dn_[0-9A-Z]\{26\}\"" | cut -d\" -f4 | head -n 1 | grep .; }
mainpid() { systemctl show -P MainPID agentbox-auditd.service; }
# while the disk is busy, journald can be a second behind: this first waits until it has all that was logged (#878)
journalctl() { command journalctl --sync; command journalctl "$@"; }
# headok: audit.head on rootd.sock names the last record of the newest segment (its number, seq and line SHA-256) and
# writes nothing. A record another service sends meanwhile moves the segment on: then it asks again, up to 3 times.
headok() { for _t in 1 2 3; do _s=$(newest) && _c=$(wc -c < $D/$_s) && _h=$(send "{\"type\":\"audit.head\"}") || return 1
    [ "$(newest)" = "$_s" ] && [ "$(wc -c < $D/$_s)" = "$_c" ] || continue
    echo "$_h"; _l=$(tail -n 1 $D/$_s) && _n=$(echo "$_s" | sed "s/^seg-0*\([0-9][0-9]*\)\.jsonl$/\1/") &&
    _q=$(printf "%s" "$_l" | sed -n "s/^{\"seq\":\([0-9]*\),.*/\1/p") && _x=$(printf "%s" "$_l" | sha256sum | cut -d" " -f1) &&
    [ "$_h" = "{\"ok\":true,\"head\":{\"segment\":$_n,\"seq\":$_q,\"hash\":\"$_x\"}}" ]; return; done; return 1; }
SOCKS="agentbox-auditd-rootd.socket agentbox-auditd-agentboxd.socket agentbox-auditd-proxy.socket agentbox-auditd-keys.socket agentbox-auditd-git.socket"
'

sc_install() {
  log "install: hack/gate.sh none (about 30 min)"
  hack/gate.sh none "$BOOT" >>"$LOG" 2>&1 || die "install gate failed (see $LOG and $VM/gate-$G.txt)"
  cat "$VM/gate-$G.txt" >>"$OUT"
}

sc_audit() {
  running || { hack/vm.sh boot >>"$LOG" 2>&1 & }
  wait_boot none 900 || die "no SSH (see $VM/boot-*.log)"
  echo 'systemctl is-system-running --wait >/dev/null; : > /run/audit-gate.log' | root >>"$LOG" 2>&1 || :
  sed -n '/^clearrec() {/,/^}/p' hack/pending-gate/lib.sh | hack/vm.sh ssh 'cat > /tmp/clearrec.sh' || die "copy clearrec"
  { printf '%s\n' "$guest_lib"; cat <<'EOF'; } | root | tee -a "$OUT"
check "auditd active as agentbox-audit, PrivateNetwork, no capabilities" '[ "$(systemctl is-active agentbox-auditd.service)" = active ] &&
  [ "$(ps -o user= -p "$(mainpid)")" = agentbox-audit ] && [ "$(systemctl show -P PrivateNetwork agentbox-auditd.service)" = yes ] &&
  [ -z "$(systemctl show -P CapabilityBoundingSet agentbox-auditd.service)" ]'
check "one socket per producer: agentbox-audit:<producer> 0660, dir 0711" '[ "$(stat -c "%U:%G %a" $S)" = "agentbox-audit:agentbox-audit 711" ] &&
  for pg in rootd:root agentboxd:agentbox proxy:agentbox-proxy keys:agentbox-keys git:agentbox-git; do
    [ "$(stat -c "%U:%G %a %F" $S/${pg%%:*}.sock)" = "agentbox-audit:${pg#*:} 660 socket" ] || exit 1; done'
check "audit dir agentbox-audit 0750; open segment 0640, +a not +i; taint.db in WAL; 512 MiB reserve" '
  [ "$(stat -c "%U:%G %a" $D)" = "agentbox-audit:agentbox-audit 750" ] && s=$(newest) &&
  [ "$(stat -c "%U:%G %a" $D/$s)" = "agentbox-audit:agentbox-audit 640" ] && lsattr $D/$s | cut -d" " -f1 | grep -q a &&
  ! lsattr $D/$s | cut -d" " -f1 | grep -q i && [ -e $D/taint.db-wal ] && [ "$(stat -c %s $D/.reserve)" = 536870912 ]'
check "SO_PEERCRED: root on agentboxd.sock is refused" 'nack NOT_ALLOWED root agentboxd "{\"type\":\"TAINT\",\"subject\":\"task:x\",\"source\":\"s\"}"'
check "socket mode: agentbox-proxy cannot connect to rootd.sock" '! psend agentbox-proxy rootd "{\"type\":\"TAINT\",\"subject\":\"task:x\",\"source\":\"s\"}"'
# each by its own enforcer: a DENY by floor comes only from rootd (#355)
check "every producer gets an ACK on its own socket" 'for upb in root:rootd:floor agentbox:agentboxd:gate agentbox-proxy:proxy:proxy agentbox-keys:keys:keys agentbox-git:git:git; do
  p=${upb#*:}; psend ${upb%%:*} ${p%:*} "{\"type\":\"DENY\",\"id\":\"dn_01JF0000000000000000000000\",\"code\":\"CAP_REACHED\",\"by\":\"${upb##*:}\",\"count\":1,\"first\":1,\"last\":1}" || exit 1; done'
# C-G1: auditd checks DENY records against the schema generated from the codes table
check "a DENY with an unknown code, an enforcer its code lacks, a free-text field, an unhashed hash field or a repeated key is NACKed BAD_RECORD" '
  d="\"type\":\"DENY\",\"id\":\"dn_01JF0000000000000000000000\",\"by\":\"gate\",\"count\":1,\"first\":1,\"last\":1"
  nack BAD_RECORD agentbox agentboxd "{$d,\"code\":\"X\"}" &&
  nack BAD_RECORD agentbox agentboxd "{$d,\"code\":\"FLOOR_NEVER\"}" &&
  nack BAD_RECORD agentbox agentboxd "{$d,\"code\":\"DENIED_POLICY\",\"reason\":\"free text\"}" &&
  nack BAD_RECORD agentbox agentboxd "{$d,\"code\":\"INVALID_ARGS\",\"op\":\"file.write\",\"args\":{\"content\":\"sk-secret\"}}" &&
  nack BAD_RECORD agentbox agentboxd "{$d,\"code\":\"EGRESS_NOT_ALLOWLISTED\",\"subject\":{\"host\":\"sk-dup secret\",\"host\":\"a.example\"}}" &&
  ! grep -qF sk-secret $D/$(newest) && ! grep -qF sk-dup $D/$(newest)'
# #736: an app's tunnel is a CONNECT record, the proxy's only, which raises no taint row; a milestone 7 ALERT reason is
# rootd's only, with exactly its keys
check "a CONNECT record is ACKed on the proxy's socket and refused on rootd's and keys', with no taint row" '
  c="{\"type\":\"CONNECT\",\"app\":7,\"owner\":\"gate#1\",\"host\":\"connect.gate.test\",\"port\":443,\"class\":\"untrusted\"}"
  n=$(python3 -c "import sqlite3,sys; print(sqlite3.connect(\"file:\"+sys.argv[1]+\"?mode=ro\",uri=True).execute(\"select count(*) from taint\").fetchone()[0])" $D/taint.db) &&
  psend agentbox-proxy proxy "$c" && nack NOT_ALLOWED root rootd "$c" && nack NOT_ALLOWED agentbox-keys keys "$c" &&
  nack BAD_RECORD agentbox-proxy proxy "${c%\}},\"task\":\"task:x\"}" && grep -qF connect.gate.test $D/$(newest) &&
  [ "$(python3 -c "import sqlite3,sys; print(sqlite3.connect(\"file:\"+sys.argv[1]+\"?mode=ro\",uri=True).execute(\"select count(*) from taint\").fetchone()[0])" $D/taint.db)" = "$n" ]'
check "an ALERT of a milestone 7 reason is ACKed from rootd with exactly its keys, refused from keys and with an extra key" '
  a="{\"type\":\"ALERT\",\"reason\":\"kernel_stale\",\"days\":8}"
  send "$a" && nack NOT_ALLOWED agentbox-keys keys "$a" && nack BAD_RECORD root rootd "${a%\}},\"task\":\"task:x\"}"'
# §9 Access: rootd's resolver refuses a name on no list, and its DENY record, by the broker that asked, gets an id of
# rootd's own. `agentbox audit denial` looks it up after the reboot, across every segment this gate makes.
check "a name on no list, asked on resolve-keys.sock, is refused, and rootd logs a DENY record by keys for it" '
  ! runuser -u agentbox-keys -- $A audit send --socket /run/agentbox-rootd/resolve-keys.sock "{\"op\":\"resolve\",\"host\":\"denial.gate.test\",\"port\":443}" > /run/gate-res.txt &&
  cat /run/gate-res.txt && grep -qF "\"reason\":\"not_allowlisted\"" /run/gate-res.txt &&
  i=0; until denid > /var/tmp/gate-denial-id; do i=$((i+1)); [ $i -lt 20 ] || exit 1; sleep 1; done; cat /var/tmp/gate-denial-id'

# auditd down: nothing executes. The effect is `touch`, run only after the test producer's ACK.
systemctl stop agentbox-auditd.service $SOCKS
check "auditd and its sockets stopped: the INTENT gets no ACK and the effect never runs" 'send "{\"type\":\"INTENT\",\"opId\":\"down-1\",\"name\":\"app.start\"}" && touch /run/gate-eff1; [ ! -e /run/gate-eff1 ]'
systemctl start $SOCKS agentbox-auditd.service
kill -STOP "$(mainpid)"
( send "{\"type\":\"INTENT\",\"opId\":\"down-2\",\"name\":\"app.start\"}" >/run/gate-eff2.reply && touch /run/gate-eff2 ) &
sleep 8
check "auditd hung: the producer waits and the effect has not run after 8 s" '[ ! -e /run/gate-eff2 ] && kill -0 $!'
kill -CONT "$(mainpid)"; wait $! || :
check "auditd back: the ACK arrives, then the effect runs, and the INTENT is in the chain" '[ -e /run/gate-eff2 ] && grep -q "\"ok\":true" /run/gate-eff2.reply &&
  grep -qF "\"opId\":\"down-2\"" $D/$(newest)'

# Taint write rules (§9) and the taint fence (§5.2)
check "a producer raises taint; writers register; taint.get names task and session" '
  psend agentbox-proxy proxy "{\"type\":\"TAINT\",\"subject\":\"workspace:a\",\"source\":\"proxy:connect\"}" &&
  send "{\"type\":\"WRITER_ADD\",\"holder\":\"task:g1\",\"workspace\":\"workspace:a\"}" "{\"type\":\"WRITER_ADD\",\"holder\":\"session:g2\",\"workspace\":\"workspace:a\"}" &&
  row task:g1 workspace:a true 1 && psend agentbox agentboxd "{\"type\":\"taint.get\",\"holder\":\"task:g1\"}" | grep -qF "\"holder\":\"task:g1\",\"kind\":\"task\"" &&
  psend agentbox agentboxd "{\"type\":\"taint.get\",\"holder\":\"session:g2\"}" | grep -qF "\"holder\":\"session:g2\",\"kind\":\"session\""'
check "re-taint from another producer keeps the epoch" 'psend agentbox-keys keys "{\"type\":\"TAINT\",\"subject\":\"workspace:a\",\"source\":\"keys\"}" && row task:g1 workspace:a true 1'
check "an INTENT bound to a moved epoch is NACKed STALE and its effect never runs" 'send "{\"type\":\"INTENT\",\"opId\":\"st-1\",\"name\":\"app.deploy\",\"taintEpochs\":{\"workspace:a\":0}}" && touch /run/gate-eff3; [ ! -e /run/gate-eff3 ] &&
  nack STALE root rootd "{\"type\":\"INTENT\",\"opId\":\"st-1\",\"name\":\"app.deploy\",\"taintEpochs\":{\"workspace:a\":0}}"'
# #951: the one signed clear of workspace:a. Its INTENT is a violation from the other sockets, is refused with a part of the
# signature gone, and then clears the subject as it is
. /tmp/clearrec.sh
clearrec workspace:a 1 > /run/gate-clear
I=$(head -n 1 /run/gate-clear) R=$(tail -n 1 /run/gate-clear)
v0=$(grep -ho "\"type\":\"violation\"" $D/seg-*.jsonl | wc -l)
for up in agentbox:agentboxd agentbox-proxy:proxy agentbox-keys:keys agentbox-git:git; do u=${up%%:*} p=${up#*:}
  check "$p.sock: tainted=0 is a violation" 'nack VIOLATION $u $p "{\"type\":\"TAINT\",\"subject\":\"workspace:a\",\"source\":\"s\",\"tainted\":0}"'
  check "$p.sock: an epoch field is a violation" 'nack VIOLATION $u $p "{\"type\":\"TAINT\",\"subject\":\"workspace:a\",\"source\":\"s\",\"epoch\":5}"'
  check "$p.sock: a taint.clear INTENT, signed, is a violation" 'nack VIOLATION $u $p "$I"'
  check "$p.sock: a taint.clear RESULT is a violation" 'nack VIOLATION $u $p "{\"type\":\"RESULT\",\"opId\":\"evil-$p\",\"name\":\"taint.clear\",\"status\":\"executed\"}"'
done
check "rootd: a clear that is not an admin op, or a RESULT with no INTENT, is refused" '
  unsigned "s/\"origin\":\"admin\",//" "taint.clear: an admin op on a workspace or a branch, with a contentId" &&
  nack UNKNOWN_OP root rootd "{\"type\":\"RESULT\",\"opId\":\"cl-none\",\"status\":\"executed\"}" &&
  nack BAD_RECORD root rootd "{\"type\":\"TAINT\",\"subject\":\"workspace:a\",\"source\":\"s\",\"tainted\":0}"'
check "#951 rootd: a clear that no approver signed is refused: no sig; no h, bound and sig; no signer; an admin's login as its signer" '
  unsigned "s/,\"sig\":.*/}/" "taint.clear: its h must be signed by an approver.s SSH key" &&
  unsigned "s/,\"h\":.*/}/" "taint.clear: its h must be signed by an approver.s SSH key" &&
  unsigned "s/\"signer\":\"gate:ssh\",//" "a sig needs h and a signer" &&
  unsigned "s/gate:ssh/boxadmin/" "taint.clear: its h must be signed by an approver.s SSH key"'
check "after every refused clear the subject is still tainted at epoch 1, and 16 violations are logged" 'row task:g1 workspace:a true 1 &&
  [ $(( $(grep -ho "\"type\":\"violation\"" $D/seg-*.jsonl | wc -l) - v0 )) -ge 16 ]'
check "rootd admin taint.clear, signed: INTENT, then RESULT clears it; the row survives with its epoch moved (2)" '
  send "$I" && send "$R" | grep -q "\"applied\":true" && row task:g1 workspace:a false 2'
check "#951: auditd then names who cleared it, when, and the content id that the INTENT had" '
  c=$(sed -n "1s/.*\"contentId\":\"\([^\"]*\)\".*/\1/p" /run/gate-clear) && about root rootd workspace:a |
  grep "{\"subject\":\"workspace:a\",\"tainted\":false,\"epoch\":2,\"clearedBy\":\"gate:ssh\",\"clearedAt\":[0-9]*,\"contentId\":\"$c\"}"'
# #951: a workspace that a task wrote after it reached a host, once that task is gone
send "{\"type\":\"WRITER_ADD\",\"holder\":\"task:g4\",\"workspace\":\"workspace:h\"}" >/dev/null
psend agentbox-proxy proxy "{\"type\":\"TAINT\",\"subject\":\"task:g4\",\"source\":\"proxy:registry.npmjs.org:443\"}" >/dev/null
since=$(python3 -c "import sqlite3,sys; print(sqlite3.connect(\"file:\"+sys.argv[1]+\"?mode=ro\",uri=True).execute(\"select since from taint where subject='workspace:h'\").fetchone()[0])" $D/taint.db)
H="{\"ok\":true,\"subject\":{\"subject\":\"workspace:h\",\"tainted\":true,\"epoch\":1,\"source\":\"proxy:registry.npmjs.org:443\",\"since\":$since}}"
check "#951: asked by rootd or agentboxd, auditd says since when a workspace is tainted and by which host, with its task gone" '
  send "{\"type\":\"WRITER_DEL\",\"holder\":\"task:g4\"}" && echo "$H" && [ "$(about root rootd workspace:h)" = "$H" ] && [ "$(about agentbox agentboxd workspace:h)" = "$H" ]'
check "#951: a subject with no row is clean at epoch 0" '
  [ "$(about root rootd workspace:none)" = "{\"ok\":true,\"subject\":{\"subject\":\"workspace:none\",\"tainted\":false,\"epoch\":0}}" ]'
for up in agentbox-proxy:proxy agentbox-keys:keys agentbox-git:git; do u=${up%%:*} p=${up#*:}
  check "#951 $p.sock: the same question is refused" 'nack NOT_ALLOWED $u $p "{\"type\":\"taint.subject\",\"subject\":\"workspace:h\"}"'
done
check "audit verify after the rules" verify
# #342: a pending op is rootd's to log, and audit.head is rootd's query; rootd's records carry the signed op's keys
for up in agentbox:agentboxd agentbox-proxy:proxy agentbox-keys:keys agentbox-git:git; do u=${up%%:*} p=${up#*:}
  check "#342 $p.sock: a pending op's INTENT and RESULT are violations, and so is audit.head" '
    nack VIOLATION $u $p "{\"type\":\"INTENT\",\"opId\":\"pnd_01JF0000000000000000000009\",\"name\":\"bus.inbox.ack\",\"args\":{\"messageId\":\"m1\"}}" &&
    nack VIOLATION $u $p "{\"type\":\"RESULT\",\"opId\":\"pnd_01JF0000000000000000000009\",\"status\":\"executed\"}" &&
    nack VIOLATION $u $p "{\"type\":\"audit.head\"}"'
done
check "#342 rootd.sock: a pending op's INTENT holds h, bound, sig, batch and batchH, its RESULT batch and batchH; h without bound is BAD_RECORD" '
  H=$(printf "%064d" 1) B="{\"id\":\"pnd_01JF000000000000000000000B\",\"idx\":0,\"n\":2},\"batchH\":\"$(printf "%064d" 2)\""
  send "{\"type\":\"INTENT\",\"opId\":\"pnd_01JF000000000000000000000A\",\"name\":\"app.start\",\"origin\":\"gate\",\"signer\":\"gate:ssh\",\"args\":{\"app\":\"a\"},\"h\":\"$H\",\"bound\":{\"appId\":1},\"sig\":{\"kind\":\"ssh\",\"armored\":\"x\"},\"batch\":$B}" &&
  send "{\"type\":\"RESULT\",\"opId\":\"pnd_01JF000000000000000000000A\",\"status\":\"executed\",\"batch\":$B}" &&
  grep -F "\"opId\":\"pnd_01JF000000000000000000000A\"" $D/$(newest) | grep -F "\"type\":\"INTENT\"" | grep -qF "\"h\":\"$H\"" &&
  nack BAD_RECORD root rootd "{\"type\":\"INTENT\",\"opId\":\"pnd_01JF000000000000000000000C\",\"name\":\"app.start\",\"args\":{\"app\":\"a\"},\"h\":\"$H\"}"'
check "#342 rootd.sock: audit.head names the newest record on disk and writes nothing" headok

# Disk full: only rootd admin ops are ACKed, and taint.clear still runs
psend agentbox-git git '{"type":"TAINT","subject":"workspace:b","source":"git"}' >/dev/null
send '{"type":"WRITER_ADD","holder":"task:g3","workspace":"workspace:b"}' >/dev/null
sync; av=$(df --output=avail -B1 $D | tail -n 1)
fallocate -l $((av - 300 * 1024 * 1024)) /var/tmp/gate-fill; sync
check "disk full: a producer TAINT is refused DISK_FULL, the reserve is deleted, a critical alert is logged" '
  nack DISK_FULL agentbox-proxy proxy "{\"type\":\"TAINT\",\"subject\":\"workspace:z\",\"source\":\"p\"}" && [ ! -e $D/.reserve ] &&
  grep -qF "\"type\":\"alert\"" $D/$(newest) && grep -qF "disk_full" $D/$(newest) && journalctl -u agentbox-auditd.service -b -o cat | grep -q "CRITICAL: disk-full mode"'
check "#342 disk full: audit.head still names the newest record, the alert, and writes nothing" 'headok && tail -n 1 $D/$(newest) | grep -qF "\"type\":\"alert\""'
check "#951 disk full: the question about workspace:h gets the same answer" '
  [ "$(about root rootd workspace:h)" = "$H" ] && [ "$(about agentbox agentboxd workspace:h)" = "$H" ]'
check "disk full: a non-admin rootd INTENT is refused and its effect never runs" 'send "{\"type\":\"INTENT\",\"opId\":\"df-1\",\"name\":\"app.start\"}" && touch /run/gate-eff4; [ ! -e /run/gate-eff4 ] &&
  nack DISK_FULL root rootd "{\"type\":\"INTENT\",\"opId\":\"df-1\",\"name\":\"app.start\"}"'
check "disk full: a signed taint.clear (rootd-admin) is ACKed and executes" '
  clearrec workspace:b 1 > /run/gate-clear-b && send "$(head -n 1 /run/gate-clear-b)" &&
  send "$(tail -n 1 /run/gate-clear-b)" | grep -q "\"applied\":true" && row task:g3 workspace:b false 2'
check "disk full: agent.remove (rootd-admin) and its writer removal are ACKed, and its effect runs after the ACK" '
  send "{\"type\":\"INTENT\",\"opId\":\"rm-1\",\"name\":\"agent.remove\",\"origin\":\"admin\",\"signer\":\"gate\",\"args\":{\"name\":\"b\"}}" && touch /run/gate-eff5 &&
  send "{\"type\":\"WRITER_DEL\",\"holder\":\"task:g3\"}" "{\"type\":\"RESULT\",\"opId\":\"rm-1\",\"status\":\"executed\"}" && [ -e /run/gate-eff5 ] &&
  psend agentbox agentboxd "{\"type\":\"taint.get\",\"holder\":\"task:g3\"}" > /run/gate-g3.view && ! grep -qF "\"workspace\":\"workspace:b\"" /run/gate-g3.view'
rm -f /var/tmp/gate-fill; sync; btrfs filesystem sync $D >/dev/null 2>&1 || :
check "space back: ACKs resume and the 512 MiB reserve is recreated" 'i=0; until psend agentbox-proxy proxy "{\"type\":\"TAINT\",\"subject\":\"workspace:c\",\"source\":\"p\"}"; do
  i=$((i+1)); [ $i -lt 30 ] || exit 1; sleep 2; done; [ "$(stat -c %s $D/.reserve)" = 536870912 ]'
check "audit verify after disk full" verify

# Torn tail: bytes past the last complete record, never ACKed
systemctl stop agentbox-auditd.service
printf '%s' '{"seq":999999,"prev":"torn-by-the-gate' >> $D/$(newest)
systemctl start agentbox-auditd.service
check "torn tail: auditd starts and ACKs" 'send "{\"type\":\"TAINT\",\"subject\":\"task:torn\",\"source\":\"s\"}" && grep -qF "\"type\":\"torn\"" $D/$(newest)'
check "audit verify skips the declared torn bytes and passes" 'verify && grep -q "torn bytes .* skipped" /run/audit-verify.txt'

# A backward wall-clock step across UTC midnight: logged, never rotates, never stops ACKs. The nightly maintenance's timer is off
# meanwhile: from a run between 00:00 and 03:00 UTC, the step to the next midnight passes 03:00, and the crashes below would
# end the maintenance that this starts
systemctl stop agentbox-maint.timer; timedatectl set-ntp false >/dev/null 2>&1 || :
now=$(date +%s) s0=$(newest); m=$(( (now / 86400 + 1) * 86400 ))
date -u -s "@$((m + 30))" >/dev/null
check "clock 00:00:30 UTC: ACK" 'send "{\"type\":\"TAINT\",\"subject\":\"task:clk1\",\"source\":\"s\"}"'
date -u -s "@$((m - 30))" >/dev/null
check "clock stepped back to 23:59:30 UTC: ACK, a clock_step with a negative delta, the same segment" '
  send "{\"type\":\"TAINT\",\"subject\":\"task:clk2\",\"source\":\"s\"}" && [ "$(newest)" = "$s0" ] && grep -F "\"type\":\"clock_step\"" $D/$s0 | grep -q "\"delta_ms\":-"'
date -u -s "@$(( now + 5 ))" >/dev/null; timedatectl set-ntp true >/dev/null 2>&1 || :; systemctl start agentbox-maint.timer
check "audit verify after the clock steps; segments are named by sequence only" 'verify && [ -z "$(ls $D | grep -v -e "^seg-[0-9]\{6,\}\.jsonl$" -e "^taint\.db" -e "^\.reserve$")" ]'

# Crash mid-seal: SIGKILL at each seal step, with 4 KiB segments so records rotate them
mkdir -p /run/systemd/system/agentbox-auditd.service.d /run/systemd/system/agentbox-rootd.service.d
crashat() { # UNIT-DROPIN-DIR POINT
  printf '[Service]\nExecStart=\nExecStart=%s auditd --segment-bytes 4096\n' $A > /run/systemd/system/agentbox-auditd.service.d/gate.conf
  rm -f /run/systemd/system/agentbox-rootd.service.d/gate.conf $D/.gate-crash-$2 # a point may come twice
  printf '[Service]\nEnvironment=AGENTBOX_TEST_CRASH=%s:%s/.gate-crash-%s\n' $2 $D $2 >> /run/systemd/system/$1.service.d/gate.conf
  # the gate restarts these faster than StartLimitBurst allows
  systemctl daemon-reload; systemctl reset-failed agentbox-rootd.service agentbox-auditd.service
  systemctl restart agentbox-rootd.service agentbox-auditd.service
}
pad=$(printf "%600s" "" | tr " " p)
# +restart: auditd is restarted right after rootd's crash, before any retry finishes the seal, so it starts on a
# segment that is already +i with no successor (immutable-set) or has only rootd's temporary next segment (tmp-created)
for up in agentbox-auditd:close-written agentbox-auditd:sealed agentbox-rootd:immutable-set agentbox-rootd:next-created \
    agentbox-rootd:immutable-set+restart agentbox-rootd:tmp-created+restart; do
  u=${up%%:*} pt=${up#*:} re=; case $pt in *+restart) pt=${pt%+restart} re=1 ;; esac
  crashat $u $pt; n0=$(nsegs)
  check "SIGKILL in $u at $pt${re:+, auditd restarted}: it fired, ACKs resume, a new segment is open, every older one is +i" 'i=0 acked=0 rs=
    until [ -e $D/.gate-crash-$pt ] && [ $acked = 1 ]; do i=$((i+1)); [ $i -lt 60 ] || exit 1
      if send "{\"type\":\"TAINT\",\"subject\":\"task:crash-$i\",\"source\":\"$pad\"}" >/dev/null 2>&1; then [ -e $D/.gate-crash-$pt ] && acked=1
      else
        if [ -n "$re" ] && [ -z "$rs" ] && [ -e $D/.gate-crash-$pt ]; then systemctl restart agentbox-auditd.service; rs=1; fi
        sleep 1
      fi; done
    [ -z "$re" ] || [ "$rs" = 1 ] || exit 1
    [ $(nsegs) -gt $n0 ] && journalctl -b -u $u.service -o cat | grep -q "AGENTBOX_TEST_CRASH: SIGKILL at $pt" &&
    for s in $(ls $D | grep "^seg-[0-9]*\.jsonl$" | grep -vx $(newest)); do lsattr $D/$s | cut -d" " -f1 | grep -q i || exit 1; done'
  check "audit verify after the crash at $pt" verify
done
rm -f /run/systemd/system/agentbox-auditd.service.d/gate.conf /run/systemd/system/agentbox-rootd.service.d/gate.conf $D/.gate-crash-*
systemctl daemon-reload; systemctl reset-failed agentbox-rootd.service agentbox-auditd.service; systemctl restart agentbox-rootd.service agentbox-auditd.service
check "back on the shipped units: ACK" 'send "{\"type\":\"TAINT\",\"subject\":\"task:after\",\"source\":\"s\"}"'
check "#342: after the seal crashes, audit.head names the newest record" headok
check "no failed units" 'f=$(systemctl --failed --no-legend --plain); echo "$f"; [ -z "$f" ]'
nsegs > /var/tmp/gate-nsegs
cp /run/audit-gate.log /var/tmp/audit-gate-1.log; journalctl -b -u agentbox-auditd.service -u agentbox-rootd.service -o short-precise > /var/tmp/audit-gate-1.journal
echo "audit-fails=$fails"
EOF
  b=$(bootid)
  echo 'systemctl reboot' | root >/dev/null 2>&1 || :
  wait_boot "$b" 900 || die "no SSH after the reboot"
  { printf '%s\n' "$guest_lib"; cat <<'EOF'; } | root | tee -a "$OUT"
systemctl is-system-running --wait >/dev/null
check "after a reboot: auditd ACKs, and its first start in the new boot rotated to a new segment" '
  send "{\"type\":\"TAINT\",\"subject\":\"task:reboot\",\"source\":\"s\"}" && [ $(nsegs) -gt $(cat /var/tmp/gate-nsegs) ] &&
  head -n 1 $D/$(newest) | grep -qF "\"boot_id\":\"$(cat /proc/sys/kernel/random/boot_id)\""'
check "audit verify after the reboot" verify
check "#342 after the reboot: audit.head names the newest record, in the segment the new boot opened" headok
id=$(cat /var/tmp/gate-denial-id)
check "audit denial: the refused name's id finds the one DENY record rootd logged, by keys for denial.gate.test:443" '
  $A audit denial "$id" > /run/gate-denial.txt; r=$?; cat /run/gate-denial.txt; [ $r = 0 ] && [ "$(grep -c . /run/gate-denial.txt)" = 1 ] &&
  grep -q "^DENY id=$id code=EGRESS_NOT_ALLOWLISTED what=- by=keys task=- agent=- op=- host=denial.gate.test port=443 count=1 first=[^ ]* last=[^ ]* producer=rootd seq=[0-9]* at=[^ ]* detail=-$" /run/gate-denial.txt'
check "audit denial: the test DENY id finds its five records, one from each producer socket by its own enforcer, in chain order" '
  $A audit denial dn_01JF0000000000000000000000 > /run/gate-denial5.txt; r=$?; cat /run/gate-denial5.txt; [ $r = 0 ] &&
  [ "$(sed "s/^DENY id=dn_01JF0000000000000000000000 code=CAP_REACHED what=- by=\([a-z]*\) .* producer=\([a-z]*\) .*/\2:\1/" /run/gate-denial5.txt | tr "\n" " ")" = "rootd:floor agentboxd:gate proxy:proxy keys:keys git:git " ]'
check "audit denial: an id with no DENY record exits 1 and says so; a malformed id exits 2" '
  $A audit denial dn_7ZZZZZZZZZZZZZZZZZZZZZZZZZ 2>/run/gate-denial.err; r=$?; cat /run/gate-denial.err; [ $r = 1 ] &&
  grep -qx "agentbox: no DENY record dn_7ZZZZZZZZZZZZZZZZZZZZZZZZZ" /run/gate-denial.err && { $A audit denial "dn_$id"; [ $? = 2 ]; }'
# #273: rootd starts after auditd, so the shutdown stopped it first: the RESULTs its drain sends still reach auditd
check "the shutdown before it stopped rootd before auditd began to stop" 'j=$(journalctl -b -1 -o cat -u agentbox-rootd.service -u agentbox-auditd.service) &&
  r=$(printf "%s\n" "$j" | grep -n "^Stopped agentbox-rootd.service" | tail -n 1 | cut -d: -f1) &&
  a=$(printf "%s\n" "$j" | grep -n "^Stopping agentbox-auditd.service" | tail -n 1 | cut -d: -f1) && echo "rootd stopped at line $r, auditd stopping at $a" &&
  [ -n "$r" ] && [ -n "$a" ] && [ "$r" -lt "$a" ]'
check "no failed units after the reboot" 'f=$(systemctl --failed --no-legend --plain); echo "$f"; [ -z "$f" ]'
cat /run/audit-verify.txt; rm -f /var/tmp/gate-nsegs /var/tmp/gate-denial-id
echo "audit-fails=$fails"
EOF
  echo 'cat /var/tmp/audit-gate-1.log /var/tmp/audit-gate-1.journal /run/audit-gate.log' | root >>"$LOG" 2>&1 || :
  vm_off
}

for sc in "$@"; do
  case $sc in install|audit) log "== $sc"; "sc_$sc" ;; *) die "unknown scenario $sc (install, audit)" ;; esac
done
! grep -q '^FAIL' "$OUT" || die "audit gate failed; see $OUT and $LOG"
! { printf '%s\n' "$@" | grep -qx audit; } || [ "$(grep -c '^audit-fails=0$' "$OUT")" = 2 ] || die "audit gate did not finish its checks; see $OUT"
log "audit gate: all checks passed"
