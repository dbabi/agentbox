#!/bin/sh
# Week 4 op registry gate (PLAN.md row 4, ARCHITECTURE.md §5.1) on the local QEMU VM, arm64 UEFI, none mode.
#   hack/registry-gate.sh [uefi|bios] [install|checks ...]   default: both, in order
# uefi (default) is the arm64 VM, bios the amd64 one (hack/gate.sh's boot modes); only install uses it.
# install  hack/gate.sh none: the unattended install and the release pipeline, so the release's gen/ files reach the
#          box by the real path (make release, install.sh).
# checks   rootd and agentboxd start on the shipped gen/ and each logs the match with the registry digest, the one
#          docs/ops.md on the Mac shows (#341). Then, one at a time: one byte appended to gen/cedar.schema, an MCP tool
#          renamed, an op added to the JSON schemas, gen/ops.schema.json deleted, an extra file in gen/, and an
#          x-agentbox-ops entry changed (a resolution): each time rootd refuses to start and the journal names the mismatch.
#          The restart fails at once, and the unit stays failed with rootd's refusal status, never restarted. The changed
#          x-agentbox-ops entry stops agentboxd too. With the files restored, both start again and log one digest, the
#          Mac's, and no unit is failed.
# PASS/FAIL lines go to .vm/registry-gate.txt, command output to .vm/registry-gate.log; exit 1 on any FAIL.
# AGENTBOX_VM_ID and AGENTBOX_ISO_DIR pass through to vm.sh and gate.sh. Test VMs only (password "x").
set -eu
ROOT=$(cd "$(dirname "$0")/.." && pwd)
cd "$ROOT"
VM="$ROOT/.vm"
BOOT=uefi; case ${1:-} in uefi|bios) BOOT=$1; shift ;; esac
G=none; [ "$BOOT" = uefi ] || G=none-bios # gate.sh writes .vm/gate-$G.txt
[ $# -gt 0 ] || set -- install checks
OUT="$VM/registry-gate.txt" LOG="$VM/registry-gate.log"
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
  # the digest the Mac's generator computed: the box's binaries must compute the same one from their registry
  D=$(sed -n 's/^Registry digest: `\([0-9a-f]\{64\}\)`.*/\1/p' docs/ops.md)
  [ ${#D} = 64 ] || die "docs/ops.md shows no registry digest"
  up
  { echo "D=$D"; cat <<'EOF'
fails=0
check() { if (eval "$2") >>/tmp/gate-check.log 2>&1; then echo "PASS $1"; else echo "FAIL $1"; fails=$((fails+1)); fi; }
G=$(readlink -f /var/lib/agentbox/current)/gen
U=agentbox-rootd.service
A=agentboxd.service
B=/run/registry-gate-gen
rm -rf $B && cp -a "$G" $B
# refused MSG: rootd's restart fails, its journal since the restart has MSG, and the unit stays failed with rootd's
# refusal status (78, RestartPreventExitStatus=), never restarted (#256). A start job that never ends fails the check
# at the timeout instead of hanging the gate.
refused() { t=$(date +%s); sleep 1; ! timeout 60 systemctl restart $U && sleep 3 && systemctl is-failed -q $U &&
  [ "$(systemctl show -P ExecMainStatus $U)" = 78 ] && [ "$(systemctl show -P NRestarts $U)" = 0 ] &&
  journalctl -u $U -o cat --since "@$t" | grep -F "op registry mismatch, refusing to start" | grep -qF "$1"; }
# arefused MSG: agentboxd's restart fails before READY=1 and its journal since the restart has MSG; it is still not
# active, since Restart=always starts it again each second and each start refuses the same way
arefused() { t=$(date +%s); sleep 1; ! timeout 60 systemctl restart $A && sleep 3 && ! systemctl is-active -q $A &&
  journalctl -u $A -o cat --since "@$t" | grep -F "op registry mismatch, refusing to start" | grep -qF "$1"; }
# digests UNIT SINCE: the distinct digests UNIT logged with the match this boot since SINCE, one a line
digests() { journalctl -b -u "$1" -o cat --since "@$2" | sed -n "s|^.* op registry matches $G: [0-9]* ops, digest \([0-9a-f]*\)\$|\1|p" | sort -u; }
restore() { systemctl stop $U; rm -rf "$G" && cp -a $B "$G"; systemctl reset-failed $U; }
check "the release ships gen/ with the six generated files" '[ "$(ls "$G" | tr "\n" " ")" = "ask.v1.json audit-deny.v1.json cedar.schema denial.v1.json mcp-tools.json ops.schema.json " ]'
check "rootd and agentboxd are active on the shipped gen/" 'systemctl is-active -q $U && systemctl is-active -q $A'
check "  ... and each logged the match with the Mac's registry digest" '[ "$(digests $U 0)" = "$D" ] && [ "$(digests $A 0)" = "$D" ]'
printf " " >> "$G/cedar.schema"
check "one byte appended to cedar.schema: rootd refuses to start" 'refused "cedar.schema differs from what the registry generates"'
restore
sed -i "s/\"name\": \"ask.quote\"/\"name\": \"ask.quot\"/" "$G/mcp-tools.json"
check "an MCP tool renamed: rootd refuses to start" 'refused "mcp-tools.json does not match the registry one to one: missing ask.quote, extra ask.quot"'
restore
sed -i "s/^  \"args\": {/  \"args\": {\n    \"file.delete\": {},/" "$G/ops.schema.json"
check "an op added to the JSON schemas: rootd refuses to start" 'refused "ops.schema.json does not match the registry one to one: extra file.delete"'
restore
rm "$G/ops.schema.json"
check "ops.schema.json deleted: rootd refuses to start" 'refused "ops.schema.json: no such file"'
restore
: > "$G/extra.json"
check "an extra file in gen/: rootd refuses to start" 'refused "extra.json: not a generated file"'
restore
sed -i '0,/"resolution": "owned"/s//"resolution": "shared"/' "$G/ops.schema.json"
check "an x-agentbox-ops entry changed (a resolution): rootd refuses to start" 'refused "ops.schema.json differs from what the registry generates"'
check "  ... and so does agentboxd" 'arefused "ops.schema.json differs from what the registry generates"'
restore
t0=$(date +%s); sleep 1
check "files restored: rootd and agentboxd start" 'systemctl start $U && systemctl restart $A && systemctl is-active -q $U && systemctl is-active -q $A'
check "  ... and both log one digest, the Mac's" '[ "$(digests $U $t0)" = "$D" ] && [ "$(digests $A $t0)" = "$D" ]'
systemctl start multi-user.target # the units that Requires= rootd and stopped with it
check "  ... and gen/ matches the release again" 'diff -r $B "$G"'
check "no failed units" 'sleep 5; [ -z "$(systemctl --failed --no-legend --plain)" ]'
journalctl -b -u $U -u $A -o short-precise --no-pager | grep -F "op registry" | tail -20
rm -rf $B
echo "fails=$fails"
EOF
  } | guest
  ;;
*) die "unknown stage $s (install or checks)" ;;
esac; done
echo 'systemctl poweroff' | root >/dev/null 2>&1 || :
while running; do sleep 2; done # a gate run next on this disk must not find the box still shutting down
grep -q '^[0-9:]* FAIL' "$OUT" && { echo "registry gate: FAIL; see $OUT"; exit 1; }
grep -q 'ABORT' "$OUT" && exit 1
echo "registry gate: all checks passed"
