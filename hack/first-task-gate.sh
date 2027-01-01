#!/bin/sh
# First task gate (#1131, #1138; ARCHITECTURE.md §4.2, §6.3, §13) on the local QEMU VM, UEFI, none mode: docs/wiki/First-Task.md as it stands
# there, from the first login to an agent's commit in a clone on the laptop, and then docs/wiki/Files.md, files to an agent and back. It
# needs the internet and takes about an hour.
#   hack/first-task-gate.sh [install|checks ...]   default: both, in order
# install  hack/gate.sh none: the unattended install and the release pipeline. Its box uses a stub in place of the task image.
# checks   hack/first-task-gate/walk.py takes each command out of both pages and runs it in the page's order: those for the box over ssh as
#          its admin, those for the laptop on this host, each on a terminal. It fails at a command that it doesn't know, doesn't find or
#          can't place, and where one prints anything else than the page says. The page sends its reader to sections of two others, so their
#          commands run too. The box builds its own task image, and Claude Code from it gets a tool call and writes a file. A task
#          before that image is there, with no key stored, with a key that the vendor refuses, with the vendor not allowed and with
#          too low a limit for a day each say which command of the page helps, and with it the same task passes.
# Stand-in: the model vendor (hack/keys-gate/upstream on 127.0.0.1:7900+ID, which vm.sh forwards to the guest as 10.0.2.2), as in
# hack/keys-gate.sh: on the box hack/gate-dns answers its names with public-looking addresses, a NAT rule sends these to the stand-in, and a
# drop-in gives agentbox-keys the stand-in's CA. Nothing else on the box knows of it. The laptop's home is .vm/first-task/laptop/home.
# PASS/FAIL lines go to .vm/first-task-gate.txt, command output to .vm/first-task-gate.log; exit 1 on any FAIL.
# AGENTBOX_VM_ID and AGENTBOX_ISO_DIR pass through to vm.sh and gate.sh. Test VMs only (password "x"; fake keys).
set -eu
ROOT=$(cd "$(dirname "$0")/.." && pwd)
cd "$ROOT"
VM="$ROOT/.vm"
[ $# -gt 0 ] || set -- install checks
OUT="$VM/first-task-gate.txt" LOG="$VM/first-task-gate.log"
UP_PORT=$((7900 + ${AGENTBOX_VM_ID:-0}))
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
vm_off() { echo 'systemctl poweroff' | root >/dev/null 2>&1 || :; i=0
  while running; do i=$((i+1)); [ $i -lt 60 ] || kill "$(cat "$VM/qemu.pid")"; sleep 2; done; }
# up: a fresh boot with the stand-in's port forwarded
up() { ! running || vm_off; { AGENTBOX_VM_FWD=$UP_PORT hack/vm.sh boot >>"$LOG" 2>&1 & }; wait_boot none 900 || die "no SSH (see $VM/boot-*.log)"
  echo '[ "$(timeout 600 systemctl is-system-running --wait)" = running ] || systemctl --failed --no-pager' | root >>"$LOG" 2>&1 || :; }
# lines: all of stdin into the log, and its PASS and FAIL lines into the result too
lines() { while IFS= read -r l; do printf '%s\n' "$l" >>"$LOG"; case $l in PASS\ *|FAIL\ *) log "$l" ;; esac; done; }
key() { printf '%s%s' "$1" "$(od -An -N32 -tx1 /dev/urandom | tr -d ' \n')"; }

for s; do case $s in
install)
  hack/gate.sh none >>"$LOG" 2>&1 || die "hack/gate.sh none failed; see $VM/gate-none.txt"
  log "PASS install: hack/gate.sh none (install, release pipeline, firstboot, no failed units)" ;;
checks)
  D="$VM/first-task" TOKEN=$(key '') KEY1=$(key sk-ant-api03-GATE) KEY2=$(key sk-ant-api03-GATE)
  mkdir -p "$D"; rm -f "$D/ca.pem"
  go build -o "$D/upstream" ./hack/keys-gate/upstream || die "build the vendor's stand-in"
  GOOS=linux GOARCH="$(cat "$VM/arch")" CGO_ENABLED=0 go build -o "$D/gate-dns" ./hack/gate-dns || die "build gate-dns"
  "$D/upstream" -listen "127.0.0.1:$UP_PORT" -token "$TOKEN" -out "$D" -keys "anthropic=$KEY1" >>"$LOG" 2>&1 &
  UPID=$!
  trap 'kill $UPID 2>/dev/null' EXIT
  i=0; until [ -s "$D/ca.pem" ]; do i=$((i+1)); [ $i -lt 50 ] || die "the vendor's stand-in did not start"; sleep 0.2; done
  up
  tar -C "$D" -cf - ca.pem gate-dns | hack/vm.sh ssh 'rm -rf /tmp/ft && mkdir /tmp/ft && tar -C /tmp/ft -xf -' || die "copy gate-dns and the CA"
  { echo "P=$UP_PORT"; cat <<'EOF'
set -e
G=/run/first-task
mkdir -p $G /run/systemd/resolved.conf.d /run/systemd/system/agentbox-keys.service.d
install -m 0644 /tmp/ft/ca.pem $G/ca.pem && install -m 0755 /tmp/ft/gate-dns $G/gate-dns
systemd-run -q --unit=ft-dns $G/gate-dns -listen 127.0.0.153:53 -upstream 10.0.2.3:53 -a api.anthropic.com=192.88.96.10
printf '[Resolve]\nDNS=127.0.0.153\nDomains=~.\n' > /run/systemd/resolved.conf.d/90-first-task.conf
systemctl restart systemd-resolved.service
nft "add table ip firsttask; add chain ip firsttask out { type nat hook output priority -100; policy accept; }; add rule ip firsttask out ip daddr 192.88.96.10 tcp dport 443 dnat to 10.0.2.2:$P"
python3 -c "import sqlite3; c = sqlite3.connect('/var/lib/agentbox/rootd.db'); c.execute(\"insert or ignore into set_elements values ('allow_private4', '$(id -u agentbox-keys) . 10.0.2.2 . $P', NULL)\"); c.commit()"
/var/lib/agentbox/current/bin/agentbox egress refill
printf '[Service]\nEnvironment=SSL_CERT_FILE=%s/ca.pem\n' $G > /run/systemd/system/agentbox-keys.service.d/50-first-task.conf
systemctl daemon-reload && systemctl restart agentbox-keys.service
i=0; until resolvectl query -4 api.anthropic.com | grep -q 192.88.96.10; do i=$((i+1)); [ $i -lt 20 ]; sleep 0.5; done
EOF
  } | root >>"$LOG" 2>&1 || die "the model vendor's name doesn't lead to the stand-in; see $LOG"
  log "PASS setup: api.anthropic.com leads agentbox-keys to the stand-in"
  CTL="https://127.0.0.1:$UP_PORT/_ctl/$TOKEN" KEY1=$KEY1 KEY2=$KEY2 VM=$VM PORT=$((2222 + ${AGENTBOX_VM_ID:-0})) python3 -I hack/first-task-gate/walk.py walk 2>&1 | lines
  root <<'EOF' 2>&1 | lines
check() { if (eval "$2"); then echo "PASS $1"; else echo "FAIL $1"; fi; }
B=/var/lib/agentbox/current/bin/agentbox
check "the audit chain verifies" '$B audit verify'
check "no task is left live, and no unit has failed" '[ "$($B task list | python3 -c "import json, sys; print(sum(\"end_reason\" not in t for t in json.load(sys.stdin)[\"tasks\"]))")" = 0 ] && [ -z "$(systemctl --failed --no-legend --plain | tee /dev/stderr)" ]'
EOF
  log "the .vm directory takes $(du -sm "$VM" | cut -f1) MB"
  grep -q 'PASS the file with a blank in its name came back' "$OUT" && grep -q 'no unit has failed$' "$OUT" || log "FAIL the walk or the checks after it did not finish (see $LOG)" ;;
*) die "unknown stage $s" ;;
esac; done
if grep -q -e ' FAIL ' -e ' ABORT ' "$OUT"; then log "first task gate: FAILED"; exit 1; fi
log "first task gate: passed"
