#!/bin/sh
# Week 4 gate for the socket inventory as code (PLAN.md row 4, ARCHITECTURE.md §2.1, A-arch-runtime-network-07) on
# the local arm64 QEMU VM, none mode.
#   hack/sockets-gate.sh [uefi|bios] [install] [check]   default: both, in order
# uefi (default) is the arm64 VM, bios the amd64 one (hack/gate.sh's boot modes); only install uses it.
# install  hack/gate.sh none: the unattended install and the release pipeline, so the generated tmpfiles.d and
#          .socket units reach the box by the real path (install.sh).
# check    the installed box matches internal/sockets exactly (`agentbox sockets check`), before and after a reboot;
#          the installed tmpfiles.d is the generated one; a socket with a wrong mode or owner, a dir with a wrong
#          mode, a per-task dir without setgid and a stray file are each reported, and the box matches again once
#          they are undone. #344: PID 1 alone listens on 127.0.0.1:43200 (the ntfy front's socket, after the
#          firewall), whose service is a dynamic user in agentbox-notify with no network; a second listener on the
#          port, the front's socket stopped, and a listener there owned by nobody are each reported. #353: PID 1 binds
#          approve.sock from agentbox-rootd-approve.socket, root:agentbox-approve 0660 in its 0750 dir, and rootd's unit
#          takes it at start. #354: PID 1 alone listens on 127.0.0.1:43100 (approvald's socket, after the firewall),
#          whose service runs as agentbox-approve with no network, AF_UNIX sockets only and its memory and task caps; a
#          request to it starts approvald, which serves the page with its CSP from the inherited listener.
# PASS/FAIL lines go to .vm/sockets-gate.txt, command output to .vm/sockets-gate.log; exit 1 on any FAIL.
# AGENTBOX_VM_ID and AGENTBOX_ISO_DIR pass through to vm.sh and gate.sh. Test VMs only (password "x").
set -eu
ROOT=$(cd "$(dirname "$0")/.." && pwd)
cd "$ROOT"
VM="$ROOT/.vm"
BOOT=uefi; case ${1:-} in uefi|bios) BOOT=$1; shift ;; esac
G=none; [ "$BOOT" = uefi ] || G=none-bios # gate.sh writes .vm/gate-$G.txt
[ $# -gt 0 ] || set -- install check
OUT="$VM/sockets-gate.txt" LOG="$VM/sockets-gate.log"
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
up() { running || { hack/vm.sh boot >>"$LOG" 2>&1 & }; wait_boot none 900 || die "no SSH (see $VM/boot-*.log)"; }
reboot_vm() { old=$(bootid); echo 'systemctl reboot' | root >/dev/null 2>&1 || :; wait_boot "$old" 900 || die "no SSH after reboot"; }
guest() {
  root >"$VM/guest.out" 2>>"$LOG" || :
  while IFS= read -r l; do case $l in PASS*|FAIL*) log "$l" ;; *) printf '%s\n' "$l" >>"$LOG" ;; esac; done <"$VM/guest.out"
  grep -q '^fails=' "$VM/guest.out" || log "FAIL the check block on the VM did not finish (see $LOG)"
}
PRELUDE='fails=0
check() { if (eval "$2") >>/tmp/gate-check.log 2>&1; then echo "PASS $1"; else echo "FAIL $1"; fails=$((fails+1)); fi; }
A=/var/lib/agentbox/current/bin/agentbox
booted() { [ "$(timeout 600 systemctl is-system-running --wait)" = running ] || systemctl --failed --no-pager; }
# reports WANT: sockets check fails and prints the line WANT
reports() { ! $A sockets check >/tmp/sc.out 2>&1 && grep -qxF "$1" /tmp/sc.out; r=$?; cat /tmp/sc.out; return $r; }
LIVE="/run/agentbox-rootd/rootd-admin.sock /run/agentbox-rootd/audit-seal.sock /run/agentbox-rootd/resolve-git.sock /run/agentbox-rootd-approve/approve.sock /run/agentbox-audit/rootd.sock /run/agentbox-audit/git.sock /run/ntfy/ntfy.sock"
# live: wait up to 60 s for each LIVE socket, and leave in missing those that never came. ntfy makes its own, some time after systemd reports ntfy started and the box running (#802)
live() { for i in $(seq 300); do missing=; for s in $LIVE; do [ -S $s ] || missing="$missing $s"; done; [ -n "$missing" ] || return 0; sleep 0.2; done; }
'
# the checks that hold after install and after every boot
MATCH='booted
live
check "agentbox sockets check: the box matches the inventory" "$A sockets check"
check "the installed tmpfiles.d is the generated one" "cmp /usr/lib/tmpfiles.d/agentbox.conf /var/lib/agentbox/current/tmpfiles.d/agentbox.conf && grep -qx \"# Generated from internal/sockets: go test ./internal/sockets -update\" /usr/lib/tmpfiles.d/agentbox.conf"
for d in /run/agentbox /run/agentbox-rootd-approve /run/agentbox-llm /run/agentbox-llm-decide /run/agentbox-apps /run/agentbox-gate/t /run/agentbox-proxy/t /run/agentbox-keys/t /run/agentbox-git/t /run/agentbox-witness/t; do
  check "tmpfiles made $d" "[ -d $d ]"; done
check "the live sockets are there and were checked: rootd, auditd, ntfy${missing:+, missing$missing}" "[ -z \"\$missing\" ]"
check "#353 approve.sock: root:agentbox-approve 0660 in a 0750 dir, from agentbox-rootd-approve.socket, and rootd holds its listening socket" "[ \"\$(stat -c %U:%G:%a /run/agentbox-rootd-approve/approve.sock /run/agentbox-rootd-approve)\" = \"root:agentbox-approve:660
root:agentbox-approve:750\" ] && systemctl is-active -q agentbox-rootd-approve.socket && ss -Hxlp | grep -F \" /run/agentbox-rootd-approve/approve.sock \" | grep -q \"pid=\$(systemctl show -P MainPID agentbox-rootd.service),\""
check "#344 the ntfy front: PID 1 alone listens on port 43200, on 127.0.0.1, from agentbox-ntfy-front.socket" "ss -Hltnp sport = :43200; [ \"\$(ss -Hltnp sport = :43200 | wc -l)\" = 1 ] && ss -Hltnp sport = :43200 | grep \" 127.0.0.1:43200 \" | grep -q pid=1, && systemctl is-active -q agentbox-ntfy-front.socket"
check "#344   ... its socket Requires= and comes After= agentbox-firewall.service" "systemctl show -P Requires agentbox-ntfy-front.socket | grep -qw agentbox-firewall.service && systemctl show -P After agentbox-ntfy-front.socket | grep -qw agentbox-firewall.service"
check "#344   ... its service: a dynamic user in agentbox-notify, no network of its own, AF_UNIX sockets only" "[ \"\$(systemctl show -P DynamicUser agentbox-ntfy-front.service)\" = yes ] && [ \"\$(systemctl show -P PrivateNetwork agentbox-ntfy-front.service)\" = yes ] && [ \"\$(systemctl show -P SupplementaryGroups agentbox-ntfy-front.service)\" = agentbox-notify ] && [ \"\$(systemctl show -P RestrictAddressFamilies agentbox-ntfy-front.service)\" = AF_UNIX ]"
check "#354 approvald: PID 1 alone listens on port 43100, on 127.0.0.1, from agentbox-approvald.socket" "ss -Hltnp sport = :43100; [ \"\$(ss -Hltnp sport = :43100 | wc -l)\" = 1 ] && ss -Hltnp sport = :43100 | grep \" 127.0.0.1:43100 \" | grep -q pid=1, && systemctl is-active -q agentbox-approvald.socket"
check "#354   ... its socket Requires= and comes After= agentbox-firewall.service" "systemctl show -P Requires agentbox-approvald.socket | grep -qw agentbox-firewall.service && systemctl show -P After agentbox-approvald.socket | grep -qw agentbox-firewall.service"
check "#354   ... its service: agentbox-approve, no network of its own, AF_UNIX sockets only, 256M and 64 tasks at most" "[ \"\$(systemctl show -P User agentbox-approvald.service)\" = agentbox-approve ] && [ \"\$(systemctl show -P PrivateNetwork agentbox-approvald.service)\" = yes ] && [ \"\$(systemctl show -P RestrictAddressFamilies agentbox-approvald.service)\" = AF_UNIX ] && [ \"\$(systemctl show -P ProtectSystem agentbox-approvald.service)\" = strict ] && [ \"\$(systemctl show -P MemoryMax agentbox-approvald.service)\" = 268435456 ] && [ \"\$(systemctl show -P TasksMax agentbox-approvald.service)\" = 64 ]"
'

for s; do case $s in
install)
  hack/gate.sh none "$BOOT" >>"$LOG" 2>&1 || die "hack/gate.sh none failed; see $VM/gate-$G.txt"
  log "PASS install: hack/gate.sh none (install, release pipeline, firstboot, reconcile, no failed units)" ;;
check)
  up
  { printf '%s\n' "$PRELUDE" "$MATCH"; cat <<'EOF'; } | guest
S=/run/agentbox-audit/rootd.sock
chmod 0666 $S
check "a socket with mode 0666 is reported" 'reports "$S: mode 0666, want 0660"'
chmod 0660 $S
chown nobody $S
check "a socket owned by nobody is reported" 'reports "$S: owner nobody:root, want agentbox-audit:root"'
chown agentbox-audit $S
chgrp agentbox /run/agentbox-rootd/resolve-git.sock
check "a socket with the wrong group is reported" 'reports "/run/agentbox-rootd/resolve-git.sock: owner root:agentbox, want root:agentbox-git"'
chgrp agentbox-git /run/agentbox-rootd/resolve-git.sock
chmod 0755 /run/agentbox-witness/t
check "a runtime dir with mode 0755 is reported" 'reports "/run/agentbox-witness/t: mode 0755, want 0711"'
check "  ... and systemd-tmpfiles --create puts it back" 'systemd-tmpfiles --create /usr/lib/tmpfiles.d/agentbox.conf && [ "$(stat -c %a /run/agentbox-witness/t)" = 711 ]'
touch /run/agentbox-rootd/stray
check "a file the inventory doesn't name is reported" 'reports "/run/agentbox-rootd/stray: not in the inventory"'
rm /run/agentbox-rootd/stray
# a per-task broker dir as rootd makes it (§2.1): agentbox-proxy:ag-<agent> 2750
groupadd -r ag-gatetest
T=/run/agentbox-proxy/t/T1; mkdir $T && chown agentbox-proxy:ag-gatetest $T && chmod 2750 $T
check "a per-task dir agentbox-proxy:ag-<agent> 2750 matches the template" '$A sockets check'
chmod g-s $T # GNU chmod keeps a dir's setgid bit for a numeric mode
check "  ... without setgid it is reported" 'reports "$T: mode 0750, want 2750"'
chmod 2750 $T; chown root $T
check "  ... owned by root it is reported" 'reports "$T: owner root:ag-gatetest, want agentbox-proxy:ag-<agent>"'
rmdir $T; groupdel ag-gatetest
# #344: the ntfy front's port has one listener: PID 1's, on 127.0.0.1. listen.py binds one more, as root or nobody.
cat > /tmp/listen.py <<'P'
import socket, sys, time
s = socket.socket(socket.AF_INET6 if ":" in sys.argv[1] else socket.AF_INET)
s.bind((sys.argv[1], int(sys.argv[2])))
s.listen(1)
time.sleep(600)
P
listen() { python3 /tmp/listen.py "$@" & L=$!; for i in $(seq 50); do ss -Hltn "sport = :$2" | grep -qF "$1" && return; sleep 0.1; done; }
listen ::1 43200
check "#344 a second listener on port 43200, at [::1], is reported" 'reports "[::1]:43200: another listener on port 43200, owned by root"'
kill $L; wait $L 2>/dev/null
systemctl stop agentbox-ntfy-front.socket agentbox-ntfy-front.service
check "#344 the front's socket stopped: its missing listener is reported" 'reports "127.0.0.1:43200: no listener (made by agentbox-ntfy-front.socket)"'
setpriv --reuid=nobody --regid=nogroup --clear-groups python3 /tmp/listen.py 127.0.0.1 43200 & L=$!
for i in $(seq 50); do ss -Hltn "sport = :43200" | grep -q . && break; sleep 0.1; done
check "#344 nobody listening on 127.0.0.1:43200 in its place is reported" 'reports "127.0.0.1:43200: listener owned by nobody, want root"'
kill $L; wait $L 2>/dev/null
systemctl start agentbox-ntfy-front.socket
# #354: a request starts approvald on PID 1's listener, which it takes from systemd; root alone may connect (§6.1)
check "#354 a request to 127.0.0.1:43100 starts approvald, which serves the page with its CSP" 'curl -s -m 10 -D /tmp/ad.h -o /tmp/ad.html http://127.0.0.1:43100/ &&
  head -n 1 /tmp/ad.h | grep -q " 200 " && grep -qi "^content-security-policy: default-src .none.; script-src .sha256-" /tmp/ad.h && grep -q "<title>agentbox approval</title>" /tmp/ad.html &&
  systemctl is-active -q agentbox-approvald.service'
check "#354   ... as agentbox-approve, holding the inherited 43100 listener, with only lo in its network namespace" 'p=$(systemctl show -P MainPID agentbox-approvald.service) &&
  [ "$(stat -c %U /proc/$p)" = agentbox-approve ] && ss -Hltnp "sport = :43100" | grep -q "pid=$p," && [ "$(nsenter -t $p -n ip -o link | awk "{print \$2}")" = "lo:" ]'
check "every change undone: the box matches again" '$A sockets check'
check "no failed units" '[ -z "$(systemctl --failed --no-legend --plain)" ]'
echo "fails=$fails"
EOF
  reboot_vm
  { printf '%s\n' "$PRELUDE" "$MATCH"; echo 'echo "fails=$fails"'; } | sed 's/check "/check "after reboot: /' | guest
  ;;
*) die "unknown scenario $s (install or check)" ;;
esac; done
echo 'systemctl poweroff' | root >/dev/null 2>&1 || :
while running; do sleep 2; done # a gate run next on this disk must not find the box still shutting down
grep -q '^[0-9:]* FAIL' "$OUT" && { echo "sockets gate: FAIL; see $OUT"; exit 1; }
grep -q 'ABORT' "$OUT" && exit 1
echo "sockets gate: all checks passed"
