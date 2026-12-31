#!/bin/sh
# endloop-gate.sh: does an agent's removal end its open session each time? (diag, never merged)
set -eu
ROOT=$(cd "$(dirname "$0")/.." && pwd)
cd "$ROOT"
VM="$ROOT/.vm"
[ $# -gt 0 ] || set -- install loop
OUT="$VM/endloop-gate.txt" LOG="$VM/endloop-gate.log"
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
# shellcheck source=hack/clis.sh
. hack/clis.sh

for s; do case $s in
install)
  hack/gate.sh none >>"$LOG" 2>&1 || die "hack/gate.sh none failed; see $VM/gate-none.txt"
  log "PASS install: hack/gate.sh none (install, release pipeline, firstboot, no failed units)" ;;
loop)
  up
  guest <<'EOF'
fails=0
B=/var/lib/agentbox/current/bin/agentbox
BW=/var/lib/agentbox/data/workspaces/big
mkdir -p /run/systemd/system/systemd-logind.service.d
printf '[Service]\nEnvironment=SYSTEMD_LOG_LEVEL=debug\n' > /run/systemd/system/systemd-logind.service.d/50-debug.conf
systemctl daemon-reload; systemctl restart systemd-logind.service; sleep 2
started() { t0=$(date +%s) i=0
  until journalctl -u agentbox-rootd -o cat --since "@$t0" | grep -q "agent\.attach [a-z]*: session ses_[0-9A-Z]* on "; do
    i=$((i+1)); [ $i -lt 300 ] && { [ $i -lt 10 ] || pgrep -f "bin/agentbox attach --agent" >/dev/null; } || return 0; sleep 0.5; done; sleep 3; }
typed() { started; cat "$1"; }
printf 'touch /workspace/.gate-open\n' > /tmp/g-in
look() { # what still runs, some seconds after the removal began
  sleep "$1"; [ -e /tmp/g-busy ] || return 0
  echo "== $1 s after the removal of round $n began"
  systemd-cgls --no-pager -l -u agentbox-rootd.service
  systemctl list-units --all --no-legend --plain 'run-*' 'user@*' 'user-runtime-dir@*'
  systemctl list-jobs --no-pager
  loginctl list-users --no-legend; loginctl list-sessions --no-legend
  for u in $(systemctl list-units --all --no-legend --plain 'run-*.service' | awk '{print $1}'); do
    systemctl show -P ExecStart $u | cut -c1-200; for p in $(cat /sys/fs/cgroup$(systemctl show -P ControlGroup $u)/cgroup.procs 2>/dev/null); do
      ps -o pid,ppid,uid,stat,etimes,wchan:20,args -p $p --no-headers; done; done
}
end=$(( $(date +%s) + ${LOOP:-1500} )) n=0 slow=0 bad=0 over=0 max=0
while [ $(date +%s) -lt $end ]; do
  n=$((n+1))
  $B agent add --name big >/tmp/g0 2>&1 || { echo "round $n: agent add: $(tail -c 300 /tmp/g0)"; sleep 5; continue; }
  rm -f $BW/.gate-open
  ( { { typed /tmp/g-in; sleep 200; } | { $B attach --agent big --cli bash; echo "attach-exit=$?"; }; } >/tmp/g1 2>&1 & )
  i=0; until [ -e $BW/.gate-open ] || [ $i -ge 300 ]; do i=$((i+1)); sleep 0.2; done
  [ -e $BW/.gate-open ] || { echo "round $n: no session: $(tail -c 300 /tmp/g1)"; $B agent remove --name big; continue; }
  : > /tmp/g-busy; since=$(date +%s.%N)
  { look 3; look 5; look 12; look 50; } >/tmp/g-look 2>&1 & lp=$!
  s=$(date +%s%N); $B agent remove --name big >/tmp/g2 2>&1; r=$?
  e=$(( ($(date +%s%N) - s) / 1000000 ))
  i=0; until grep -q "^attach-exit=" /tmp/g1 || [ $i -ge 1000 ]; do i=$((i+1)); sleep 0.2; done
  e2=$(( ($(date +%s%N) - s) / 1000000 )); rm -f /tmp/g-busy
  echo "round $n: removed with status $r after $e ms, the session's end after $e2 ms"
  [ $r = 0 ] || bad=$((bad+1)); [ $e -lt 4000 ] || over=$((over+1)); [ $e -lt $max ] || max=$e
  if [ $e -gt 4000 ] || [ $n = 1 ]; then slow=$((slow+1)); cat /tmp/g2; cat -v /tmp/g1; cat /tmp/g-look
    echo "== the journal"; journalctl -o short-precise --no-pager --since "@$since" | grep -vE 'agentbox-(auditd|decide|fetch|ntfy)|audit\[|kernel:' | cut -c1-330 | head -n 420; fi
  kill $lp 2>/dev/null; pkill -f 'sleep 200' || :
done
echo "PASS the loop ran: $n rounds, $slow printed; $bad removals failed, $over took over 4 s, the slowest $max ms"
[ $bad = 0 ] && [ $max -lt 20000 ] && echo "PASS each removal worked, in under 20 s" || { echo "FAIL a removal failed or took 20 s"; fails=1; }
echo "fails=$fails"
EOF
  ;;
esac; done
grep -q '^[^ ]* FAIL' "$OUT" && exit 1 || exit 0
