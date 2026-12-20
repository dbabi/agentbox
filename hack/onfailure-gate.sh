#!/bin/sh
# Failure triage gate (PLAN.md row 11-12; ARCHITECTURE.md §4.2, §5.4, §7, Appendix E; issue #755) on the local arm64
# QEMU VM, none mode, through the real health check, rootd, agentboxd and auditd.
#   hack/onfailure-gate.sh [install|release|triage ...]   default: install triage
# install  hack/gate.sh none: the unattended install and the release pipeline.
# release  installs this checkout as a new release on the running VM with its own install.sh, for iterating on a box
#          that install made.
# triage   tasks that rootd starts with no launch (AGENTBOX_TEST_NO_LAUNCH), ntfy stopped so each alert waits in
#          rootd.db's outbox, one agent tr with a remote written into rootd.db, ask.daemon_per_day 1. Each kill is a
#          SIGKILL of the unit's main process, which systemd restarts, then one health run. Box half:
#          hack/onfailure-gate/checks.sh. Covers: issues-92, with no triage agent named, killing agentbox-proxy.service
#          gives one ALERT unit_failed with result restart, one ntfy alert and no task; units.json is root 0600 with the
#          unit's restart count. llm-decide-53: after onfailure set (status shows it, the CLI warns of the workspace
#          taint, INTENT and RESULT), the next kill starts one daemon task of tr whose prompt, as task.fetch serves it,
#          is exactly the fixed text and the struct's JCS. code-81, llm-decide-52, llm-decide-54: the task has origin
#          daemon, asks_budget 1, a TAINT record written before rootd's launch step, and a second kill while it runs
#          starts no task and sends no alert in the hour. llm-decide-55: its second ask is ASK_CAP{task_budget}; past
#          ask.daemon_per_day a new triage task's first ask is BUSY. onfailure set --off: a kill is only an ALERT. With
#          rootd and its sockets stopped, a kill of agentbox-auditd.service and a health run leave units.json byte for
#          byte as it was; with rootd back, the next run sends it and moves units.json on. Then the audit chain
#          verifies and no unit failed.
# PASS/FAIL lines go to .vm/onfailure-gate.txt, command output to .vm/onfailure-gate.log; exit 1 on any FAIL.
# AGENTBOX_VM_ID and AGENTBOX_ISO_DIR pass through to vm.sh and gate.sh. Test VMs only (password "x").
set -eu
ROOT=$(cd "$(dirname "$0")/.." && pwd)
cd "$ROOT"
VM="$ROOT/.vm"
[ $# -gt 0 ] || set -- install triage
OUT="$VM/onfailure-gate.txt" LOG="$VM/onfailure-gate.log"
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
# guest PHASE: run checks.sh PHASE on the box as root
guest() {
  { printf 'mkdir -p /run/ag && cat > /run/ag/checks.sh <<"AGEOF"\n'; cat hack/onfailure-gate/checks.sh; printf 'AGEOF\nsh /run/ag/checks.sh %s\n' "$1"; } |
    root >"$VM/guest.out" 2>>"$LOG" || :
  while IFS= read -r l; do case $l in PASS*|FAIL*) log "$l" ;; *) printf '%s\n' "$l" >>"$LOG" ;; esac; done <"$VM/guest.out"
  grep -q '^fails=' "$VM/guest.out" || log "FAIL the $1 block on the VM did not finish (see $LOG)"
}

for s; do case $s in
install)
  hack/gate.sh none >>"$LOG" 2>&1 || die "hack/gate.sh none failed; see $VM/gate-none.txt"
  log "PASS install: hack/gate.sh none (install, release pipeline, firstboot, no failed units)" ;;
release)
  up
  V=0.0.2-dev$(date +%s)
  R=$(mktemp -d "$VM/rel.XXXXXX")
  make -s release VERSION="$V" MINISIGN_KEY="$VM/keys/minisign.key" DIST="$R" >/dev/null
  hack/vm.sh ssh 'rm -rf /tmp/rel && mkdir /tmp/rel && tar -xz -C /tmp/rel' < "$R/agentbox-$V.tgz"
  rm -rf "$R"
  echo "sh /tmp/rel/install.sh --from-firstboot && systemctl restart agentbox-rootd.service agentboxd.service" |
    root >>"$LOG" 2>&1 || die "install.sh $V failed; see $LOG"
  log "installed release $V" ;;
triage)
  up
  CHECKED=1
  guest "$s"
  echo 'journalctl -b -u agentbox-rootd -u agentboxd -u agentbox-health -o short-precise --no-pager | tail -600; cat /run/ag/check.log' |
    root > "$VM/onfailure-gate-$s-journal.txt" 2>&1 || : ;;
*) die "unknown stage $s (install, release, triage)" ;;
esac; done
[ -n "${CHECKED:-}" ] || exit 0
echo 'systemctl poweroff' | root >/dev/null 2>&1 || :
while running; do sleep 2; done # a gate run next on this disk must not find the box still shutting down
! grep -q '^[0-9:]* FAIL' "$OUT" || die "onfailure gate failed; see $OUT and $LOG"
log "onfailure gate: all checks passed"
