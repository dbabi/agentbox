#!/bin/sh
# Witness check gate (PLAN.md row 9-10; ARCHITECTURE.md §2.1, §4.2, §5.6 Witness, §9; PROPOSALS C-G6; issue #355) on
# the local QEMU VM, none mode, through the real rootd, agentboxd and auditd and real task containers.
#   hack/denials-gate.sh [install|release|honest|fake|records ...]   default: install honest fake records
# install  hack/gate.sh none: the unattended install and the release pipeline.
# release  installs this checkout as a new release on the running VM with its own install.sh, for iterating on a box
#          that install made.
# honest   30 honest clean tasks of agent dw, started with `agentbox task new` and run as sh scripts
#          (AGENTBOX_TEST_CLI=sh) that call the gate through agentbox gate call and agentbox mcp, as any tool in a
#          task can. Each gets every kind of denial: Cedar's (a forbid on gh.pr.create), the floor's (a ref outside the
#          namespace, twice, so the second reply carries the first one's id; an ask; another agent's remote; args that
#          fail the schema; a repo.create line of 64 KiB and 1 byte, past the gate's line cap, #615) and the gate's own
#          (an op no agent may call, a read that fails the schema, a fact for a project, which goes into quarantine,
#          #34, and a file.write of 600 KiB through agentbox mcp, past the 512 KiB the gate reads of a line, whose
#          witness line names no op, #676). 0 GATE_MISMATCH and no alert: every kept line is matched or unchecked, each
#          result's digest is its witness END, and task show counts the denials after the stop.
# fake     C-G6, with a stand-in (hack/denials-gate/standin, built for the guest) that takes over each task's gate
#          socket from agentboxd as uid agentbox and answers as a compromised agentboxd would: (a) a forged ASK_DENIED
#          for repo.push gives GATE_MISMATCH{forged} and exactly one alert; (b) an invented DENIED_POLICY{cedar.custom}
#          for repo.create, {unseen}; (c) a stripped result, result_altered; (d) text, a URL and an IP in an ask.status
#          result and a denial reach the task nowhere, through gate call and agentbox mcp, and the witness has malformed
#          lines; (e) the same against a tainted task: the records and no alert; (f) a forged Cedar Deny sent to rootd
#          makes no P, and the forged denials change no rootd outcome; (g) 1 MiB of junk lines before and after a forged
#          denial: forged, flooded or both, one alert each, and a rootd restart mid-task: incomplete and none; (h) an
#          op-less CAP_REACHED{body_bytes} for a 1 KiB repo.push, and an op-less UNKNOWN_OP for another: forged and one
#          alert each; (i) another task's live pending id, and this task's own run-row id, as NEEDS_SIGNATURE: forged
#          and one alert each. ntfy is stopped in honest and fake, so each alert waits in rootd.db's outbox to be counted.
# records  the sink refuses WITNESS, GATE_MISMATCH and the floor's DENY and DENY_FLOOD from agentboxd's socket; with
#          auditd stopped mid-task, the task's stop checks its witness and ntfy gets the alert, and its records arrive
#          once auditd is back; task show --json matches rootd.db.
# PASS/FAIL lines go to .vm/denials-gate.txt, command output to .vm/denials-gate.log; exit 1 on any FAIL.
# AGENTBOX_VM_ID and AGENTBOX_ISO_DIR pass through to vm.sh and gate.sh. Test VMs only (password "x").
set -eu
ROOT=$(cd "$(dirname "$0")/.." && pwd)
cd "$ROOT"
VM="$ROOT/.vm"
[ $# -gt 0 ] || set -- install honest fake records
OUT="$VM/denials-gate.txt" LOG="$VM/denials-gate.log"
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
  { printf 'mkdir -p /run/ag && cat > /run/ag/checks.sh <<"AGEOF"\n'; cat hack/denials-gate/checks.sh; printf 'AGEOF\nsh /run/ag/checks.sh %s\n' "$1"; } |
    root >"$VM/guest.out" 2>>"$LOG" || :
  while IFS= read -r l; do case $l in PASS*|FAIL*) log "$l" ;; *) printf '%s\n' "$l" >>"$LOG" ;; esac; done <"$VM/guest.out"
  grep -q '^fails=' "$VM/guest.out" || log "FAIL the $1 block on the VM did not finish (see $LOG)"
}
# standin: the agentboxd stand-in, built for the guest, in the VM's /tmp/gate-denials
standin() {
  K=$(mktemp -d "$VM/standin.XXXXXX")
  GOOS=linux GOARCH="$(cat "$VM/arch" 2>/dev/null || echo arm64)" CGO_ENABLED=0 go build -o "$K/standin" ./hack/denials-gate/standin || die "build the stand-in"
  tar -C "$K" -cf - standin | hack/vm.sh ssh 'rm -rf /tmp/gate-denials && mkdir /tmp/gate-denials && tar -C /tmp/gate-denials -xf -'
  rm -r "$K"
}

for s; do case $s in
install)
  OWN_IMAGE=1 hack/gate.sh none >>"$LOG" 2>&1 || die "hack/gate.sh none failed; see $VM/gate-none.txt"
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
honest|fake|records)
  up
  [ "$s" = honest ] || standin
  CHECKED=1
  guest "$s"
  echo 'journalctl -b -u agentbox-rootd -u agentboxd -u agentbox-auditd -o short-precise --no-pager | tail -600; cat /run/ag/check.log' |
    root > "$VM/denials-gate-$s-journal.txt" 2>&1 || : ;;
*) die "unknown stage $s (install, release, honest, fake, records)" ;;
esac; done
[ -n "${CHECKED:-}" ] || exit 0
printf 'mkdir -p /run/ag && cat > /run/ag/checks.sh <<"AGEOF"\n%s\nAGEOF\nsh /run/ag/checks.sh cleanup >/dev/null 2>&1\nsystemctl poweroff\n' "$(cat hack/denials-gate/checks.sh)" |
  root >/dev/null 2>&1 || :
while running; do sleep 2; done # a gate run next on this disk must not find the box still shutting down
! grep -q '^[0-9:]* FAIL' "$OUT" || die "denials gate failed; see $OUT and $LOG"
log "denials gate: all checks passed"
