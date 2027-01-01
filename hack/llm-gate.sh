#!/bin/sh
# Local LLM gate (PLAN.md row 11-12; ARCHITECTURE.md §2, §2.1, §6.3, §10; issue #287) on the local QEMU VM, none
# mode, through the real llama-server 8681, the pinned model, keys, rootd and auditd.
#   hack/llm-gate.sh [install|release|checks ...]   default: install checks
# install  hack/gate.sh none: the unattended install and the release pipeline, which installs llama.cpp-tools.
# release  installs this checkout as a new release on the running VM with its own install.sh, for iterating on a box
#          that install made.
# checks   the box half, hack/llm-gate/checks.sh, with sh tasks of two agents (AGENTBOX_TEST_CLI=sh). With no model at
#          install: llama.cpp-tools 8681 and no GPU backend, llama-server.service masked, both proxy sockets and
#          decide's instance skipped for the missing model, no socket, a task's /local request 403
#          KEYS_REQUEST_REJECTED{endpoint}, agentbox status's model missing. The fetch with the model host blocked
#          (an nft reject of agentbox-model's 443) ends inactive, never failed. From inside the fetch unit (a probe in
#          its sandbox), rootd-admin.sock and /run/systemd/private refuse it, so do 127.0.0.1:43100 and 10.0.2.2, and it
#          sees only its stage dir and binary of agentbox's state. A staged file of the pinned size with other bytes is
#          refused by the root step. Then the real fetch over the internet, and with no reboot both routes work: a
#          clean task's /local request through keys, and agentbox's on decide's socket. The flags and sandbox of both
#          instances, three network namespaces, the socket owners and peers, no state readable. PLAN-13: /slots,
#          /props, /lora-adapters, /tokenize and /apply-template get 403 from keys and never reach the instance.
#          PLAN-12: a tainted call, a keys restart, then a clean call gets a recycled instance, also when the old
#          instance's stop hangs (a drop-in has it ignore its stop signal). ARCH15-6: with auditd stopped, a local
#          request gets AUDIT_UNAVAILABLE and the instance sees nothing. The audit chain verifies.
# PASS/FAIL lines go to .vm/llm-gate.txt, command output to .vm/llm-gate.log; exit 1 on any FAIL. The VM needs the
# internet: the fetch reaches the pinned URL.
# AGENTBOX_VM_ID and AGENTBOX_ISO_DIR pass through to vm.sh and gate.sh. Test VMs only (password "x").
set -eu
ROOT=$(cd "$(dirname "$0")/.." && pwd)
cd "$ROOT"
VM="$ROOT/.vm"
[ $# -gt 0 ] || set -- install checks
OUT="$VM/llm-gate.txt" LOG="$VM/llm-gate.log"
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
  { printf 'mkdir -p /run/lg && cat > /run/lg/checks.sh <<"LGEOF"\n'; cat hack/llm-gate/checks.sh; printf 'LGEOF\nsh /run/lg/checks.sh %s\n' "$1"; } |
    root >"$VM/guest.out" 2>>"$LOG" || :
  while IFS= read -r l; do case $l in PASS*|FAIL*) log "$l" ;; *) printf '%s\n' "$l" >>"$LOG" ;; esac; done <"$VM/guest.out"
  grep -q '^fails=' "$VM/guest.out" || log "FAIL the $1 block on the VM did not finish (see $LOG)"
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
  echo "sh /tmp/rel/install.sh --from-firstboot && systemctl restart agentbox-rootd.service agentboxd.service agentbox-keys.service" |
    root >>"$LOG" 2>&1 || die "install.sh $V failed; see $LOG"
  log "installed release $V" ;;
checks)
  up
  CHECKED=1
  guest "$s"
  echo 'journalctl -b -u agentbox-rootd -u agentbox-keys -u agentbox-model-fetch -u "agentbox-llm*" -o short-precise --no-pager | tail -800; cat /run/lg/check.log' |
    root > "$VM/llm-gate-$s-journal.txt" 2>&1 || : ;;
*) die "unknown stage $s (install, release, checks)" ;;
esac; done
[ -n "${CHECKED:-}" ] || exit 0
echo 'systemctl poweroff' | root >/dev/null 2>&1 || :
while running; do sleep 2; done # a gate run next on this disk must not find the box still shutting down
! grep -q '^[0-9:]* FAIL' "$OUT" || die "llm gate failed; see $OUT and $LOG"
log "llm gate: all checks passed"
