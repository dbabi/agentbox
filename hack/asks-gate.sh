#!/bin/sh
# Ask budget and quote gate (PLAN.md row 9-10; ARCHITECTURE.md §4.2, §5.2, §5.3, §5.4, §5.6, §9; issues #349, #356) on
# the local QEMU VM, none mode, through the real rootd, agentboxd and auditd.
#   hack/asks-gate.sh [install|release|budget|quote ...]   default: install budget quote
# install  hack/gate.sh none: the unattended install and the release pipeline.
# release  installs this checkout as a new release on the running VM with its own install.sh, for iterating on a box
#          that install made.
# budget   tasks that rootd starts with no launch (AGENTBOX_TEST_NO_LAUNCH), each op sent on the task's gate socket as
#          the agent's uid, daemon starts from a fake agentboxd (a line client on rootd.sock as uid agentbox), children
#          that a task sends to another agent (bus.task.send), and remotes written into rootd.db (asks need no GitHub).
#          ntfy is stopped, so every alert waits in rootd.db's outbox, where "no ntfy" counts. Box half:
#          hack/asks-gate/checks.sh. Covers:
#          PLAN-G9: with --asks 4, the 4th open ask is ASK_CAP{task_open} listing the 3 open ids, with no row, no
#          alert and a DENY record. ask.status: the task's budget view, rootd's taint view ({false, false} when clean)
#          and its open ids; a row's view; another task's id and a missing one are one NOT_FOUND_OR_NOT_OWNED, 200 ms
#          or more after the request; a wait returns once a human denies the row; a second wait releases the first;
#          one task's calls start 1 s apart; no INTENT, RESULT or DENY record names ask.status. A resubmission is the
#          open ask; a denied key is ASK_DENIED, and a new body for the same PR asks again, which pending.get flags
#          related; backdated, an ask is expired ASK_EXPIRED at once in ask.status, and the 30 s timer moves it;
#          budget set --task refuses a budget below what the task used and raises it, and the task asks again.
#          auditd down: ask.status still answers,
#          {tainted: true, workspaceBound: false}. D-G9: with ask.daemon_per_day=5, the 6th daemon ask is BUSY, with
#          no row, no alert and a DENY record naming the pool; an admin task, its child and a parent-origin child of
#          a daemon task still ask; with the pool's asks backdated past 24 h, a new daemon task asks. The clauses:
#          ASK_CAP{task_budget}, ASK_CAP{agent_24h} and ASK_CAP{agent_ops_24h} with resetsAt, each with no row and a
#          DENY record naming its cap; a budgets.toml that doesn't parse refuses task new and every new ask (BUSY,
#          its record naming the file). Then the audit chain verifies and no unit failed.
# quote    ask.quote (#356) on the same kind of box, with five more agents, each op on the task's gate socket. D-G4:
#          another agent's remote and a missing one quote one NOT_FOUND_OR_NOT_OWNED item, exact, in byte-identical
#          replies, as their submits are; gh.pr.comment quotes ask_cli signed as its NEEDS_SIGNATURE asks; a quote makes
#          no pending row and no alert; a QUOTE record for each charged quote, its args with their audit classes (the
#          body hashed); a second quote of a task in flight is BUSY; the gate's own refusal is held too; auditd down,
#          AUDIT_UNAVAILABLE, charging nothing; every quote reply leaves 2 s or more after its request. A custom ask
#          policy (repo.create) and the plain floor (gh.issue.comment) quote ask_cli signed byte-identically. D-G2, for
#          every quotable op: the control and bidi runes in each string arg leave the reply byte-identical; in an arg
#          with a kind (#736) each refuses the quote with the same INVALID_ARGS at that arg, holding none. D-G5: the
#          33rd item in a task is CAP_REACHED{quote_items_task}; a parent and 5 budget-0 children reach 64 and the 65th
#          is CAP_REACHED{quote_items_trace}; 8 items with 1 deny raise nothing; 6 with 4 deny raise quote_recon{task};
#          5 children quoting 5 items each raise one quote_recon{trace}, and a later P in a trace shows its totals; 16
#          deny items raise quote_enum{trace}; 128 items in 24 h raise quote_recon{agent}; no reply names any of them.
#          Then the audit chain verifies and no unit failed.
# PASS/FAIL lines go to .vm/asks-gate.txt, command output to .vm/asks-gate.log; exit 1 on any FAIL.
# AGENTBOX_VM_ID and AGENTBOX_ISO_DIR pass through to vm.sh and gate.sh. Test VMs only (password "x").
set -eu
ROOT=$(cd "$(dirname "$0")/.." && pwd)
cd "$ROOT"
VM="$ROOT/.vm"
[ $# -gt 0 ] || set -- install budget quote
OUT="$VM/asks-gate.txt" LOG="$VM/asks-gate.log"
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
  { printf 'mkdir -p /run/ag && cat > /run/ag/checks.sh <<"AGEOF"\n'; cat hack/asks-gate/checks.sh; printf 'AGEOF\nsh /run/ag/checks.sh %s\n' "$1"; } |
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
budget|quote)
  up
  CHECKED=1
  guest "$s"
  echo 'journalctl -b -u agentbox-rootd -u agentboxd -o short-precise --no-pager | tail -400; cat /run/ag/check.log' | root > "$VM/asks-gate-$s-journal.txt" 2>&1 || : ;;
*) die "unknown stage $s (install, release, budget, quote)" ;;
esac; done
[ -n "${CHECKED:-}" ] || exit 0
echo 'systemctl poweroff' | root >/dev/null 2>&1 || :
while running; do sleep 2; done # a gate run next on this disk must not find the box still shutting down
! grep -q '^[0-9:]* FAIL' "$OUT" || die "asks gate failed; see $OUT and $LOG"
log "asks gate: all checks passed"
