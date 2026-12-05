#!/bin/sh
# Pending ops gate (PLAN.md row 9-10; ARCHITECTURE.md §5.2, §5.3, §5.4; issue #350) on the local arm64 QEMU VM, none
# mode, through the real rootd, agentboxd, auditd and agentbox-git.
#   hack/pending-gate.sh [install|release|checks ...]   default: install checks
# install  hack/gate.sh none: the unattended install and the release pipeline.
# release  installs this checkout as a new release on the running VM with its own install.sh, for iterating on a box
#          that install made.
# checks   rootd starts tasks with no launch (AGENTBOX_TEST_NO_LAUNCH) and holds its runner before each claim while
#          /run/agentbox-claim-hold exists (AGENTBOX_TEST_CLAIM_HOLD); agentboxd runs tasks as sh. Approver #1 is the VM
#          key, and root adds two throwaway approver keys at once. Every approval is ssh-keygen -Y sign on the Mac over the
#          row's H, sent through pending approve's stdin. The ops approved are admins' approver add, a human-started P whose
#          effect runs in rootd, and a task's repo.merge on agent pa's local repo app, which the gate makes on the box
#          (hack/pending-gate/lib.sh, the box half). Covers:
#          PLAN-G1: two valid approvals of one P at once give one approved and one approval_stale, one nonce and one
#          effect; that signature sent again is approval_stale; P1's signature sent for P2 is bad_signature, and P2 stays
#          pending; a held P whose stored args root edits ends refused EFFECT_FAILED, with no INTENT and no effect.
#          PLAN-G2: a held approved merge, then main moves: released, it ends refused STALE:ref_moved with no INTENT,
#          and main keeps its tip; a merge onto that tip then runs.
#          PLAN-G7: an approved P, held, through the same and another approver, and an expired P through both, are
#          approval_stale, and neither row's state, reason, signer, approved_at, signature or used nonce changes.
#          PLAN-G8: approver remove after a held approval leaves it denied STALE:signer_revoked with no INTENT, and the
#          released runner claims nothing.
#          The drain: rootd stopped while its runner holds waits for it; released, the runner claims nothing, rootd
#          stops, and the row stays approved with no INTENT. Then the audit chain verifies and no unit failed.
# Not covered: passkey revoke after a held approval, PLAN-G8's other half, which comes with passkeys (#353, #25).
# PASS/FAIL lines go to .vm/pending-gate.txt, command output to .vm/pending-gate.log; exit 1 on any FAIL.
# AGENTBOX_VM_ID and AGENTBOX_ISO_DIR pass through to vm.sh and gate.sh. Test VMs only (password "x").
set -eu
ROOT=$(cd "$(dirname "$0")/.." && pwd)
cd "$ROOT"
VM="$ROOT/.vm"
[ $# -gt 0 ] || set -- install checks
OUT="$VM/pending-gate.txt" LOG="$VM/pending-gate.log"
A=/var/lib/agentbox/current/bin/agentbox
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
vm_off() { echo 'systemctl poweroff' | root >/dev/null 2>&1 || :; i=0
  while running; do i=$((i+1)); [ $i -lt 60 ] || kill "$(cat "$VM/qemu.pid")"; sleep 2; done; }
# box CMD: CMD as root on the VM, after the box half's helpers; its stdout
box() { { echo ". /run/pg/lib.sh"; echo "$1"; } | root 2>>"$LOG"; }
# vcheck NAME: stdin runs as root on the VM, after the helpers; PASS if it exits 0
vcheck() { if { echo ". /run/pg/lib.sh"; cat; } | root >>"$LOG" 2>&1; then log "PASS $1"; else log "FAIL $1"; fi; }
# hcheck NAME CMD...: CMD runs on the Mac; PASS if it exits 0
hcheck() { n=$1; shift; if "$@" >>"$LOG" 2>&1; then log "PASS $n"; else log "FAIL $n"; fi; }
# sign ID [KEY]: KEY's SSHSIG over row ID's H, the VM key's by default, into $K/ID.<key>.sig, as the laptop makes it
sign() { k=${2:-$VM/id_vm}; printf %s "$(box "h $1")" | ssh-keygen -q -Y sign -n agentbox-approve-v1 -f "$k" > "$K/$1.${k##*/}.sig"; }
# submit ID [KEY]: ID's signature by KEY through pending approve's stdin, as the admin; the reply line, or "" on no reply
submit() { k=${2:-$VM/id_vm}; hack/vm.sh ssh "$A pending approve --id $1" < "$K/$1.${k##*/}.sig" 2>>"$LOG" || :; }
# add NAME: an admin's approver add of NAME's throwaway key, a human-started P; its pending id
add() { hack/vm.sh ssh "$A approver add --name $1 --pub '$(cat "$K/$1.pub")'" 2>>"$LOG" | sed -n 's/.*"pending":"\(pnd_[0-9A-Z]*\)".*/\1/p'; }
approved() { echo "$1"; [ "$1" = '{"ok":true,"state":"approved"}' ]; }
stale() { for r; do echo "$r"; case $r in *'"reason":"approval_stale"'*) ;; *) return 1 ;; esac; done; }
# once R1 R2: one of the two replies approved, the other approval_stale
once() { if approved "$1"; then stale "$2"; else approved "$2" && stale "$1"; fi; }
refused_for() { echo "$1"; [ "$1" = '{"ok":false,"reason":"bad_signature"}' ] && [ "$(box "state $2")" = pending ]; }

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
checks)
  [ -f "$VM/id_vm.pub" ] || die "no $VM/id_vm.pub: run install first"
  K=$(mktemp -d /tmp/agentbox-pending.XXXXXX)
  trap 'rm -rf "${K:?}"' EXIT
  # throwaway keys, made here: approvers two and g8, and the keys each approver add binds
  for k in two g8 g1a g1c g1d g7a g7e g8x gd; do ssh-keygen -q -t ed25519 -N "" -C "pending-gate-$k" -f "$K/$k" < /dev/null; done
  up
  CHECKED=1
  { echo 'mkdir -p /run/pg && cat > /run/pg/lib.sh <<"PGEOF"'; cat hack/pending-gate/lib.sh; echo 'PGEOF'; } | root || die "copy the box half"
  vcheck "setup: rootd holds each claim while the hold file exists and launches no task; agent pa's repo app; root adds approvers two and g8" <<EOF
setup && [ "\$(tip refs/heads/main)" = "\$(cat \$G/m0)" ] && \$B approver list | grep -q '"name":"boxadmin"' &&
  \$B approver add --name two --pub '$(cat "$K/two.pub")' | grep -q '"ok":true' && \$B approver add --name g8 --pub '$(cat "$K/g8.pub")' | grep -q '"ok":true'
EOF
  ! grep -q '^[0-9:]* FAIL' "$OUT" || die "the box setup failed; see $OUT and $LOG"

  # --- PLAN-G1: race, replay and argument swap ---
  P1=$(add g1a)
  sign "$P1"; sign "$P1" "$K/two"
  submit "$P1" > "$K/r1" & a=$!
  submit "$P1" "$K/two" > "$K/r2" & b=$!
  wait $a || :; wait $b || :
  hcheck "PLAN-G1: two valid approvals of one P at once, by approver #1 and another: one approved, one approval_stale" once "$(cat "$K/r1")" "$(cat "$K/r2")"
  vcheck "  ... one nonce and one effect: the add ran once, with one INTENT" <<EOF
waits $P1 executed && row $P1 && row $P1 | grep -q ' nonces 1\$' && [ "\$(intents $P1)" = 1 ] && [ "\$(approvers g1a)" = 1 ]
EOF
  hcheck "PLAN-G1: that signature sent again is approval_stale" stale "$(submit "$P1")"
  P2=$(add g1c)
  cp "$K/$P1.id_vm.sig" "$K/$P2.id_vm.sig"
  hcheck "PLAN-G1: P1's signature sent for P2 is bad_signature, and P2 stays pending" refused_for "$(submit "$P2")" "$P2"
  P3=$(add g1d)
  box "touch \$HOLD"
  sign "$P3"
  hcheck "PLAN-G1: a P approved, its runner held before its claim" approved "$(submit "$P3")"
  vcheck "PLAN-G1: root edits the held P's stored args: released, it ends refused EFFECT_FAILED, with no INTENT and no effect" <<EOF
held $P3 && python3 - \$DB $P3 <<'PY' &&
import sqlite3, sys
d = sqlite3.connect(sys.argv[1], timeout=30)
n = d.execute("update pending set op=replace(op, '\"g1d\"', '\"g1z\"') where id=? and state='approved'", (sys.argv[2],)).rowcount
d.commit()
sys.exit(n != 1)
PY
rm -f \$HOLD && waits $P3 refused && row $P3 && row $P3 | grep -q '^refused EFFECT_FAILED ' && [ "\$(intents $P3)" = 0 ] &&
  [ "\$(approvers g1d)" = 0 ] && [ "\$(approvers g1z)" = 0 ]
EOF

  # --- PLAN-G2: a branch moved after approval ---
  T=$(box task)
  PM=$(box "merge $T \$(cat \$G/f1) \$(cat \$G/m0)")
  hcheck "PLAN-G2: task $T's repo.merge of agent/pa/f onto main waits for a signature" test -n "$PM"
  box "touch \$HOLD"
  sign "$PM"
  hcheck "PLAN-G2: approved, its runner held before its claim" approved "$(submit "$PM")"
  vcheck "PLAN-G2: main moves while the approved merge is held; released, it ends refused STALE:ref_moved with no INTENT, and main keeps its tip" <<EOF
held $PM && runuser -u agentbox-git -- env HOME=/nonexistent git -C \$REPO update-ref refs/heads/main "\$(cat \$G/m1)" "\$(cat \$G/m0)" &&
  rm -f \$HOLD && waits $PM refused && row $PM && row $PM | grep -q '^refused STALE:ref_moved ' && [ "\$(intents $PM)" = 0 ] &&
  [ "\$(tip refs/heads/main)" = "\$(cat \$G/m1)" ]
EOF
  PM2=$(box "merge $T \$(cat \$G/f1) \$(cat \$G/m1)")
  sign "$PM2"
  hcheck "PLAN-G2 control: a merge onto main's tip is approved" approved "$(submit "$PM2")"
  vcheck "  ... and runs: main is its merge of agent/pa/f, with one INTENT" <<EOF
waits $PM2 executed && [ "\$(intents $PM2)" = 1 ] && [ "\$(tip refs/heads/main^1)" = "\$(cat \$G/m1)" ] && [ "\$(tip refs/heads/main^2)" = "\$(cat \$G/f1)" ]
EOF

  # --- PLAN-G7: an expired or already-approved P ---
  P7=$(add g7a)
  box "touch \$HOLD"
  sign "$P7"; sign "$P7" "$K/two"
  hcheck "PLAN-G7: a P approved, its runner held before its claim" approved "$(submit "$P7")"
  box "held $P7 && row $P7 > \$G/g7a.row"
  hcheck "PLAN-G7: the approved P through the same approver and another: approval_stale both times" stale "$(submit "$P7")" "$(submit "$P7" "$K/two")"
  vcheck "  ... and nothing changed: its state, signer, approved_at, signature and used nonce" <<EOF
cat \$G/g7a.row && row $P7 && [ "\$(row $P7)" = "\$(cat \$G/g7a.row)" ] && row $P7 | grep -q '^approved - boxadmin:ssh .* nonces 1\$'
EOF
  P7E=$(add g7e)
  vcheck "PLAN-G7: a P past its 15 min ends expired ASK_EXPIRED on the 30 s timer" <<EOF
python3 - \$DB $P7E <<'PY' &&
import sqlite3, sys
d = sqlite3.connect(sys.argv[1], timeout=30)
n = d.execute("update pending set created_at=created_at-960000, expires_at=expires_at-960000 where id=? and state='pending'", (sys.argv[2],)).rowcount
d.commit()
sys.exit(n != 1)
PY
i=0; while [ "\$(state $P7E)" != expired ]; do i=\$((i+1)); [ \$i -lt 150 ] || exit 1; sleep 0.3; done && row $P7E > \$G/g7e.row && cat \$G/g7e.row &&
  grep -q '^expired ASK_EXPIRED - - - nonces 0\$' \$G/g7e.row
EOF
  sign "$P7E"; sign "$P7E" "$K/two"
  hcheck "PLAN-G7: the expired P through both approvers: approval_stale both times" stale "$(submit "$P7E")" "$(submit "$P7E" "$K/two")"
  vcheck "  ... and nothing changed" <<EOF
row $P7E && [ "\$(row $P7E)" = "\$(cat \$G/g7e.row)" ]
EOF
  vcheck "PLAN-G7: released, the approved P runs once" <<EOF
rm -f \$HOLD && waits $P7 executed && [ "\$(intents $P7)" = 1 ] && [ "\$(approvers g7a)" = 1 ]
EOF

  # --- PLAN-G8: a signer removed after approval ---
  P8=$(add g8x)
  box "touch \$HOLD"
  sign "$P8" "$K/g8"
  hcheck "PLAN-G8: a P approved by g8, its runner held before its claim" approved "$(submit "$P8" "$K/g8")"
  vcheck "PLAN-G8: approver remove --name g8 after the held approval leaves it denied STALE:signer_revoked" <<EOF
held $P8 && r=\$(runuser -u boxadmin -- \$B approver remove --name g8) && echo "\$r" && echo "\$r" | grep -q '"denied":1' &&
  row $P8 && row $P8 | grep -q '^denied STALE:signer_revoked '
EOF
  vcheck "PLAN-G8: released, the runner claims nothing: no INTENT, no effect" <<EOF
rm -f \$HOLD && logged "pending $P8: the op is denied, so nothing claims it" && [ "\$(state $P8)" = denied ] && [ "\$(intents $P8)" = 0 ] &&
  [ "\$(approvers g8x)" = 0 ]
EOF

  # --- the drain: rootd stops while its runner holds ---
  PD=$(add gd)
  box "touch \$HOLD"
  sign "$PD"
  hcheck "the drain: a P approved, its runner held before its claim" approved "$(submit "$PD")"
  vcheck "the drain: rootd, stopped while its runner holds, waits for the runner" <<EOF
held $PD && date +%s > \$G/stop.t && systemctl stop --no-block agentbox-rootd.service && logged "stop: new requests get stopping" && sleep 3 &&
  [ "\$(systemctl show -P ActiveState agentbox-rootd.service)" = deactivating ]
EOF
  vcheck "  ... released, the runner claims nothing, rootd stops, and the row stays approved with no INTENT" <<EOF
rm -f \$HOLD && i=0
until journalctl -u agentbox-rootd.service --since @"\$(cat \$G/stop.t)" -o cat --no-pager | grep -q 'Deactivated successfully'; do
  i=\$((i+1)); [ \$i -lt 150 ] || exit 1; sleep 0.4
done
logged "pending $PD: rootd is stopping, so nothing claims it" && systemctl start agentbox-rootd.service && [ "\$(state $PD)" = approved ] &&
  [ "\$(intents $PD)" = 0 ] && [ "\$(approvers gd)" = 0 ]
EOF
  vcheck "the audit chain verifies" <<'EOF'
$B audit verify
EOF
  vcheck "no failed units" <<'EOF'
sleep 2; [ -z "$(systemctl --failed --no-legend --plain)" ]
EOF
  echo 'journalctl -b -u agentbox-rootd -u agentboxd -o short-precise --no-pager | tail -600' | root > "$VM/pending-gate-journal.txt" 2>&1 || :
  vm_off ;;
*) die "unknown stage $s (install, release, checks)" ;;
esac; done
[ -n "${CHECKED:-}" ] || exit 0
! grep -q '^[0-9:]* FAIL' "$OUT" || die "pending gate failed; see $OUT and $LOG"
log "pending gate: all checks passed"
