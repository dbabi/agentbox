#!/bin/sh
# Pending ops gate (PLAN.md row 9-10; ARCHITECTURE.md §5.2, §5.3, §5.4; issues #350 and #351) on the local QEMU
# VM, none mode, through the real rootd, agentboxd, auditd and agentbox-git.
#   hack/pending-gate.sh [install|release|checks|recover ...]   default: install checks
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
#          stops, and the row stays approved with no INTENT; started again, its sweep runs it once (#351). Then the audit
#          chain verifies and no unit failed.
# recover  #351, on a boot that forwards the git gate's stub GitHub (hack/git-gate/stub on 127.0.0.1:7900+ID, the box set
#          up by hack/git-gate/checks.sh setup: agents gg, gt, go and gr and their remotes), with ntfy stopped so every
#          alert waits in rootd.db's outbox, and cn.gate.test on the proxy list, which gate-dns answers and a NAT rule
#          sends to the stub, so a task's CONNECT gets its tunnel and taints the task. Covers:
#          PLAN-G10: T1 and T2 of agent gg; T2's push approved and held; T1 opens a CONNECT and writes a file in the
#          workspace they share; another push by T2 asks tainted; released, the held push is refused
#          STALE:taint_moved with no INTENT and no push, its next a free re-pend binding the workspace at its new epoch,
#          and T2's asks_used doesn't move.
#          §15 row 9-10: a tainted task's held approval survives 20 CONNECTs: released, it runs, with no NACK.
#          A custom forbid on tainted repo.push: a held push whose epoch moves ends refused with next empty and no row.
#          The crash points (AGENTBOX_TEST_CRASH), each a SIGKILL of rootd and systemd's restart: pending.approved runs
#          once; pending.claimed ends refused BUSY; a merge at pending.intent ends indeterminate with one alert, then
#          op resolve --outcome failed; a merge at pending.effect reconciles to executed; a gh.pr.comment at
#          pending.intent gets a re-offer that op resolve --outcome executed denies; after pending.verdict (a POST the
#          stub answers 502 and doesn't store, found nowhere) the restart makes exactly one re-offer. No second effect.
#          Last, as it steps the clock: with rootd stopped, one ask pending and one approved, the clock steps 16 min;
#          rootd's start expires both before it listens, and neither runs. Then the audit chain verifies and no unit
#          failed.
# Not covered: passkey revoke after a held approval, PLAN-G8's other half, which hack/phone-gate.sh's phone stage runs
# (#25); a Cedar Deny of the held push by agentboxd, whose Cedar pass comes with #348 (the re-pend's own pass is rootd's).
# PASS/FAIL lines go to .vm/pending-gate.txt, command output to .vm/pending-gate.log; exit 1 on any FAIL.
# AGENTBOX_VM_ID and AGENTBOX_ISO_DIR pass through to vm.sh and gate.sh. Test VMs only (password "x").
set -eu
ROOT=$(cd "$(dirname "$0")/.." && pwd)
cd "$ROOT"
VM="$ROOT/.vm"
[ $# -gt 0 ] || set -- install checks
OUT="$VM/pending-gate.txt" LOG="$VM/pending-gate.log"
UP_PORT=$((7900 + ${AGENTBOX_VM_ID:-0}))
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
  while running; do i=$((i+1)); [ $i -lt 60 ] || kill "$(cat "$VM/qemu.pid")"; sleep 2; done; rm -f "$VM/pending-gate.fwd"; }
# upfwd: a boot that forwards the stub's port for this boot only (AGENTBOX_VM_FWD); a VM up without it powers off first
upfwd() { [ -f "$VM/pending-gate.fwd" ] && running && return 0; ! running || vm_off
  { AGENTBOX_VM_FWD=$UP_PORT hack/vm.sh boot >>"$LOG" 2>&1 & }; wait_boot none 900 || die "no SSH (see $VM/boot-*.log)"
  echo '[ "$(timeout 600 systemctl is-system-running --wait)" = running ] || systemctl --failed --no-pager' | root >>"$LOG" 2>&1 || :
  touch "$VM/pending-gate.fwd"; }
# box CMD: CMD as root on the VM, after the box half's helpers; its stdout
box() { { echo ". /run/pg/lib.sh"; printf '%s\n' "$1"; } | root 2>>"$LOG"; }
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
# copylib: the box half, with the stub's port, in /run/pg
copylib() { { echo 'mkdir -p /run/pg && cat > /run/pg/lib.sh <<"PGEOF"'; echo "UP=$UP_PORT"; cat hack/pending-gate/lib.sh; echo 'PGEOF'; } | root ||
  die "copy the box half"; }
# keys NAME...: throwaway keys in $K, each approver add's (made here, never the Mac's own)
keys() { for k; do [ -f "$K/$k" ] || ssh-keygen -q -t ed25519 -N "" -C "pending-gate-$k" -f "$K/$k" < /dev/null; done; }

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
  [ -n "${K:-}" ] || K=$(mktemp -d /tmp/agentbox-pending.XXXXXX)
  trap 'rm -rf "${K:?}"; [ -z "${SPID:-}" ] || kill "$SPID" 2>/dev/null || :' EXIT
  # throwaway keys: approvers two and g8, and the keys each approver add binds
  keys two g8 g1a g1c g1d g7a g7e g8x gd
  up
  CHECKED=1
  copylib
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
logged "pending $PD: rootd is stopping, so nothing claims it" && [ "\$(state $PD)" = approved ] && [ "\$(intents $PD)" = 0 ] && [ "\$(approvers gd)" = 0 ]
EOF
  vcheck "  ... started again, rootd's sweep runs the approved P once (#351)" <<EOF
systemctl start agentbox-rootd.service && waits $PD executed && [ "\$(intents $PD)" = 1 ] && [ "\$(approvers gd)" = 1 ]
EOF
  vcheck "the audit chain verifies" <<'EOF'
$B audit verify
EOF
  vcheck "no failed units" <<'EOF'
sleep 2; [ -z "$(systemctl --failed --no-legend --plain)" ]
EOF
  echo 'journalctl -b -u agentbox-rootd -u agentboxd -o short-precise --no-pager | tail -600' | root > "$VM/pending-gate-journal.txt" 2>&1 || :
  vm_off ;;
recover)
  [ -f "$VM/id_vm.pub" ] || die "no $VM/id_vm.pub: run install first"
  [ -n "${K:-}" ] || K=$(mktemp -d /tmp/agentbox-pending.XXXXXX)
  trap 'rm -rf "${K:?}"; [ -z "${SPID:-}" ] || kill "$SPID" 2>/dev/null || :' EXIT
  keys gca gcc gcy
  S="$VM/pending-stub"
  rm -rf "$S" && mkdir -p "$S/stub"
  TOKEN=gatetoken-$(od -An -N16 -tx1 /dev/urandom | tr -d ' \n')
  go build -o "$S/stub-bin" ./hack/git-gate/stub || die "build the stub"
  GOOS=linux GOARCH="$(cat "$VM/arch" 2>/dev/null || echo arm64)" CGO_ENABLED=0 go build -o "$S/gate-dns" ./hack/gate-dns || die "build gate-dns"
  "$S/stub-bin" -listen "127.0.0.1:$UP_PORT" -dir "$S/stub" -token "$TOKEN" >"$S/stub.log" 2>&1 &
  SPID=$!
  i=0; until [ -f "$S/stub/ca.pem" ]; do i=$((i+1)); [ $i -lt 50 ] || die "the stub did not start (see $S/stub.log)"; sleep 0.2; done
  upfwd
  CHECKED=1
  { echo x; cat "$S/stub/ca.pem"; } | hack/vm.sh ssh 'sudo -S -p "" sh -c "mkdir -p /run/gg && cat > /run/gg/ca.pem"' || die "copy the CA"
  { echo x; cat "$S/gate-dns"; } | hack/vm.sh ssh 'sudo -S -p "" sh -c "cat > /run/gg/gate-dns && chmod 0755 /run/gg/gate-dns"' || die "copy gate-dns"
  # the git gate's box setup: the stub's CA, gate-dns for GitHub's names, the NAT rule, the token, agents and remotes
  { printf 'mkdir -p /run/gg && cat > /run/gg/checks.sh <<"GGEOF"\nUP=%s TOKEN=%s\n' "$UP_PORT" "$TOKEN"; cat hack/git-gate/checks.sh; printf 'GGEOF\nsh /run/gg/checks.sh setup\n'; } |
    root >"$VM/guest.out" 2>>"$LOG" || :
  while IFS= read -r l; do case $l in PASS*|FAIL*) log "${l%% *} recover setup (git gate): ${l#* }" ;; *) printf '%s\n' "$l" >>"$LOG" ;; esac; done <"$VM/guest.out"
  grep -q '^fails=0$' "$VM/guest.out" || die "the git gate's box setup failed; see $OUT and $LOG"
  copylib
  vcheck "recover setup: rootd holds each claim while the hold file exists and launches no task; agent pa's repo app; ntfy stopped, so alerts wait in the outbox" <<'EOF'
setup && systemctl stop ntfy.service && [ "$(tip refs/heads/main)" = "$(cat $G/m0)" ]
EOF
  vcheck "recover setup: cn.gate.test answers 192.88.96.22, which a NAT rule sends to the stub for agentbox-proxy alone, admitted by its allow_private4 tuple, on the proxy list" <<'EOF'
PU=$(id -u agentbox-proxy) && systemctl stop gg-dns.service; systemctl reset-failed gg-dns.service 2>/dev/null
systemd-run -q --unit=gg-dns $GG/gate-dns -listen 127.0.0.153:53 -upstream 10.0.2.3:53 -a github.com=192.88.96.20 -a api.github.com=192.88.96.21 -a cn.gate.test=$CN &&
  resolvectl flush-caches && nft add rule ip gg out meta skuid "$PU" ip daddr $CN tcp dport 443 counter dnat to "10.0.2.2:$UP" &&
  python3 -c "import sqlite3, sys; c = sqlite3.connect(sys.argv[1]); c.execute('insert or ignore into set_elements values (?, ?, NULL)', ('allow_private4', sys.argv[2])); c.commit()" \
    $DB "$PU . 10.0.2.2 . $UP" && $B egress refill >/dev/null && install -d -m 0755 /var/lib/agentbox/control/egress && echo cn.gate.test:443 >> /var/lib/agentbox/control/egress/common.list &&
  resolvectl query -4 cn.gate.test | grep -qF $CN
EOF
  vcheck "recover setup: a CONNECT on a task's proxy socket gets its tunnel and taints the task" <<'EOF'
t=$(tnew go) && [ "$(taint task:$t)" = 0 ] && connect go $t && [ "$(taint task:$t)" = 1 ] && $B task stop --task $t >/dev/null
EOF
  ! grep -q '^[0-9:]* FAIL' "$OUT" || die "the recover setup failed; see $OUT and $LOG"

  # --- PLAN-G10: a clean task sharing a workspace with a tainted one ---
  T1=$(box "tnew gg") T2=$(box "tnew gg")
  OF=$(box "gcommit gg g10")
  P10=$(box "push gg $T2 refs/heads/agent/gg/g10 $OF")
  hcheck "PLAN-G10: T1 and T2 of agent gg, clean; T2's push of a commit in gg's repo waits for a signature" test -n "$T1" -a -n "$P10"
  box "touch \$HOLD"
  sign "$P10"
  hcheck "PLAN-G10: T2's push approved, its runner held before its claim" approved "$(submit "$P10")"
  vcheck "PLAN-G10: T1 opens a CONNECT and writes a file in the workspace it shares with T2: T1 and the workspace are tainted" <<EOF
held $P10 && connect gg $T1 && runuser -u ag-gg -- sh -c 'echo from-t1 > \$1/t1-file' sh "\$WS/gg" && [ "\$(taint task:$T1)" = 1 ] && [ "\$(taint \$(wsub gg))" = 1 ]
EOF
  vcheck "PLAN-G10: another push by T2 asks, reason tainted" <<EOF
p=\$(push gg $T2 refs/heads/agent/gg/g10b $OF) && [ -n "\$p" ] && grep -qF '"reason":"tainted"' \$G/push.out && used $T2 > \$G/g10.used
EOF
  vcheck "PLAN-G10: released, the held push is refused STALE:taint_moved with no INTENT and no push; its next is a free re-pend binding the workspace at its new epoch, and asks_used doesn't move" <<EOF
rm -f \$HOLD && waits $P10 refused && [ "\$(reason $P10)" = STALE:taint_moved ] && [ "\$(intents $P10)" = 0 ] && n=\$(next $P10) && echo "next \$n" &&
  [ "\$(kind \$n)" = free ] && [ "\$(state \$n)" = pending ] && [ "\$(binds $P10 \$(wsub gg))" = 0 ] && [ "\$(binds \$n \$(wsub gg))" = 1 ] &&
  [ "\$(used $T2)" = "\$(cat \$G/g10.used)" ] && ! stub state | grep -qF 'refs/heads/agent/gg/g10"'
EOF

  # --- §15 row 9-10: repeated untrusted CONNECTs by a tainted task NACK none of its approvals ---
  T3=$(box "tnew pa")
  vcheck "§15 row 9-10: task T3 of pa, tainted by a CONNECT; its repo.merge asks, reason tainted" <<EOF
connect pa $T3 && [ "\$(taint task:$T3)" = 1 ] && merge $T3 "\$(fresh c15)" "\$(tip refs/heads/main)" > \$G/p15 && grep -qF '"reason":"tainted"' \$G/merge.out
EOF
  P15=$(box "cat \$G/p15")
  box "touch \$HOLD"
  sign "$P15"
  hcheck "§15 row 9-10: the merge approved, its runner held before its claim" approved "$(submit "$P15")"
  vcheck "§15 row 9-10: 20 CONNECTs by T3 while its approval is held; released, it runs once, with no NACK" <<EOF
held $P15 && i=0 && while [ \$i -lt 20 ]; do connect pa $T3 || exit 1; i=\$((i+1)); done && rm -f \$HOLD && waits $P15 executed && [ "\$(intents $P15)" = 1 ] &&
  [ "\$(next $P15)" = "" ] && ! journalctl -b -u agentbox-rootd.service -o cat --no-pager | grep -qF "pending $P15: refused"
EOF

  # --- a custom forbid on tainted repo.push: the re-pend's own Cedar pass denies it ---
  vcheck "a custom forbid on tainted repo.push in force: policy set" <<'EOF'
printf '@id("no-tainted-push") forbid(principal, action == Agentbox::Action::"repo.push", resource) when { context.tainted };\n' > $G/forbid.cedar &&
  $B policy set --file $G/forbid.cedar | grep -q '"ok":true'
EOF
  T4=$(box "tnew gt")
  OT=$(box "gcommit gt f4")
  P4=$(box "push gt $T4 refs/heads/agent/gt/f4 $OT")
  box "touch \$HOLD"
  sign "$P4"
  hcheck "custom forbid: task T4 of gt, clean: its push waits for a signature, approved and held" approved "$(submit "$P4")"
  vcheck "custom forbid: T4 tainted by a CONNECT; released, the held push is refused STALE:taint_moved with next empty and no new row" <<EOF
held $P4 && r=\$(rows $T4) && connect gt $T4 && rm -f \$HOLD && waits $P4 refused && [ "\$(reason $P4)" = STALE:taint_moved ] && [ "\$(next $P4)" = "" ] &&
  [ "\$(rows $T4)" = "\$r" ] && [ "\$(intents $P4)" = 0 ] && logged "pending $P4: not re-pended: rootd's Cedar pass denies it"
EOF
  vcheck "the custom forbid removed: policy set --file /dev/null" <<'EOF'
$B policy set --file /dev/null | grep -q '"ok":true'
EOF

  # --- the crash points: rootd dies at each, once (AGENTBOX_TEST_CRASH), and systemd starts it again ---
  box "crash pending.approved"
  PA=$(add gca)
  sign "$PA"; submit "$PA" >/dev/null
  vcheck "pending.approved: rootd dies once the approval commits; started again, its sweep runs the approved P once" <<EOF
crashed pending.approved && waits $PA executed && [ "\$(intents $PA)" = 1 ] && [ "\$(approvers gca)" = 1 ]
EOF
  box "crash pending.claimed"
  PC=$(add gcc)
  sign "$PC"; submit "$PC" >/dev/null
  vcheck "pending.claimed: rootd dies once the run claims the P; started again, the row ends refused BUSY with no INTENT and no effect" <<EOF
crashed pending.claimed && waits $PC refused && [ "\$(reason $PC)" = BUSY ] && [ "\$(intents $PC)" = 0 ] && [ "\$(approvers gcc)" = 0 ]
EOF
  box "crash pending.intent"
  T6=$(box "tnew pa")
  box "fresh c6 > \$G/c6 && tip refs/heads/main > \$G/m6"
  PI=$(box "merge $T6 \$(cat \$G/c6) \$(cat \$G/m6)")
  sign "$PI"; submit "$PI" >/dev/null
  vcheck "pending.intent: a merge, rootd dies after its INTENT's ACK; started again, nothing is found twice: indeterminate, with one alert, and main as it was" <<EOF
crashed pending.intent && waitsn $PI indeterminate 150 && [ "\$(intents $PI)" = 1 ] && [ "\$(tip refs/heads/main)" = "\$(cat \$G/m6)" ] &&
  [ "\$(outbox "op resolve --id $PI ")" = 1 ]
EOF
  vcheck "  ... op resolve --outcome failed settles it failed, with its own INTENT and RESULT" <<EOF
\$B op resolve --id $PI --outcome failed | grep -q '"state":"failed"' && [ "\$(state $PI)" = failed ] && resolved $PI failed
EOF
  box "crash pending.effect"
  T7=$(box "tnew pa")
  box "fresh c7 > \$G/c7 && tip refs/heads/main > \$G/m7"
  PE=$(box "merge $T7 \$(cat \$G/c7) \$(cat \$G/m7)")
  sign "$PE"; submit "$PE" >/dev/null
  vcheck "pending.effect: a merge, rootd dies after the effect, before RESULT; started again, reconcile takes agentbox-git's kept outcome: executed, one merge" <<EOF
crashed pending.effect && waitsn $PE executed 150 && [ "\$(intents $PE)" = 1 ] && [ "\$(tip refs/heads/main^1)" = "\$(cat \$G/m7)" ] &&
  [ "\$(tip refs/heads/main^2)" = "\$(cat \$G/c7)" ]
EOF
  box "crash pending.intent"
  T8=$(box "tnew gg")
  PG=$(box "comment $T8 recover-intent")
  box "posts > \$G/posts8"
  sign "$PG"; submit "$PG" >/dev/null
  vcheck "a gh.pr.comment at pending.intent: started again, nothing is found twice: indeterminate, a re-offer with the same marker, one alert, no comment on the stub" <<EOF
crashed pending.intent && waitsn $PG indeterminate 150 && n=\$(next $PG) && [ "\$(kind \$n)" = free ] && [ "\$(state \$n)" = pending ] && [ "\$(marked $PG)" = 1 ] &&
  [ "\$(outbox "op resolve --id $PG ")" = 1 ] && [ "\$(posts)" = "\$(cat \$G/posts8)" ] && [ "\$(intents $PG)" = 1 ]
EOF
  vcheck "  ... op resolve --outcome executed settles it executed and denies the re-offer ASK_DENIED" <<EOF
n=\$(next $PG) && \$B op resolve --id $PG --outcome executed | grep -q '"state":"executed"' && [ "\$(state $PG)" = executed ] && [ "\$(state \$n)" = denied ] &&
  [ "\$(reason \$n)" = ASK_DENIED ] && resolved $PG executed
EOF
  box "crash pending.verdict"
  T9=$(box "tnew gg")
  PV=$(box "comment $T9 recover-verdict")
  box "posts > \$G/posts9 && stub fail502 >/dev/null"
  sign "$PV"; submit "$PV" >/dev/null
  vcheck "pending.verdict: the POST answered 502 and stored nothing, reconcile finds nothing twice, rootd dies before the move; started again, exactly one re-offer and one alert" <<EOF
crashed pending.verdict && waitsn $PV indeterminate 150 && [ "\$(marked $PV)" = 1 ] && [ "\$(state \$(next $PV))" = pending ] && [ "\$(outbox "op resolve --id $PV ")" = 1 ] &&
  [ "\$(posts)" = \$((\$(cat \$G/posts9) + 1)) ] && [ "\$(intents $PV)" = 1 ] && sleep 70 && [ "\$(marked $PV)" = 1 ] && [ "\$(outbox "op resolve --id $PV ")" = 1 ]
EOF
  box "crash"

  # --- last, as it steps the clock: past their window while rootd is down, an ask and an approval expire before it listens ---
  T10=$(box "tnew pa")
  box "fresh c10 > \$G/c10 && tip refs/heads/main > \$G/m10"
  PX=$(box "merge $T10 \$(cat \$G/c10) \$(cat \$G/m10)")
  PY=$(add gcy)
  box "touch \$HOLD"
  sign "$PY"
  hcheck "clock step: an ask waits, and another is approved, its runner held before its claim" approved "$(submit "$PY")"
  # a health run asks rootd something every 50 s: its socket would start rootd again before the clock steps
  vcheck "clock step: rootd stopped (its held runner claims nothing), the clock steps 16 min; rootd's start expires both before it listens, and neither runs" <<EOF
systemctl stop agentbox-health.timer && i=0 &&
  while [ "\$(systemctl show -P ActiveState agentbox-health.service)" = activating ]; do i=\$((i+1)); [ \$i -lt 300 ] || exit 1; sleep 0.2; done &&
  held $PY && date +%s > \$G/stopx.t && systemctl stop --no-block agentbox-rootd.service && i=0 &&
  until journalctl -u agentbox-rootd.service --since @"\$(cat \$G/stopx.t)" -o cat --no-pager | grep -q "stop: new requests get stopping"; do
    i=\$((i+1)); [ \$i -lt 150 ] || exit 1; sleep 0.2; done && rm -f \$HOLD && i=0 &&
  while systemctl is-active -q agentbox-rootd.service; do i=\$((i+1)); [ \$i -lt 300 ] || exit 1; sleep 0.2; done &&
  [ "\$(state $PX)" = pending ] && [ "\$(state $PY)" = approved ] && timedatectl set-ntp false && date -s "@\$((\$(date +%s) + 960))" >/dev/null &&
  systemctl start agentbox-rootd.service && [ "\$(state $PX)" = expired ] && [ "\$(reason $PX)" = ASK_EXPIRED ] && [ "\$(state $PY)" = expired ] &&
  [ "\$(reason $PY)" = STALE:approval_expired ] && sleep 5 && [ "\$(intents $PX)" = 0 ] && [ "\$(intents $PY)" = 0 ] && [ "\$(approvers gcy)" = 0 ] &&
  [ "\$(tip refs/heads/main)" = "\$(cat \$G/m10)" ]
EOF
  vcheck "recover: the audit chain verifies" <<'EOF'
$B audit verify
EOF
  vcheck "recover: no failed units" <<'EOF'
sleep 2; [ -z "$(systemctl --failed --no-legend --plain)" ]
EOF
  echo 'journalctl -b -u agentbox-rootd -u agentboxd -u agentbox-git -u agentbox-health -o short-precise --no-pager | tail -1500' | root > "$VM/pending-gate-recover-journal.txt" 2>&1 || :
  cp "$S/stub.log" "$VM/pending-gate-stub.log" 2>/dev/null || :
  vm_off ;;
*) die "unknown stage $s (install, release, checks, recover)" ;;
esac; done
[ -n "${CHECKED:-}" ] || exit 0
! grep -q '^[0-9:]* FAIL' "$OUT" || die "pending gate failed; see $OUT and $LOG"
log "pending gate: all checks passed"
