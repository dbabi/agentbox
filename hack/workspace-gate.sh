#!/bin/sh
# Workspace ops gate (PLAN.md row 11-12; ARCHITECTURE.md §4.1, §5.3, §5.4; issue #30) on the local QEMU VM, none
# mode, through the real rootd, agentboxd, auditd and the proxy: an agent's workspace.snapshot and workspace.restore,
# and the one lock per workspace they share with a task's start snapshot and an undo's restore.
#   hack/workspace-gate.sh [install|release|hold|restore|phone|room|files ...]   default: install hold restore phone room files
# install  hack/gate.sh none: the unattended install and the release pipeline.
# release  installs this checkout as a new release on the running VM with its own install.sh, for iterating on a box
#          that install made.
# hold     rootd starts tasks with no launch (AGENTBOX_TEST_NO_LAUNCH) and, while /run/agentbox-snapshot-hold exists,
#          holds each snapshot in its workspace's lock between its INTENT's ACK and the btrfs call
#          (AGENTBOX_TEST_SNAPSHOT_HOLD); agentboxd runs tasks as sh. On a boot that forwards the git gate's stub
#          (hack/git-gate/stub on 127.0.0.1:7900+ID, here only a TLS server that takes the tunnel), cn.gate.test is on
#          the proxy list: gate-dns answers it and a NAT rule sends agentbox-proxy's connections to the stub, so a task's
#          CONNECT gets its tunnel and taints the task. Covers:
#          B-G3.1: while the hook holds task T1's workspace.snapshot of agent wa, its sibling T2 makes one CONNECT and
#          writes a file: the snapshot holds the file and is recorded tainted, its records INTENT, TAINT, RESULT, and
#          its INTENT bound the workspace at its clean epoch. The same for a task-start snapshot of agent wb.
#          The lock: while the hook holds an agent snapshot, a task new of the same agent waits, and its start
#          snapshot's INTENT comes after the held snapshot's RESULT; an undo approved by the Mac's signature takes the
#          agent's task block, then waits with no INTENT, and its INTENT comes after the held snapshot's RESULT; a
#          sibling's snapshot past its wait, about 45 s, is BUSY with no run row and no new INTENT.
# restore  the same rootd and agentboxd. Covers: misses (another agent's snapshot, a removed agent's of the same name,
#          an id no row has: one NOT_FOUND_OR_NOT_OWNED, byte for byte but the denial id, with no row); the cap (a
#          task's 4th snapshot is CAP_REACHED{snapshots_task}, limit 3); the newest 10 agent snapshots kept; a nested
#          subvolume refused (NESTED_SUBVOLUME at the snapshot and at the restore's bind, the workspace tainted).
#          B-G3.2: a task snapshots its clean workspace, taints itself and writes a file; its restore asks; signed on
#          the Mac while the task runs it stays approved, unclaimed, with no INTENT, and task new refuses
#          restore_pending; once the task ends completed the restore commits, and auditd moves the tainted workspace
#          to a new epoch.
# phone    the stand-in tailscale CLI (hack/phone-gate/tailscale) and phone setup: the phone path is ready. A throwaway
#          approver root adds, whose SSH signatures the stage makes on the box, confirms a passkey of the software
#          authenticator (hack/phone-gate/authn). Covers B-G3.3: a tainted snapshot's restore asks on channel cli, its
#          ntfy message has no view link, approve.sock's pending.get is not_found, and a valid assertion over its H is
#          refused, with an ALERT phone_ineligible, the row unchanged and no INTENT. The same once a review and a signed clear
#          made the workspace clean, and a clean task asks for that snapshot (#910): the snapshot keeps its own taint. Control: a
#          clean snapshot's restore on the same box asks cli_or_phone, its ntfy message carries its view link, the
#          authenticator approves it as approvald would, it waits while its task runs, and it runs once the task ends.
# room     the same rootd and agentboxd, and an agent with 1 GiB of disk (#1090). A task fills that disk. Its undo names the snapshot that
#          will keep the replaced files, and how to remove it. Once it ran, those files are gone from the workspace, and the agent still
#          can't write. agentbox snapshot list names the snapshot that holds the room; agentbox snapshot remove deletes it, with its INTENT and
#          RESULT in the audit chain, and the agent writes 512 MiB at once. With the task's start snapshot removed too it has no undo.
# files    agentbox workspace put, get and show (#1138), each over ssh with this host's own tar. 200 MB in one file, 1,003 small ones and an
#          empty folder go into a clean workspace: each is the agent's and holds the same bytes, the workspace is tainted, and the audit
#          chain has INTENT, TAINT, RESULT. All of it comes back the same, but for two links of the agent: one to /etc, one to another
#          agent's file. Names that are taken, a link, a file below such a link, a compressed archive and no archive at all are each refused,
#          and nothing changes. So it is, by accident, with an archive that is cut short, with an ssh that dies and with rootd killed in the
#          middle of a put, and with an agent at its disk limit. rootd killed in the middle of a get ends the command with an error.
# Not covered: that such a restore taints the workspace again (hack/clear-gate.sh restore); an attach session's end, which
# retries an approved restore as a task's end does (rootd's sweep also retries it each minute).
# PASS/FAIL lines go to .vm/workspace-gate.txt, command output to .vm/workspace-gate.log; exit 1 on any FAIL.
# AGENTBOX_VM_ID and AGENTBOX_ISO_DIR pass through to vm.sh and gate.sh. Test VMs only (password "x").
set -eu
ROOT=$(cd "$(dirname "$0")/.." && pwd)
cd "$ROOT"
VM="$ROOT/.vm"
[ $# -gt 0 ] || set -- install hold restore phone room files
OUT="$VM/workspace-gate.txt" LOG="$VM/workspace-gate.log"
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
settle() { echo '[ "$(timeout 600 systemctl is-system-running --wait)" = running ] || systemctl --failed --no-pager' | root >>"$LOG" 2>&1 || :; }
up() { running || { hack/vm.sh boot >>"$LOG" 2>&1 & }; wait_boot none 900 || die "no SSH (see $VM/boot-*.log)"; settle; }
vm_off() { echo 'systemctl poweroff' | root >/dev/null 2>&1 || :; i=0
  while running; do i=$((i+1)); [ $i -lt 60 ] || kill "$(cat "$VM/qemu.pid")"; sleep 2; done; rm -f "$VM/workspace-gate.fwd"; }
# upfwd: a boot that forwards the stub's port for this boot only (AGENTBOX_VM_FWD); a VM up without it powers off first
upfwd() { [ -f "$VM/workspace-gate.fwd" ] && running && return 0; ! running || vm_off
  { AGENTBOX_VM_FWD=$UP_PORT hack/vm.sh boot >>"$LOG" 2>&1 & }; wait_boot none 900 || die "no SSH (see $VM/boot-*.log)"; settle
  touch "$VM/workspace-gate.fwd"; }
# box CMD: CMD as root on the VM, after the box half's helpers; its stdout
box() { { echo ". /run/wg/lib.sh"; printf '%s\n' "$1"; } | root 2>>"$LOG"; }
# vcheck NAME: stdin runs as root on the VM, after the helpers; PASS if it exits 0. pcheck NAME: the same after the
# phone gate's helpers too (hack/phone-gate/lib.sh, in /run/wg/phone.sh, its files in /run/wg); its state is phone
# status's, rowst a row's
vcheck() { if { echo ". /run/wg/lib.sh"; cat; } | root >>"$LOG" 2>&1; then log "PASS $1"; else log "FAIL $1"; fi; }
pcheck() { if { echo ". /run/wg/phone.sh; . /run/wg/lib.sh; KD=\$G/wkeys"; cat; } | root >>"$LOG" 2>&1; then log "PASS $1"; else log "FAIL $1"; fi; }
# hcheck NAME CMD...: CMD runs on the Mac; PASS if it exits 0
hcheck() { n=$1; shift; if "$@" >>"$LOG" 2>&1; then log "PASS $n"; else log "FAIL $n"; fi; }
# sign ID: the VM key's SSHSIG over row ID's H, as the laptop makes it with approver #1's key; submit ID: it through
# pending approve's stdin, as the admin: the reply line, or "" with none
sign() { printf %s "$(box "h $1")" | ssh-keygen -q -Y sign -n agentbox-approve-v1 -f "$VM/id_vm" > "$K/$1.sig"; }
submit() { hack/vm.sh ssh "$A pending approve --id $1" < "$K/$1.sig" 2>>"$LOG" || :; }
approved() { echo "$1"; [ "$1" = '{"ok":true,"state":"approved"}' ]; }
# copylib: the box half, with the stub's port, in /run/wg
copylib() { { echo 'mkdir -p /run/wg && cat > /run/wg/lib.sh <<"WGEOF"'; echo "UP=$UP_PORT"; cat hack/workspace-gate/lib.sh; echo 'WGEOF'; } | root ||
  die "copy the box half"; }
# failed: the stage's checks so far had a FAIL
failed() { grep -q '^[0-9:]* FAIL' "$OUT"; }

trap '[ -z "${K:-}" ] || rm -rf "$K"; [ -z "${SPID:-}" ] || kill "$SPID" 2>/dev/null || :' EXIT # for every stage: a second trap replaces the first
for s; do case $s in
install)
  rm -f "$VM/workspace-gate.fwd" # gate.sh boots its VM with no forward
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
hold)
  [ -f "$VM/id_vm.pub" ] || die "no $VM/id_vm.pub: run install first"
  [ -n "${K:-}" ] || K=$(mktemp -d /tmp/agentbox-workspace.XXXXXX)
  S="$VM/workspace-stub"
  rm -rf "$S" && mkdir -p "$S/stub"
  go build -o "$S/stub-bin" ./hack/git-gate/stub || die "build the stub"
  GOOS=linux GOARCH="$(cat "$VM/arch" 2>/dev/null || echo arm64)" CGO_ENABLED=0 go build -o "$S/gate-dns" ./hack/gate-dns || die "build gate-dns"
  "$S/stub-bin" -listen "127.0.0.1:$UP_PORT" -dir "$S/stub" -token "gatetoken-$(od -An -N16 -tx1 /dev/urandom | tr -d ' \n')" >"$S/stub.log" 2>&1 &
  SPID=$!
  i=0; until [ -f "$S/stub/ca.pem" ]; do i=$((i+1)); [ $i -lt 50 ] || die "the stub did not start (see $S/stub.log)"; sleep 0.2; done
  upfwd
  CHECKED=1
  copylib
  { echo x; cat "$S/gate-dns"; } | hack/vm.sh ssh 'sudo -S -p "" sh -c "cat > /run/wg/gate-dns && chmod 0755 /run/wg/gate-dns"' || die "copy gate-dns"
  vcheck "setup: rootd starts tasks with no launch and holds each snapshot while the hold file exists; agentboxd runs tasks as sh; agents wa, wb, wc and wz" <<'EOF'
setup && for a in wa wb wc wz; do agent $a || exit 1; done
EOF
  vcheck "setup: cn.gate.test answers 192.88.96.22, which a NAT rule sends to the stub for agentbox-proxy alone, admitted by its allow_private4 tuple, on the proxy list; a CONNECT on a task's proxy socket gets its tunnel and taints the task" <<'EOF'
cnsetup && t=$(tnew wz) && [ -n "$t" ] && [ "$(taint task:$t)" = 0 ] && connect wz $t && [ "$(taint task:$t)" = 1 ] && $B task stop --task $t >/dev/null
EOF
  failed && die "the box setup failed; see $OUT and $LOG"

  # --- B-G3.1, an agent snapshot: a sibling's CONNECT and write while the hook holds it ---
  WA=$(box "wsub wa") WB=$(box "wsub wb") WC=$(box "wsub wc") || die "the workspace subjects of wa, wb and wc"
  T1=$(box "tnew wa") T2=$(box "tnew wa") || :
  hcheck "B-G3.1: tasks T1 and T2 of agent wa, and the workspace $WA clean at epoch 0" test -n "$T1" -a -n "$T2" -a "$(box "taint $WA; epoch $WA")" = "0
0"
  box "touch \$HOLD"
  vcheck "B-G3.1: the hook holds T1's workspace.snapshot between its INTENT's ACK and the btrfs call" <<EOF
n=\$(holds $WA) && bg h1 "snap wa $T1 \$G/h1.out" && holding $WA \$n
EOF
  vcheck "  ... meanwhile T2 makes one CONNECT and writes a file: T2 and the workspace are tainted" <<EOF
connect wa $T2 && put wa sib1 from-t2 && [ "\$(taint task:$T2)" = 1 ] && [ "\$(taint $WA)" = 1 ]
EOF
  vcheck "  ... released: T1's reply is the new snapshot's id; its row, kind agent, names T1; it holds T2's file and is recorded tainted; its records go INTENT, TAINT, RESULT, and its INTENT bound the workspace at epoch 0" <<EOF
rm -f \$HOLD && bgdone h1 90 && cat \$G/h1.out && s=\$(sid \$G/h1.out) && op=\$(opof \$G/h1.out) && echo "snapshot \$s op \$op" && [ -n "\$s" ] &&
  [ "\$(srow \$s)" = "$WA wa $T1 agent" ] && [ "\$(cat \$AG/wa/snapshots/\$s/sib1)" = from-t2 ] && [ "\$(taint snap:\$s)" = 1 ] &&
  [ "\$(order \$op \$s)" = "INTENT TAINT RESULT" ] && [ "\$(intent \$op taintEpochs | python3 -c 'import json,sys; print(json.load(sys.stdin)[sys.argv[1]])' $WA)" = 0 ]
EOF

  # --- B-G3.1, a task-start snapshot ---
  T3=$(box "tnew wb") || :
  hcheck "B-G3.1: task T3 of agent wb runs, and $WB is clean at epoch 0" test -n "$T3" -a "$(box "taint $WB; epoch $WB")" = "0
0"
  box "touch \$HOLD"
  vcheck "B-G3.1: a task new of wb: the hook holds its start snapshot between its INTENT's ACK and the btrfs call" <<EOF
n=\$(holds $WB) && bg h2 "tnew wb > \$G/h2.task" && holding $WB \$n
EOF
  vcheck "  ... meanwhile T3 makes one CONNECT and writes a file: wb's workspace is tainted" <<EOF
connect wb $T3 && put wb sib2 from-t3 && [ "\$(taint $WB)" = 1 ]
EOF
  vcheck "  ... released: the task starts; its start snapshot holds T3's file and is recorded tainted, its records INTENT, TAINT, RESULT, its INTENT bound the workspace at epoch 0" <<EOF
rm -f \$HOLD && bgdone h2 90 && t=\$(cat \$G/h2.task) && s=\$(startsnap \$t) && echo "task \$t snapshot \$s" && [ -n "\$s" ] &&
  [ "\$(cat \$AG/wb/snapshots/\$s/sib2)" = from-t3 ] && [ "\$(taint snap:\$s)" = 1 ] && [ "\$(order \$s \$s)" = "INTENT TAINT RESULT" ] &&
  [ "\$(intent \$s taintEpochs)" = '{"$WB": 0}' ] && \$B task stop --task \$t >/dev/null
EOF

  # --- the lock (issues-68, v53-28): a task-start snapshot waits for a held agent snapshot ---
  T5=$(box "tnew wa") || :
  box "touch \$HOLD"
  vcheck "the lock: while the hook holds T5's snapshot of wa, a task new of wa waits for its start snapshot" <<EOF
n=\$(holds $WA) && bg h3 "snap wa $T5 \$G/h3.out" && holding $WA \$n && bg h4 "tnew wa > \$G/h4.task" && sleep 5 && systemctl is-active -q wg-h4
EOF
  vcheck "  ... released: T5's snapshot ends, and the start snapshot's INTENT comes after its RESULT" <<EOF
rm -f \$HOLD && bgdone h3 90 && bgdone h4 90 && op=\$(opof \$G/h3.out) && t=\$(cat \$G/h4.task) && s=\$(startsnap \$t) && echo "op \$op task \$t snapshot \$s" &&
  r=\$(at RESULT \$op) && i=\$(at INTENT \$s) && echo "RESULT at \$r, INTENT at \$i" && [ "\$r" -gt 0 ] && [ "\$i" -gt "\$r" ] && \$B task stop --task \$t >/dev/null
EOF

  # --- the lock: a signed restore (an undo) waits for a held agent snapshot ---
  TC=$(box "tnew wc") || :
  box "put wc u1 one && tdone wc $TC" || die "the lock setup: wc's task $TC did not write u1 and end completed; see $LOG"
  U=$(box "\$B task undo --task $TC | sed -n 's/.*\"pending\":\"\(pnd_[0-9A-Z]*\)\".*/\1/p'")
  hcheck "the lock: agentbox task undo of wc's ended task makes its restore P" test -n "$U"
  TD=$(box "tnew wc") || :
  box "touch \$HOLD"
  vcheck "the lock: the hook holds TD's snapshot of wc; TD ends meanwhile" <<EOF
n=\$(holds $WC) && bg h5 "snap wc $TD \$G/h5.out" && holding $WC \$n && \$B task stop --task $TD >/dev/null
EOF
  sign "$U"
  hcheck "the lock: the undo, signed on the Mac, is approved" approved "$(submit "$U")"
  vcheck "  ... its runner takes wc's task block, then waits for the workspace's lock: executing, with no INTENT, the file still there" <<EOF
waits $U executing 30 && sleep 3 && [ "\$(rowst $U)" = executing ] && [ "\$(block wc)" = undo:$U ] && [ "\$(intents $U)" = 0 ] && [ -e \$WS/wc/u1 ]
EOF
  vcheck "  ... released: the snapshot ends, then the restore runs: its INTENT comes after the snapshot's RESULT, and the file is gone" <<EOF
rm -f \$HOLD && waits $U executed 90 && op=\$(runof $TD) && echo "snapshot op \$op, state \$(rowst \$op)" && [ "\$(rowst \$op)" = executed ] &&
  [ "\$(at INTENT $U)" -gt "\$(at RESULT \$op)" ] && [ ! -e \$WS/wc/u1 ] && for i in \$(seq 25); do [ -z "\$(block wc)" ] && exit 0; sleep 0.2; done; exit 1
EOF

  # --- the lock: a waiter past its deadline ---
  T9=$(box "tnew wa") T10=$(box "tnew wa") || :
  box "touch \$HOLD"
  vcheck "the lock: while the hook holds T9's snapshot, T10's snapshot of the same workspace is BUSY once its wait ends, about 45 s, with no run row and no INTENT" <<EOF
i0=\$(tintents $T10) && n=\$(holds $WA) && bg h6 "snap wa $T9 \$G/h6.out" && holding $WA \$n && t0=\$(date +%s) && snap wa $T10 \$G/h7.out >/dev/null; t1=\$(date +%s); cat \$G/h7.out; echo "waited \$((t1 - t0)) s"
  [ "\$(code \$G/h7.out)" = BUSY ] && [ \$((t1 - t0)) -ge 40 ] && [ "\$(rowsof $T10)" = 0 ] && [ "\$(tintents $T10)" = "\$i0" ]
EOF
  vcheck "  ... released, T9's snapshot ends with its id" <<EOF
rm -f \$HOLD && bgdone h6 90 && [ -n "\$(sid \$G/h6.out)" ]
EOF
  vcheck "hold: the tasks stop; the audit chain verifies; no unit failed" <<EOF
rm -f \$HOLD; for t in $T1 $T2 $T3 $T5 $T9 $T10; do \$B task stop --task \$t >/dev/null; done; \$B audit verify && [ -z "\$(systemctl --failed --no-legend --plain)" ]
EOF
  ;;
restore)
  [ -f "$VM/id_vm.pub" ] || die "no $VM/id_vm.pub: run install first"
  [ -n "${K:-}" ] || K=$(mktemp -d /tmp/agentbox-workspace.XXXXXX)
  up
  CHECKED=1
  copylib
  vcheck "setup: rootd starts tasks with no launch; agentboxd runs tasks as sh; agents wr, wt, wo and wx" <<'EOF'
setup && for a in wr wt wo wx; do agent $a || exit 1; done
EOF
  failed && die "the box setup failed; see $OUT and $LOG"
  WR=$(box "wsub wr") WT=$(box "wsub wt") || die "the workspace subjects of wr and wt"

  # --- misses ---
  TO=$(box "tnew wo") || :; SO=$(box "snap wo $TO") || :
  TX=$(box "tnew wx") || :; SX=$(box "snap wx $TX") || :
  vcheck "misses setup: wo and wx each snapshot their workspace; wx is removed and added again, a new agent of the name" <<EOF
[ -n "$SO" ] && [ -n "$SX" ] && tdone wx $TX && \$B agent remove --name wx >/dev/null && \$B agent add --name wx >/dev/null && [ "\$(wsub wx)" != "\$(sq 'select workspace from workspace_snapshots where id=?' $SX)" ]
EOF
  TR=$(box "tnew wr") TN=$(box "tnew wx") || :
  vcheck "misses: wr's restore of wo's snapshot, the new wx's of the old wx's, and wr's of an id no row has are each NOT_FOUND_OR_NOT_OWNED, byte for byte but the denial id, and make no row" <<EOF
restore wr $TR $SO \$G/m1 >/dev/null; restore wx $TN $SX \$G/m2 >/dev/null; restore wr $TR snap_01M00000000000000000000000 \$G/m3 >/dev/null
  for f in m1 m2 m3; do sed 's/dn_[0-9A-Z]*/dn_X/' \$G/\$f; echo; done | tee \$G/misses && [ "\$(sort -u \$G/misses | grep -c .)" = 1 ] &&
  [ "\$(code \$G/m1)" = NOT_FOUND_OR_NOT_OWNED ] && [ "\$(rowsof $TR)" = 0 ] && [ "\$(rowsof $TN)" = 0 ]
EOF

  # --- the cap, and the newest 10 kept ---
  vcheck "the cap: TR takes 3 snapshots; its 4th is CAP_REACHED{snapshots_task} with limit 3, with no new snapshot or run row" <<EOF
for i in 1 2 3; do [ -n "\$(snap wr $TR \$G/c\$i)" ] || exit 1; done; n=\$(snaps $WR agent) r=\$(rowsof $TR); snap wr $TR \$G/c4 >/dev/null; cat \$G/c4
  [ "\$(code \$G/c4)" = CAP_REACHED ] && [ "\$(what \$G/c4)" = snapshots_task ] && [ "\$(den \$G/c4 limit)" = 3 ] && [ "\$(snaps $WR agent)" = "\$n" ] && [ "\$(rowsof $TR)" = "\$r" ]
EOF
  vcheck "wr's workspace keeps its newest 10 agent snapshots: after 12, the 2 oldest are gone, subvolume and row" <<EOF
old=\$(sq "select group_concat(id, ' ') from (select id from workspace_snapshots where workspace=? and kind='agent' order by rowid limit 2)" $WR) && echo "oldest \$old" &&
  for t in 1 2 3; do x=\$(tnew wr) && for i in 1 2 3; do [ -n "\$(snap wr \$x)" ] || exit 1; done; tdone wr \$x || exit 1; done
  [ "\$(snaps $WR agent)" = 10 ] && for s in \$old; do [ -z "\$(srow \$s)" ] && [ ! -e \$AG/wr/snapshots/\$s ] || exit 1; done
EOF

  # --- a nested subvolume ---
  vcheck "a nested subvolume in wr's workspace: workspace.snapshot is NESTED_SUBVOLUME before any INTENT, with no row, and taints the workspace; the restore's bind is NESTED_SUBVOLUME with no P" <<EOF
x=\$(tnew wr) && [ -n "\$x" ] && i0=\$(tintents \$x) && btrfs subvolume create \$WS/wr/nested >/dev/null && n=\$(snaps $WR agent) && snap wr \$x \$G/n1 >/dev/null; cat \$G/n1
  s=\$(sq "select id from workspace_snapshots where workspace=? and kind='agent' order by rowid desc limit 1" $WR) && restore wr \$x \$s \$G/n2 >/dev/null; cat \$G/n2
  [ "\$(code \$G/n1)" = NESTED_SUBVOLUME ] && [ "\$(snaps $WR agent)" = "\$n" ] && [ "\$(taint $WR)" = 1 ] && [ "\$(code \$G/n2)" = NESTED_SUBVOLUME ] &&
  [ "\$(rowsof \$x)" = 0 ] && [ "\$(tintents \$x)" = "\$i0" ]; r=\$?; btrfs subvolume delete \$WS/wr/nested >/dev/null; tdone wr \$x; exit \$r
EOF

  # --- B-G3.2: a signed restore of a tainted workspace sets a new epoch ---
  TT=$(box "tnew wt") || :
  ST=$(box "put wt a one && snap wt $TT") || :
  vcheck "B-G3.2 setup: wt's task TT snapshots its clean workspace, then taints itself, which taints the workspace, and writes a file" <<EOF
[ -n "$ST" ] && [ "\$(taint snap:$ST)" = 0 ] && taintself wt $TT && put wt b two && [ "\$(taint $WT)" = 1 ] && epoch $WT > \$G/e0 && cat \$G/e0
EOF
  P=$(box "restore wt $TT $ST") || :
  vcheck "B-G3.2: TT's restore of its clean snapshot asks, channel cli_or_phone: P is TT's, names its maker and kind, snapshotTaint 0 and afterTaint 1, and binds TT's own epochs with the snapshot's and the workspace's" <<EOF
cat \$G/restore.out; [ -n "$P" ] && [ "\$(chan \$G/restore.out)" = cli_or_phone ] && [ "\$(sq 'select task from pending where id=?' $P)" = $TT ] &&
  [ "\$(bnd $P createdBy)" = $TT ] && [ "\$(bnd $P kind)" = agent ] && [ "\$(bnd $P snapshotTaint)" = 0 ] && [ "\$(bnd $P afterTaint)" = 1 ] &&
  [ -n "\$(binds $P task:$TT)" ] && [ -n "\$(binds $P snap:$ST)" ] && [ "\$(binds $P $WT)" = "\$(cat \$G/e0)" ]
EOF
  sign "$P"
  hcheck "B-G3.2: signed on the Mac while TT runs, it is approved" approved "$(submit "$P")"
  vcheck "  ... and waits, approved and unclaimed, while TT runs: no INTENT, no task block, b still there; task new of wt refuses restore_pending" <<EOF
sleep 3 && [ "\$(rowst $P)" = approved ] && [ "\$(intents $P)" = 0 ] && [ -z "\$(block wt)" ] && [ -e \$WS/wt/b ] &&
  { echo x | \$B task new --agent wt --cli sh > \$G/rp.out 2>&1; cat \$G/rp.out; grep -qF '"reason":"restore_pending"' \$G/rp.out; }
EOF
  vcheck "B-G3.2: once TT ends completed, the restore commits, signed boxadmin:ssh: b is gone and a is there; the pre-restore snapshot holds b; auditd moved the tainted workspace to a new epoch" <<EOF
tdone wt $TT && waits $P executed 90 && [ "\$(signer $P)" = boxadmin:ssh ] && [ ! -e \$WS/wt/b ] && [ "\$(cat \$WS/wt/a)" = one ] &&
  pre=\$(bnd $P preRestore) && [ "\$(srow \$pre)" = "$WT wt $TT pre-restore" ] && [ "\$(cat \$AG/wt/snapshots/\$pre/b)" = two ] &&
  [ "\$(intent $P workspace)" = '"$WT"' ] && [ "\$(intent $P origin)" = '"gate"' ] && [ "\$(taint $WT)" = 1 ] && [ "\$(epoch $WT)" = \$(( \$(cat \$G/e0) + 1 )) ]
EOF
  vcheck "  ... and a new task of wt starts" <<'EOF'
t=$(tnew wt) && [ -n "$t" ] && tdone wt $t
EOF
  vcheck "restore: the tasks stop; the audit chain verifies; no unit failed" <<EOF
for t in $TO $TR $TN; do \$B task stop --task \$t >/dev/null; done; \$B audit verify && [ -z "\$(systemctl --failed --no-legend --plain)" ]
EOF
  ;;
phone)
  [ -f "$VM/id_vm.pub" ] || die "no $VM/id_vm.pub: run install first"
  [ -n "${K:-}" ] || K=$(mktemp -d /tmp/agentbox-workspace.XXXXXX)
  up
  CHECKED=1
  copylib
  GA=$(cat "$VM/arch" 2>/dev/null || echo arm64)
  CGO_ENABLED=0 GOOS=linux GOARCH=$GA go build -o "$VM/authn" ./hack/phone-gate/authn || die "build the software authenticator"
  hack/vm.sh ssh 'cat > /tmp/authn' < "$VM/authn" || die "copy the software authenticator"
  hack/vm.sh ssh 'cat > /tmp/ts-standin' < hack/phone-gate/tailscale || die "copy the stand-in tailscale CLI"
  # the phone gate's helpers, their files in /run/wg beside the box half's
  { echo 'cat > /run/wg/phone.sh <<"WGEOF"'; sed 's|^G=/run/phone-gate$|G=/run/wg|' hack/phone-gate/lib.sh; echo 'WGEOF'; } | root || die "copy the phone gate's helpers"
  pcheck "setup: rootd starts tasks with no launch, with the stand-in tailscale CLI; phone setup makes the phone path ready; agents pt and pc" <<'EOF'
setup && T=$M/test-tailscale && install -d -m 0700 $T && install -m 0755 /tmp/ts-standin $T/tailscale && install -m 0755 /tmp/authn $G/authn &&
cat > $T/status.json <<J &&
{"Version": "1.92.3", "BackendState": "Running", "Self": {"HostName": "agentbox", "DNSName": "$BOX.", "Online": true},
 "CurrentTailnet": {"Name": "gate", "MagicDNSSuffix": "tail1234.ts.net", "MagicDNSEnabled": true}, "CertDomains": ["$BOX"]}
J
printf '{"ControlURL": "https://controlplane.tailscale.com", "RunSSH": false, "RunWebClient": false, "WantRunning": true, "CorpDNS": true}\n' > $T/prefs.json &&
  echo '{}' > $T/serve.json && printf '[Service]\nEnvironment=AGENTBOX_TEST_TAILSCALE=%s/tailscale\n' $T > $RS/agentbox-rootd.service.d/60-workspace-phone.conf &&
  systemctl daemon-reload && systemctl restart agentbox-rootd.service && $B phone setup > $G/setup.out 2>&1; r=$?; rm -f $G/setup.out # it holds the token
  [ $r = 0 ] && [ "$(state)" = "ready " ] && systemctl is-active -q ntfy.service && for a in pt pc; do agent $a || exit 1; done
EOF
  pcheck "setup: root adds a throwaway approver, whose SSH key confirms a passkey of the software authenticator" <<'EOF'
GU=wu-$(date +%s) && echo $GU > $G/gu.name && rm -rf $KD $G/gu $G/gu.pub && install -d -o agentbox-approve -g agentbox-approve -m 0700 $KD &&
  ssh-keygen -q -t ed25519 -N "" -C workspace-gate-gu -f $G/gu < /dev/null && $B approver add --name $GU --pub "$(cat $G/gu.pub)" | grep -qF '"ok":true' &&
  $B passkey register --name $GU > $G/upk.json && fin -alg es256 -key "$KD/u1" "$(field $G/upk.json url)" > $G/upk.out && R1=$(field $G/upk.json regId) && echo $R1 > $G/r1 &&
  $B passkey confirm --json --reg-id "$R1" > $G/upc.json && printf %s "$(h "$(field $G/upc.json pending)")" | ssh-keygen -q -Y sign -n agentbox-approve-v1 -f $G/gu > $G/usig &&
  $B pending approve --id "$(field $G/upc.json pending)" < $G/usig | grep -qF '"ok":true' &&
  for _ in $(seq 50); do [ "$(pstate $R1)" = confirmed ] && exit 0; sleep 0.3; done; exit 1
EOF
  failed && die "the box setup failed; see $OUT and $LOG"

  # laptop_only ID: the waiting restore ID of agent pt, which asked after TN and TM, can't be approved from the phone
  laptop_only() {
    pcheck "  ... its ntfy message has no view link" <<EOF
for i in \$(seq 30); do ntfy_msgs $TN "agentbox: ask from pt" | grep -qF $1 && break; sleep 1; done; ntfy_msgs $TN "agentbox: ask from pt" | tee \$G/pt.ntfy
  grep -F $1 \$G/pt.ntfy | grep -q '^- '
EOF
    pcheck "  ... approve.sock's pending.get of it is not_found, and a valid assertion over its H is refused, the row unchanged, with no INTENT" <<EOF
printf '{"op":"pending.get","id":"%s"}\n' $1 > \$G/pg3 && [ "\$(approve \$G/pg3)" = '{"ok":false,"reason":"not_found"}' ] && b=\$(prow $1) && echo "row \$b" &&
  [ "\$b" = "pending - - 0" ] && [ "\$(assert -key \$KD/u1 -h "\$(h $1)" -box \$BOX $1)" = '{"ok":false,"reason":"refused"}' ] && [ "\$(prow $1)" = "\$b" ] && [ "\$(intents $1)" = 0 ]
EOF
    pcheck "  ... with an ALERT phone_ineligible" <<EOF
for i in \$(seq 40); do [ "\$(asum $TM phone_ineligible)" -ge 1 ] && break; sleep 5; done; [ "\$(asum $TM phone_ineligible)" -ge 1 ]
EOF
  }

  # --- B-G3.3: a phone approval of a tainted restore is refused ---
  P1=$(box "tnew pt") || :
  SP=$(box "taintself pt $P1 && put pt a one && snap pt $P1") || :
  TM=$(box 'echo $(($(date +%s) * 1000))') TN=$(box 'date +%s')
  box "put pt b two" || die "pt's file b"
  R3=$(box "restore pt $P1 $SP") || :
  pcheck "B-G3.3: a tainted task snapshots its workspace, recorded tainted; its restore asks on channel cli, snapshotTaint 1" <<EOF
cat \$G/restore.out; [ -n "$SP" ] && [ "\$(taint snap:$SP)" = 1 ] && [ -n "$R3" ] && [ "\$(chan \$G/restore.out)" = cli ] && [ "\$(bnd $R3 snapshotTaint)" = 1 ]
EOF
  laptop_only "$R3"

  # --- the same after a clear (#910): only the snapshot is tainted now ---
  WP=$(box "wsub pt") || :
  R5=$(box "tdone pt $P1 && runuser -u boxadmin -- \$B taint review pt </dev/null | sed -n 's/^pending \(pnd_[0-9A-Z]*\), expires .*/\1/p'") || :
  sign "$R5"
  hcheck "a clear: the task ends, a review of pt makes a pending clear, and the Mac's signature approves it" approved "$(submit "$R5")"
  vcheck "  ... and $WP is clean, while the snapshot is still tainted" <<EOF
waits $R5 executed && [ "\$(taint $WP) \$(taint snap:$SP)" = "0 1" ]
EOF
  P3=$(box "tnew pt") TM=$(box 'echo $(($(date +%s) * 1000))') TN=$(box 'date +%s') || :
  R6=$(box "restore pt $P3 $SP") || :
  pcheck "after a clear: a clean task's restore of that snapshot asks on channel cli, snapshotTaint 1" <<EOF
cat \$G/restore.out; [ -n "$R6" ] && [ "\$(taint task:$P3) \$(taint $WP)" = "0 0" ] && [ "\$(chan \$G/restore.out)" = cli ] && [ "\$(bnd $R6 snapshotTaint)" = 1 ]
EOF
  laptop_only "$R6"

  # --- control: a clean snapshot's restore, approved through the phone stand-in on the same box, runs ---
  P2=$(box "tnew pc") || :
  SC=$(box "put pc a one && snap pc $P2") || :
  TN=$(box 'date +%s')
  box "put pc b two" || die "pc's file b"
  R4=$(box "restore pc $P2 $SC") || :
  pcheck "control: a clean task's restore of its clean snapshot asks on channel cli_or_phone, and its ntfy message carries its view link https://<box>/#<id>" <<EOF
cat \$G/restore.out; [ -n "$R4" ] && [ "\$(taint snap:$SC)" = 0 ] && [ "\$(chan \$G/restore.out)" = cli_or_phone ] &&
  for i in \$(seq 30); do ntfy_msgs $TN "agentbox: ask from pc" | grep -qx "https://\$BOX/#$R4 .*$R4.*" && exit 0; sleep 1; done; exit 1
EOF
  pcheck "  ... the software authenticator approves it as approvald would, signed <approver>:pk:<credIdHash>; it waits unclaimed while its task runs" <<EOF
[ "\$(assert -key \$KD/u1 $R4)" = '{"ok":true}' ] && waits $R4 approved 30 && sleep 3 && [ "\$(rowst $R4)" = approved ] && [ "\$(intents $R4)" = 0 ] &&
  [ "\$(signer $R4)" = "\$(cat \$G/gu.name):pk:\$(credhash \$(cat \$G/r1))" ] && [ -e \$WS/pc/b ]
EOF
  pcheck "  ... once its task ends, the restore runs: executed, its INTENT signed by the passkey, b gone" <<EOF
tdone pc $P2 && waits $R4 executed 90 && [ ! -e \$WS/pc/b ] && [ "\$(intent $R4 signer)" = "\"\$(cat \$G/gu.name):pk:\$(credhash \$(cat \$G/r1))\"" ]
EOF
  vcheck "phone: the tasks stop; the audit chain verifies; no unit failed" <<EOF
\$B task stop --task $P3 >/dev/null; \$B audit verify && [ -z "\$(systemctl --failed --no-legend --plain)" ]
EOF
  ;;
room)
  [ -f "$VM/id_vm.pub" ] || die "no $VM/id_vm.pub: run install first"
  [ -n "${K:-}" ] || K=$(mktemp -d /tmp/agentbox-workspace.XXXXXX)
  up
  CHECKED=1
  copylib
  vcheck "setup: rootd starts tasks with no launch; agentboxd runs tasks as sh; a task of agent wf, which has 1 GiB of disk, wrote the file kept" <<'EOF'
setup && agent wf --disk-bytes 1073741824 && t=$(tnew wf) && [ -n "$t" ] && put wf kept one && tdone wf $t
EOF
  failed && die "the box setup failed; see $OUT and $LOG"
  TF=$(box "tnew wf") || :
  vcheck "room: a task of wf fills its disk: it can't write 1 MiB more" <<EOF
[ -n "$TF" ] && stuffs wf && ! swells wf 1M && tdone wf $TF
EOF
  U=$(box "\$B task undo --task $TF > \$G/undo.out; sed -n 's/.*\"pending\":\"\(pnd_[0-9A-Z]*\)\".*/\1/p' \$G/undo.out") || :
  S=$(box "bnd $U preRestore") || :
  vcheck "room: agentbox task undo of it names the snapshot that will keep the replaced files, and the command that removes it" <<EOF
cat \$G/undo.out; [ -n "$U" ] && [ -n "$S" ] && grep -qF 'in snapshot $S,' \$G/undo.out && grep -q ' agentbox snapshot remove --id $S\$' \$G/undo.out
EOF
  sign "$U"
  hcheck "room: signed on the Mac, the undo is approved" approved "$(submit "$U")"
  vcheck "  ... and runs: kept is the one file of the workspace, and wf still can't write 1 MiB" <<EOF
waits $U executed 90 && ls \$WS/wf && [ "\$(ls \$WS/wf)" = kept ] && ! swells wf 1M
EOF
  vcheck "  ... agentbox snapshot list says why: that snapshot, made for the undo of the task, alone holds more than 900 MiB, and wf can write less than 1" <<EOF
rm -f \$WS/wf/more; \$B snapshot list --agent wf | tee \$G/list.out
awk -v s=$S '\$1 == s && \$2 == "pre-restore" && \$7 > 900 && / of it alone, task $TF\$/ {a = 1} /^wf can write / && \$4 < 1 {b = 1} END {exit !(a && b)}' \$G/list.out
EOF
  vcheck "room: agentbox snapshot remove of it answers with the room, more than 900 MiB, and wf writes 512 MiB at once; the snapshot and its row are gone" <<EOF
\$B snapshot remove --id $S > \$G/remove.out && swells wf 512M; r=\$?; cat \$G/remove.out; [ \$r = 0 ] && [ ! -e \$AG/wf/snapshots/$S ] && [ -z "\$(srow $S)" ] &&
  python3 -c 'import json, sys; r = json.load(sys.stdin); sys.exit(not (r["ok"] and r["agent"] == "wf" and r["room"] > 900 << 20))' < \$G/remove.out
EOF
  vcheck "  ... the audit chain has its INTENT, an admin's, and then its RESULT" <<EOF
grep -hF '"name":"snapshot.remove"' \$AU/seg-*.jsonl | grep -F '"id":"$S"' | tee \$G/intent && [ "\$(grep -c '"origin":"admin"' \$G/intent)" = 1 ] &&
  op=\$(sed -n 's/.*"opId":"\(op_[0-9A-Z]*\)".*/\1/p' \$G/intent) && i=\$(at INTENT \$op) r=\$(at RESULT \$op) && echo "INTENT at \$i, RESULT at \$r" && [ "\$i" -gt 0 ] && [ "\$r" -gt "\$i" ]
EOF
  vcheck "room: with the start snapshot of the task removed too, the task has no undo" <<EOF
\$B snapshot remove --id \$(startsnap $TF) && ! \$B task undo --task $TF > \$G/undo2.out; cat \$G/undo2.out; grep -qF 'no start snapshot' \$G/undo2.out
EOF
  vcheck "room: the audit chain verifies; no unit failed" <<'EOF'
rm -f $WS/wf/more; $B audit verify && [ -z "$(systemctl --failed --no-legend --plain)" ]
EOF
  ;;
files)
  [ -f "$VM/id_vm.pub" ] || die "no $VM/id_vm.pub: run install first"
  F="$VM/workspace-files"
  rm -rf "$F" && mkdir -p "$F/src/docs/many" "$F/src/docs/empty" "$F/src/out" "$F/new/docs" "$F/back"
  head -c 200000000 /dev/urandom > "$F/src/big.bin" && ln "$F/src/big.bin" "$F/src/other.bin" && head -c 20000000 "$F/src/big.bin" > "$F/src/part.bin"
  echo one > "$F/src/docs/a note.txt"; echo two > "$F/src/docs/größe.txt"; echo three > "$F/new/docs/a note.txt"; echo four > "$F/src/out/agentbox-gate"
  printf '#!/bin/sh\necho ran\n' > "$F/src/docs/run.sh"; chmod 0755 "$F/src/docs/run.sh"; ln -s /etc/passwd "$F/src/link"; echo five > "$F/src/theirs"
  mkdir "$F/src/rules" && echo six > "$F/src/rules/AGENTS.md" && ln -s AGENTS.md "$F/src/rules/CLAUDE.md"
  i=0; while [ $i -lt 1000 ]; do i=$((i+1)); echo $i > "$F/src/docs/many/$i"; done
  # give AGENT [--replace]: what comes on stdin goes to agentbox workspace put; take AGENT PATH: that comes on stdout. What the box says is in
  # $F/said, and shown. says TEXT: it holds TEXT. sends FOLDER NAME...: this host's tar of those in $F/FOLDER
  give() { rc=0; hack/vm.sh ssh "$A workspace put --agent $*" > "$F/said" 2>&1 || rc=$?; cat "$F/said"; return $rc; }
  take() { hack/vm.sh ssh "$A workspace get --agent $1 '$2'" 2> "$F/said"; }
  says() { cat "$F/said"; grep -qF -- "$1" "$F/said"; }
  sends() { d=$1; shift; tar cf - -C "$F/$d" "$@"; }
  # refused TEXT [AGENT]: what comes on stdin is refused with TEXT
  refused() { ! give "${2:-wx}" && says "$1"; }
  # sums FOLDER: the lines that sha256sum prints for what is below it
  sums() { (cd "$1" && find . -type f | sed 's,^\./,,' | LC_ALL=C sort | tr '\n' '\0' | xargs -0 shasum -a 256); }
  up
  CHECKED=1
  copylib
  vcheck "setup: agents wx, whose workspace is clean and empty, and wy, which has 1 GiB of disk" <<'EOF'
agent wx && agent wy --disk-bytes 1073741824 && [ "$(taint $(wsub wx))" = 0 ] && [ -z "$(ls -A $WS/wx)" ]
EOF
  failed && die "the box setup failed; see $OUT and $LOG"

  puts() { sends src big.bin docs | give wx && says '1004 files are in the workspace of wx now, ' && says '  /workspace/big.bin' && says '  agentbox taint review wx'; }
  t=$(date +%s)
  hcheck "files: agentbox workspace put takes 200 MB in one file and a folder with 1,003 small ones from this host's tar, over ssh" puts
  log "files: that took $(($(date +%s) - t)) s"
  (cd "$F/src" && find big.bin docs -type f | LC_ALL=C sort | tr '\n' '\0' | xargs -0 shasum -a 256) > "$F/sums"
  { echo "cat > \$G/sums <<'SUMS'"; cat "$F/sums"; echo SUMS; cat <<'EOF'
cd $WS/wx && [ "$(wc -l < $G/sums) $(find . -type f | wc -l)" = "1004 1004" ] && sha256sum --quiet -c $G/sums && [ -z "$(find . ! -user ag-wx)" ] &&
  [ "$(stat -c %a docs docs/empty docs/run.sh docs/many/7 | tr '\n' ' ')" = "755 755 755 644 " ] &&
  runuser -u ag-wx -- sh -c '[ "$(sh docs/run.sh)" = ran ] && echo more >> docs/many/8 && rm docs/many/7 && rmdir docs/empty'
EOF
  } | vcheck "  ... each file holds the same bytes, and is the agent's: it can change and remove them"
  vcheck "  ... the workspace is tainted, and the audit chain has INTENT, TAINT and RESULT, in this order, the INTENT with the admin and the SHA-256 of all of it" <<EOF
[ "\$(taint \$(wsub wx))" = 1 ] && recs "\$(wsub wx)" "$(shasum -a 256 < "$F/sums" | cut -c1-64)" <<'PY'
import glob, json, sys
rows = [json.loads(l) for f in sorted(glob.glob(sys.argv[1] + "/seg-*.jsonl")) for l in open(f, encoding="utf-8", errors="replace")]
put = [r for r in rows if r["type"] == "INTENT" and r["body"].get("name") == "workspace.put"]
op = put[0]["body"] if put else {}
taint = [r for r in rows if r["type"] == "TAINT" and r["body"].get("source") == "workspace.put"]
end = [r for r in rows if r["type"] == "RESULT" and r["body"].get("opId") == op.get("opId")]
print(json.dumps(put + taint + end, indent=1))
args = op.get("args", {})
sys.exit(not ([len(put), len(taint), len(end)] == [1, 1, 1] and put[0]["seq"] < taint[0]["seq"] < end[0]["seq"] and op["origin"] == "admin" and op["chain"] == ["human:boxadmin"]
    and args["files"] == 1004 and args["names"] == ["big.bin", "docs"] and args["sha256"] == sys.argv[3] and taint[0]["body"]["subject"] == sys.argv[2] and end[0]["body"]["status"] == "executed"))
PY
EOF

  # --- what is refused changes nothing ---
  vcheck "setup: the agent makes two links out of its workspace, one of them to a file of the agent wy" <<'EOF'
put wy private.txt "a secret of wy" && runuser -u ag-wx -- ln -s $WS/wy/private.txt $WS/wx/theirs && runuser -u ag-wx -- ln -s /etc $WS/wx/out &&
  looks wx > $G/before && looks wy > $G/beforey && wc -l $G/before
EOF
  again() { sends src big.bin docs | refused "/workspace/big.bin is there already, so nothing was put. With --replace the new file takes its place"; }
  hcheck "files: the same once more is refused: the name is taken" again
  alink() { sends src link | refused "link is a link, and the box takes only files and folders."; }
  hcheck "files: a link is refused" alink
  below() { sends src out/agentbox-gate | refused "nothing was put, since at /workspace/out/agentbox-gate the workspace has something else: a link,"; }
  hcheck "files: a file below the link that the agent made is refused" below
  over() { sends src theirs | refused "nothing was put, since at /workspace/theirs the workspace has something else: a link," && ! sends src theirs | give "wx --replace"; }
  hcheck "files: a file with the name of the agent's other link is refused, with --replace too" over
  zipped() { tar czf - -C "$F/src" part.bin | refused "what came is no tar archive."; }
  hcheck "files: a compressed archive is refused" zipped
  none() { refused "nothing came. If tar printed an error on your laptop, that is why" < /dev/null; }
  hcheck "files: a put that gets nothing is refused" none
  short() { sends src other.bin | head -c 100000000 | refused "the archive ends in the middle of other.bin, so nothing was put."; }
  hcheck "files, by accident: an archive that ends after 100 of its 200 MB is refused" short
  vcheck "  ... after all seven the workspace is as it was, and nothing came through the links" <<'EOF'
looks wx | diff $G/before - && looks wy | diff $G/beforey - && [ ! -e /etc/agentbox-gate ]
EOF

  # --- an ssh that dies in the middle of a put, then rootd ---
  mkfifo "$F/pipe"
  { sends src other.bin | { head -c 100000000; sleep 25; } > "$F/pipe"; } &
  hack/vm.sh ssh "$A workspace put --agent wx" < "$F/pipe" >> "$LOG" 2>&1 &
  p=$!
  vcheck "setup: 90 MB of a file have come, which has no name yet" <<'EOF'
within 60 holdsopen "$(mainpid)" "$WS/wx/*(deleted)" 90000000
EOF
  kill -KILL $p; wait $p || :
  vcheck "files, by accident: the ssh of a put is killed: rootd lets go of what has come, and the workspace is as it was" <<'EOF'
within 60 lets "$(mainpid)" "$WS/wx/*(deleted)" && looks wx | diff $G/before -
EOF
  { rc=0; sends src other.bin | { head -c 100000000; sleep 25; cat; } | give wx > "$F/killed" 2>&1 || rc=$?; echo "exit $rc" >> "$F/killed"; } &
  p=$!
  vcheck "files, by accident: rootd is killed once 90 MB of a file have come, and starts again" <<'EOF'
p=$(mainpid) && within 60 holdsopen $p "$WS/wx/*(deleted)" 90000000 && kill -KILL $p && within 60 restarted $p
EOF
  wait $p || :
  ends() { cat "$1"; grep -qF -- "$2" "$1" && grep -qx "exit 1" "$1"; }
  hcheck "  ... the command ends with an error" ends "$F/killed" "workspace put: rootd has ended the call: "
  vcheck "  ... and the workspace is as it was" <<'EOF'
looks wx | diff $G/before -
EOF
  after() { sends src other.bin | give wx && says '1 file is in the workspace of wx now, 200000000 bytes:' && ! says 'tainted'; }
  hcheck "  ... and the same put works, and says no more that it taints" after
  replaces() { sends new docs | give "wx --replace" && says '1 file is in the workspace of wx now, 6 bytes:'; }
  hcheck "files: with --replace a file takes the place of the one with its name" replaces
  vcheck "  ... and the rest of the folder stays" <<'EOF'
[ "$(cat "$WS/wx/docs/a note.txt")" = three ] && [ "$(ls $WS/wx/docs/many | wc -l)" = 999 ]
EOF

  # --- and back ---
  box "cd \$WS/wx && find . -type f | sed 's,^\./,,' | LC_ALL=C sort | tr '\n' '\0' | xargs -0 sha256sum" > "$F/sums"
  gets() { take wx . | tar xf - -C "$F/back" && says "the box has sent 1004 files, " && says "the workspace is tainted" && says "  /workspace/out" && says "  /workspace/theirs"; }
  t=$(date +%s)
  hcheck "files: agentbox workspace get brings the whole workspace back, 400 MB, and names the two links that it leaves out" gets
  log "files: that took $(($(date +%s) - t)) s"
  same() { sums "$F/back" > "$F/got" && wc -l "$F/got" && cmp "$F/sums" "$F/got" && [ "$(ls "$F/back" | tr '\n' ' ')" = "big.bin docs other.bin " ] && [ -x "$F/back/docs/run.sh" ]; }
  hcheck "  ... each file holds the same bytes" same
  nolink() { [ -z "$(take wx out/passwd)" ] && says "/workspace/out is no folder, and the box follows no link" && [ -z "$(take wx out)" ] && says "/workspace/out is a link, and the box follows none" &&
    [ -z "$(take wx theirs)" ] && says "/workspace/theirs is a link, and the box follows none" && [ -z "$(take wx ../wy/private.txt)" ] && says "the path must be one in the workspace" &&
    ! hack/vm.sh ssh "$A workspace show --agent wx theirs" > "$F/said" 2>&1 && says "/workspace/theirs is a link, and the box follows none"; }
  hcheck "files: no get and no show leaves the workspace, by one of the agent's links or by .." nolink
  shows() { hack/vm.sh ssh "$A workspace show --agent wx 'docs/a note.txt'" | grep -qx three && hack/vm.sh ssh "$A workspace show --agent wx" | tee "$F/list" &&
    grep -qx 'file      200000000  big.bin' "$F/list" && grep -qx 'folder               docs' "$F/list" && grep -qx 'link                 out' "$F/list"; }
  hcheck "files: agentbox workspace show prints a text and lists a folder" shows
  rules() { tar chf - -C "$F/src" rules | give wx && says '2 files are in the workspace of wx now, 8 bytes:'; }
  hcheck "files: a folder with a link beside its own file gets in with tar chf -" rules
  vcheck "  ... as two files of their own" <<'EOF'
cd $WS/wx/rules && stat -c '%F %h %U' * && [ "$(stat -c '%F %h %U' * | sort -u)" = "regular file 1 ag-wx" ] && [ "$(cat AGENTS.md CLAUDE.md | tr '\n' ' ')" = "six six " ]
EOF
  { take wx big.bin | { head -c 1000000 > /dev/null; sleep 25; cat > /dev/null; }; } &
  p=$!
  vcheck "files, by accident: rootd is killed while it sends a file, and starts again" <<'EOF'
p=$(mainpid) && within 60 holdsopen $p $WS/wx/big.bin 1 && kill -KILL $p && within 60 restarted $p
EOF
  wait $p || :
  hcheck "  ... the command says that what tar has written isn't all" says "So what tar has written isn't all, and its last file may be cut short"

  # --- an agent at its disk limit ---
  vcheck "setup: wy fills its disk" <<'EOF'
stuffs wy && looks wy > $G/before
EOF
  full() { sends src part.bin | refused "the disk limit of the agent is too small for this, or the box's disk is full, so nothing was put" wy; }
  hcheck "files, by accident: a put into a full disk is refused" full
  vcheck "  ... and nothing is there" <<'EOF'
looks wy | diff $G/before - && runuser -u ag-wy -- rm $WS/wy/log.1
EOF
  fits() { sends src part.bin | give wy && says '1 file is in the workspace of wy now, 20000000 bytes:'; }
  hcheck "  ... and it works once the agent has removed 64 MiB" fits
  vcheck "files: the audit chain verifies; no unit failed" <<'EOF'
$B audit verify && [ -z "$(systemctl --failed --no-legend --plain)" ]
EOF
  rm -rf "$F" ;;
*) die "unknown stage $s (install, release, hold, restore, phone, room, files)" ;;
esac; done
[ -n "${CHECKED:-}" ] || exit 0
! failed || die "workspace gate failed; see $OUT and $LOG"
log "workspace gate: all checks passed"
