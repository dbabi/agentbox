#!/bin/sh
# Kernel floor gate (#116, milestone 7; ARCHITECTURE.md §3.3 Updates and Fallback, §15 row 11-12) on the local QEMU VM,
# UEFI (the default, the host's arch) or bios (amd64). Agent uk's tasks are real ones, each a sleep on the image that the box built (#970).
#   hack/kernel-gate.sh [uefi|bios] [install|index|fallback|lag ...]   default: install fallback lag (m7-kernel)
# install   hack/gate.sh none: the unattended install and the release pipeline, then setup: the test hooks and agent uk. gen-1
#           has two kernels, the ISO's and the newer one that the install took from Ubuntu's updates. setup alone does its
#           part again on an installed box.
# index     with no test index, a maint run records the kernel that Ubuntu's own resolute-security index names, as curl reads
#           it there, and alerts nothing. The refresh needs Tailscale's repository (hack/preflight.sh), so this block isn't in
#           the default: m7-kernel-index runs it.
# fallback  a boot of gen-1's older kernel, which is neither the committed entry nor a trial's, runs no agent: task new,
#           rootd's task.start and attach get kernel_stale, with one ALERT kernel_floor and one ntfy alert. Once it is the
#           committed entry it runs them: the ISO's kernel is at this release's own floor. A floor raised past it
#           (AGENTBOX_TEST_KERNEL_FLOOR) stops new agents at once, and the trial of a unit's change, on the newer kernel,
#           runs them. Health never commits that trial, so the boot deadline falls back: agents stay stopped, and one ALERT
#           and one ntfy alert name the entry and why. The next change commits. A rollback to gen-1, left with only its old
#           kernel, gets FLOOR_NEVER{kernel_floor} for an agent's ask, boxadmin's os plan and root's os apply, with no row,
#           lock, INTENT or generation; with its newer kernel back it asks for a signature.
# lag       a resolute-security index that the gate signs in the VM (AGENTBOX_TEST_KERNEL_INDEX), served on the VM's own
#           127.0.0.53, names a kernel newer than any here. The clock then steps on, with an index of that day each time: day
#           6 alerts nothing; day 8 sends one ALERT kernel_stale{days: 8} and one ntfy alert, and a task still starts; on day
#           15 task new, task.start and attach get kernel_stale, naming agentbox os update, while day 8's task still
#           runs. kernel.stale_deny_days at 90 lets tasks start again. An index 8 days old sends one ALERT lists_stale{days:
#           8} and one ntfy alert. The clock goes back at the end.
# fallback's maint run and all of lag have no DNS: a maint run refreshes the release's lists too, Tailscale's among them, and
# a network may block that host. So neither block needs the internet.
# PASS/FAIL/ENV lines go to .vm/kernel-gate.txt, command output to .vm/kernel-gate.log; exit 1 on any FAIL or ABORT, and 3
# before the install where index can't reach that repository. AGENTBOX_VM_ID and AGENTBOX_ISO_DIR pass through to vm.sh and
# gate.sh. DEADLINE is the boot deadline in seconds (default 180). Test VMs only (password "x").
set -eu
ROOT=$(cd "$(dirname "$0")/.." && pwd)
cd "$ROOT"
VM="$ROOT/.vm"
BOOT=uefi; case ${1:-} in uefi|bios) BOOT=$1; shift ;; esac
TAG=none; [ "$BOOT" = uefi ] || TAG=none-bios
[ $# -gt 0 ] || set -- install fallback lag
DEADLINE=${DEADLINE:-180}
OUT="$VM/kernel-gate.txt" LOG="$VM/kernel-gate.log"
N=/var/lib/agentbox/kernel-gate # the box half's dir
mkdir -p "$VM"
: > "$OUT"
! command -v caffeinate >/dev/null || { caffeinate -i -w $$ & }
log() { printf '%s %s\n' "$(date +%H:%M:%S)" "$*" | tee -a "$OUT"; }
die() { log "ABORT $*"; exit 1; }
root() { { echo x; cat; } | hack/vm.sh ssh 'sudo -S -p "" sh -s'; } # stdin: a script run as root on the VM
bootid() { hack/vm.sh ssh cat /proc/sys/kernel/random/boot_id 2>/dev/null || :; }
running() { q=$(cat "$VM/qemu.pid" 2>/dev/null) && kill -0 "$q" 2>/dev/null; } # QEMU deletes the file as it ends
# wait_boot SECONDS: until SSH answers from another boot than the last one it saw, b, and that boot has finished
b=none
wait_boot() {
  end=$(( $(date +%s) + $1 ))
  while :; do now=$(bootid); [ -n "$now" ] && [ "$now" != "$b" ] && break; [ "$(date +%s)" -lt $end ] || return 1; sleep 3; done
  b=$now
  echo 'timeout 300 systemctl is-system-running --wait' | root >>"$LOG" 2>&1 || :
}
up() { running || { hack/vm.sh boot >>"$LOG" 2>&1 & }; b=none; wait_boot 900 || die "no SSH (see $VM/boot-*.log)"; }
reboot_vm() { echo 'systemctl reboot' | root >/dev/null 2>&1 || :; }
# shellcheck source=hack/preflight.sh
. hack/preflight.sh
case " $* " in *" index "*) tsrepo ;; esac # the kernel step reads the gate's own index with a unit of its own
# vcheck NAME: stdin runs as root on the VM, after the box half's helpers; PASS if it exits 0
vcheck() {
  echo "== $1" >>"$LOG"
  if { echo ". $N/lib.sh"; cat; } | root >>"$LOG" 2>&1; then log "PASS $1"; else log "FAIL $1"; fi
}

# setup: the drop-ins and the unit are in /etc, which each build clones. What the blocks keep across a reboot is in N, which
# the generations share. Health holds a trial's commit while N/hold/commit stands.
setup() {
  up
  { echo "DEADLINE=$DEADLINE"; cat <<'EOF'; } | root >>"$LOG" 2>&1 || die "setup failed (see $LOG)"
set -e
N=/var/lib/agentbox/kernel-gate
mkdir -p $N/hold && chmod 0700 $N
env_() { u=$1; shift; mkdir -p /etc/systemd/system/$u.d; { echo '[Service]'; printf 'Environment=%s\n' "$@"; } > /etc/systemd/system/$u.d/50-kernel-gate.conf; }
env_ agentboxd.service AGENTBOX_TEST_CLI=sh
env_ agentbox-health.service AGENTBOX_TEST_OS_HOLD=$N/hold
env_ agentbox-boot-deadline.service AGENTBOX_BOOT_DEADLINE_SEC=$DEADLINE
printf '%s\n' '[Unit]' 'Description=kernel gate: a unit to change' '[Service]' Type=oneshot RemainAfterExit=yes ExecStart=/bin/true \
  '[Install]' WantedBy=multi-user.target > /etc/systemd/system/gate-kernel.service
cat > $N/lib.sh <<'LIB'
cd /
M=/var/lib/agentbox B=$M/current/bin/agentbox N=$M/kernel-gate
hold() { touch "/var/lib/agentbox/kernel-gate/hold/$1"; }
nohold() { rm -f /var/lib/agentbox/kernel-gate/hold/*; }
q() { python3 -c "import sqlite3,sys; r=sqlite3.connect(\"file:\"+sys.argv[1]+\"?mode=ro\",uri=True).execute(sys.argv[2],sys.argv[3:]).fetchone(); print(\"\" if r is None else r[0])" "$@"; }
sq() { q $M/rootd.db "$@"; }
row() { sq "select state || ' ' || coalesce(reason, '') || ' ' || coalesce(result, '') from pending where id=?" "$(cat $N/$1)"; }
# within SECONDS CMD ARGS: until CMD succeeds, for at most SECONDS
within() { e=$(( $(date +%s) + $1 )); shift; until "$@"; do [ "$(date +%s)" -lt $e ] || return 1; sleep 1; done; }
is() { [ "$(row "$1")" = "$2" ]; }
# ends NAME SECONDS ROW: NAME's row ends as ROW within SECONDS
ends() { within $2 is "$1" "$3"; r=$?; echo "$1: $(row $1)"; return $r; }
jl() { journalctl --no-pager -o cat "$@"; }
running() { g=$(findmnt -no FSROOT /); echo "${g#/@}"; } # the booted generation
booted() { echo "agentbox-$(running)-$(uname -r)"; }
committed() { cat /bootpart/agentbox/committed; }
entry() { echo "agentbox-$(cat $N/m)-$(newest)"; } # a trial's: its generation, and that one's newest kernel
gens() { { ls /bootpart/agentbox/gens; btrfs subvolume list / | sed -n 's/.* path @\(gen-[0-9]*\)$/\1/p'; } | sort -uV | xargs; }
unarmed() { ge=$(grub-editenv /bootpart/grub/grubenv list) && ! echo "$ge" | grep '^next_entry=.' && [ ! -e $M/os/pending.json ]; }
# idle: nothing of an OS change is left: the lock is free, and no unit builds, arms, commits or fetches
idle() { [ -z "$(sq 'select op from os_lock')" ] && [ -z "$(systemctl list-units --no-legend --plain 'osbuild-apply@*' 'osbuild-fetch@*' 'gen-*.scope')" ]; }
# marks: what a refused request must leave as it was
marks() { sq "select (select count(*) from pending) || ' rows, ' || (select count(*) from os_lock) || ' locks, the last generation is gen-' || last from gen_counter"; cat $M/audit/*.jsonl | grep '"type":"INTENT"' | grep -c '"name":"os\.' || :; gens; }
# the kernels of the generation that fallback starts from, by its boot dir: oldest is the ISO's, newest the newest
newest() { head -n 1 $N/ks; }
oldest() { tail -n 1 $N/ks; }
# hook VAR=VALUE: rootd runs with that test hook of this gate's, or with none
hook() {
  d=/etc/systemd/system/agentbox-rootd.service.d; mkdir -p $d; rm -f $d/60-kernel-gate.conf
  [ $# = 0 ] || printf '%s\n' '[Service]' "Environment=$1" > $d/60-kernel-gate.conf
  systemctl daemon-reload && restart
}
# restart: rootd starts again as after a crash, alone. A plain systemctl restart would end every running task (#218)
restart() { p=$(rootpid); systemctl kill -s KILL agentbox-rootd.service && within 60 again $p; }
rootpid() { systemctl show -P MainPID agentbox-rootd.service; }
again() { [ "$(rootpid)" != 0 ] && [ "$(rootpid)" != "$1" ] && $B gate list >/dev/null 2>&1; }
# maint: a maint run whose kernel step could tell which kernel is newest
maint() { $B maint > $N/maint.out; r=$?; cat $N/maint.out; [ $r = 0 ] && grep -q '"kernel":"checked"' $N/maint.out; }
# offline: the box resolves no name, until online or its next boot. So a maint run asks no host for the release's lists, and
# their refresh fails at once
nic() { ip -o route show default | awk '{print $5; exit}'; }
offline() { resolvectl dns "$(nic)" '' && resolvectl flush-caches && ! getent hosts archive.ubuntu.com; }
online() { resolvectl revert "$(nic)"; }
# nofence OUT CMD: CMD < $N/in > OUT 2>&1, with its exit status, and again while the quota fence, which a snapshot's delete
# raises for a while (#230), is what refuses it
nofence() {
  o=$1 e=$(( $(date +%s) + 300 )); shift
  until "$@" < $N/in > $o 2>&1; do r=$?; grep -qE 'quota_fence|qgroups are inconsistent' $o && [ "$(date +%s)" -lt $e ] || return $r; sleep 2; done
}
# new NAME: a task of uk's that sleeps for 2 h, with its id in $N/NAME
new() {
  echo "sleep 7200" > $N/in; nofence $N/new.out $B task new --agent uk --cli sh --deadline 2h
  cat $N/new.out; sed -n 's/.*"task":"\(task_[0-9A-Z]*\)".*/\1/p' $N/new.out > $N/$1; [ -s $N/$1 ]
}
unit() { systemctl --user -M ag-uk@ is-active "agentbox-task-$(cat $N/$1).service"; }
alive() { unit $1 && [ "$(sq 'select ended_at is null from task_registry where task=?' "$(cat $N/$1)")" = 1 ]; } # NAME's task runs
starts() { new $1 && within 30 alive $1; }
line() { u=$1; shift; install -m 0644 $N/line.py /run/kernel-gate-line.py; runuser -u $u -- python3 /run/kernel-gate-line.py "$@"; }
# refused WHY: task new, the task.start that agentboxd sends rootd, and attach each say WHY, and nothing starts
refused() {
  n=$(sq 'select count(*) from task_registry')
  t=$(python3 -c 'import random; print("task_0" + "".join(random.choice("0123456789ABCDEFGHJKMNPQRSTVWXYZ") for _ in range(25)))')
  new no && return 1; grep '"reason":"kernel_stale"' $N/new.out | grep -qF "$1" || return 1
  line agentbox /run/agentbox-rootd/rootd.sock "{\"op\":\"task.start\",\"task\":\"$t\",\"agent\":\"uk\",\"origin\":\"daemon\"}" > $N/start.out; cat $N/start.out
  grep '"reason":"kernel_stale"' $N/start.out | grep -qF "$1" || return 1
  : > $N/in; nofence $N/attach.out $B attach --agent uk --cli bash && return 1; cat $N/attach.out
  grep -qF "$1" $N/attach.out && [ "$(sq 'select count(*) from task_registry')" = "$n" ]
}
# mark: the kernel step's alerts so far, up to a new second, as ntfy's cache has whole ones. heard: its ALERTs since then, one
# a line. told N TEXT: since then ntfy got N of its alerts, which say TEXT. alerted TEXT WORDS...: one ALERT, whose record
# holds each of WORDS, and one ntfy alert, TEXT; the second between gives the other outbox its time
kernel_alerts() { cat $M/audit/*.jsonl | grep '"type":"ALERT"' | grep -e '"reason":"kernel_stale"' -e '"reason":"kernel_floor"' -e '"reason":"lists_stale"'; }
mark() { sleep 1; kernel_alerts | wc -l > $N/heard; date +%s > $N/since; }
heard() { kernel_alerts | tail -n +$(( $(cat $N/heard) + 1 )); }
told() { [ "$(q /var/lib/ntfy/cache.db "select count(*) || ' ' || coalesce(sum(instr(message, ?) = 1), 0) from messages where topic=? and title='agentbox: kernel' and time>=?" "$2" "$(cat $M/control/ntfy/alerts.topic)" "$(cat $N/since)")" = "$1 $1" ]; }
alerted() {
  within 60 told 1 "$1"; r=$?; shift; sleep 1; heard > $N/heard.out; cat $N/heard.out; [ $r = 0 ] && [ "$(wc -l < $N/heard.out)" = 1 ] || return 1
  for w; do grep -qF "$w" $N/heard.out || { echo "no $w"; return 1; }; done
}
quiet() { sleep 5; [ -z "$(heard)" ] && told 0 ""; }
# floored WHY: this boot's alerts that no agent runs on it, for WHY
floored() { alerted "Agents are stopped: $1" '"reason":"kernel_floor"' "\"entry\":\"$(booted)\"" "\"why\":\"$1\""; }
# ask NAME METHOD PARAMS: a new task of uk's sends METHOD; the reply lands in $N/ask.out, and it needs a signature
ask() {
  new $1 || return 1
  line ag-uk /run/agentbox-gate/t/$(cat $N/$1)/gate.sock "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"$2\",\"params\":$3}" > $N/ask.out
  echo "$2 $3: $(cat $N/ask.out)"; grep -q '"code":"NEEDS_SIGNATURE"' $N/ask.out
}
never() { grep -q '"code":"FLOOR_NEVER"' $N/ask.out && grep -q '"what":"kernel_floor"' $N/ask.out; }
# apply NAME WORDS: root's os apply WORDS --no-reboot, with its exit status; NAME's row and its generation are in $N/NAME and
# $N/m
apply() {
  n=$1 r=0; shift
  $B os apply "$@" --no-reboot > $N/$n.out 2>&1 || r=$?
  cat $N/$n.out; sed -n 's/^\(pnd_[0-9A-Z]*\) [a-z ]* gen-[0-9]*$/\1/p' $N/$n.out > $N/$n; sed -n 's/^pnd_[0-9A-Z]* [a-z ]* \(gen-[0-9]*\)$/\1/p' $N/$n.out > $N/m
  [ $r = 0 ] && [ -s $N/$n ] && [ -s $N/m ]
}
# flip: the other change of gate-kernel.service than the last that committed
flip() { [ "$(systemctl show -P UnitFileState gate-kernel.service)" = disabled ] && echo enable || echo disable; }
LIB
cat > $N/line.py <<'P'
import socket, sys
c = socket.socket(socket.AF_UNIX)
c.settimeout(90)
c.connect(sys.argv[1])
c.sendall(sys.argv[2].encode() + b"\n")
b = b""
while not b.endswith(b"\n"):
    d = c.recv(65536)
    if not d:
        break
    b += d
sys.stdout.write(b.decode())
P
. $N/lib.sh
nohold
hook; systemctl restart agentboxd.service
$B agent list | grep -q '"name":"uk"' || $B agent add --name uk >/dev/null
i=0; until $B status | grep -q "^  agents: .*\"uk\""; do i=$((i+1)); [ $i -lt 600 ] || exit 1; sleep 1; done # its copy of the image
EOF
  log "PASS setup: the hooks and agent uk"
}

for s; do case $s in
install)
  OWN_IMAGE=1 hack/gate.sh none "$BOOT" >>"$LOG" 2>&1 || die "hack/gate.sh none $BOOT failed; see $VM/gate-$TAG.txt"
  log "PASS install: hack/gate.sh none (install, release pipeline, firstboot, reconcile, no failed units)"
  setup ;;
setup) setup ;;
index)
  up
  vcheck "index: with no test index, a maint run refreshes the lists and records the one kernel that Ubuntu's resolute-security index names, as curl reads it there" <<'EOF'
nohold; hook && mark && maint && grep -q '"lists":"refreshed"' $N/maint.out || exit 1
m=http://archive.ubuntu.com/ubuntu; [ "$(dpkg --print-architecture)" = amd64 ] || m=http://ports.ubuntu.com/ubuntu-ports
k=$(curl -fsS -m 120 $m/dists/resolute-security/main/binary-$(dpkg --print-architecture)/Packages.gz | gunzip | awk '/^Package: /{p=$2} p=="linux-image-generic" && /^Depends: /' | grep -o 'linux-image-[0-9][0-9.-]*-generic')
seen=$(sq "select group_concat('linux-image-' || version || '-' || flavor) from kernel_seen"); echo "Ubuntu: $k; kernel_seen: $seen"; [ -n "$k" ] && [ "$seen" = "$k" ]
EOF
  vcheck "  ... with no alert: a task starts, and status gives the Date of the lists" <<'EOF'
quiet && starts index && $B status > $N/status.out; cat $N/status.out; grep -qx "  agents: may start" $N/status.out && grep -qx "  lists: 20[0-9-]*T[0-9:]*Z" $N/status.out
EOF
  ;;
fallback)
  up
  vcheck "fallback: the running generation has the ISO's kernel and a newer one, which runs and is committed, and a task starts" <<'EOF'
nohold; hook; mark; running > $N/g; ls /bootpart/agentbox/gens/$(running) | sed -n 's/^vmlinuz-//p' | sort -rV > $N/ks; cat $N/ks
[ "$(wc -l < $N/ks)" -ge 2 ] && [ "$(uname -r)" = "$(newest)" ] && [ "$(booted)" = "$(committed)" ] && starts first && quiet
EOF
  vcheck "  ... GRUB is told to boot its older kernel once" <<'EOF'
cd /boot/grub && cp grubenv grubenv.new && grub-editenv grubenv.new set next_entry=agentbox-$(cat $N/g)-$(oldest) && sync grubenv.new && mv grubenv.new grubenv && sync .
EOF
  reboot_vm
  wait_boot 900 || die "fallback: no SSH after the reboot into the older kernel"
  vcheck "a boot that is neither the committed entry nor a trial's: task new, task.start and attach get kernel_stale, saying so" <<'EOF'
[ "$(booted)" = "agentbox-$(cat $N/g)-$(oldest)" ] && [ "$(committed)" = "agentbox-$(cat $N/g)-$(newest)" ] && refused "the box booted $(booted), not the committed $(committed): no agent starts on this boot"
EOF
  vcheck "  ... with one ALERT kernel_floor, which names the entry and why, and one ntfy alert" <<'EOF'
floored "the box booted $(booted), not the committed $(committed)"
EOF
  vcheck "  ... made the committed entry, that boot starts agents: the ISO's kernel is at this release's own floor" <<'EOF'
booted > /bootpart/agentbox/committed && update-grub && grub-editenv /boot/grub/grubenv set saved_entry=$(booted) && sync && mark && starts iso && restart && quiet
$B status > $N/status.out; cat $N/status.out; grep -qx "  floor: $(oldest | sed 's/-generic$//')" $N/status.out && grep -qx "  agents: may start" $N/status.out
EOF
  vcheck "a floor raised past that kernel stops new agents at once, with one alert, and the task that runs keeps running" <<'EOF'
v=$(oldest | sed 's/-generic$//'); echo "${v%-*}-$(( ${v##*-} + 1 ))" > $N/floor; mark; hook AGENTBOX_TEST_KERNEL_FLOOR=$(cat $N/floor)
w="kernel $(oldest) is below this release's floor $(cat $N/floor)"; echo "$w" > $N/why; refused "$w: no agent starts until agentbox os update installs Ubuntu's newest" && floored "$w" && alive iso
EOF
  vcheck "root's change of a unit builds a generation, whose trial is armed; health's commit is held" <<'EOF'
mark; hold commit; gens > $N/gens; apply fall unit $(flip) gate-kernel.service
EOF
  reboot_vm
  wait_boot 900 || die "fallback: no SSH after the change's reboot"
  vcheck "  ... the trial runs the newer kernel, at or above the floor: a task starts before it is committed, with no alert" <<'EOF'
[ "$(booted)" = "$(entry)" ] && [ "$(committed)" != "$(entry)" ] && [ -e $M/os/pending.json ] && starts trial && quiet
EOF
  wait_boot $((DEADLINE + 600)) || die "fallback: the boot deadline never rebooted the trial"
  vcheck "the fallback boot is below the floor: task new, task.start and attach get kernel_stale, naming agentbox os update" <<'EOF'
nohold; jl -b -1 -u agentbox-boot-deadline.service | grep -F "$(entry) is not committed; rebooting into the committed generation" || exit 1
[ "$(booted)" = "agentbox-$(cat $N/g)-$(oldest)" ] && [ "$(booted)" = "$(committed)" ] && refused "$(cat $N/why): no agent starts until agentbox os update installs Ubuntu's newest"
EOF
  vcheck "  ... with one ALERT kernel_floor, which names the entry and why, and one ntfy alert, also after rootd's restart and a maint run" <<'EOF'
floored "$(cat $N/why)" && restart && offline && $B maint && online && sleep 5 && floored "$(cat $N/why)"
EOF
  vcheck "  ... the change's row ends failed EFFECT_FAILED, with nothing left of its generation, and status says why agents are stopped" <<'EOF'
ends fall 300 "failed EFFECT_FAILED " && within 300 idle && unarmed && [ "$(gens)" = "$(cat $N/gens)" ] || exit 1
$B status > $N/status.out; cat $N/status.out; grep -qxF "  agents: $(cat $N/why): no agent starts until agentbox os update installs Ubuntu's newest" $N/status.out && grep -qx "  floor: $(cat $N/floor)" $N/status.out
EOF
  vcheck "the way out: root's next change boots the newer kernel" <<'EOF'
mark; apply out unit $(flip) gate-kernel.service
EOF
  reboot_vm
  wait_boot 900 || die "fallback: no SSH after the second change's reboot"
  vcheck "  ... it commits, and agents start" <<'EOF'
systemctl start --no-block agentbox-health.service; g=$(cat $N/m)
ends out 240 "executed  {\"gen\":${g#gen-}}" && [ "$(booted)" = "$(entry)" ] && [ "$(committed)" = "$(entry)" ] && within 300 idle && unarmed && starts out_ && quiet
EOF
  # Kernels reads the boot dir's vmlinuz-* names, so a renamed one is no kernel of the generation's
  vcheck "a rollback to the older generation, left with only its old kernel: FLOOR_NEVER{kernel_floor} for an agent's ask, boxadmin's os plan and root's os apply" <<'EOF'
g=$(cat $N/g) d=/bootpart/agentbox/gens/$(cat $N/g); mv $d/vmlinuz-$(newest) $d/gate-vmlinuz && marks > $N/marks && cat $N/marks
ask no_ os.rollback "{\"gen\":${g#gen-}}" && exit 1; never || exit 1
for w in boxadmin root; do
  line $w /run/agentbox-rootd/rootd-admin.sock "{\"op\":\"os.plan\",\"target\":\"os.rollback\",\"args\":{\"gen\":${g#gen-}}$([ $w = boxadmin ] || echo ',"now":true')}" > $N/ask.out; echo "$w: $(cat $N/ask.out)"; never || exit 1
done
o=$($B os apply rollback $g --no-reboot 2>&1) && exit 1; echo "$o"; echo "$o" | grep -F "FLOOR_NEVER" | grep -qF "$g: $(cat $N/why)"
EOF
  vcheck "  ... none left a row, a lock, an INTENT or a generation" <<'EOF'
marks | tee /dev/stderr | diff $N/marks -
EOF
  vcheck "  ... with its newer kernel back, the same ask waits for a signature" <<'EOF'
g=$(cat $N/g) d=/bootpart/agentbox/gens/$(cat $N/g); mv $d/gate-vmlinuz $d/vmlinuz-$(newest) && ask yes os.rollback "{\"gen\":${g#gen-}}"
EOF
  vcheck "no unit failed, fwcheck passes, and the audit chain verifies" <<'EOF'
hook; ! systemctl --failed --no-legend --plain | grep . && $B fwcheck && $B audit verify
EOF
  ;;
lag)
  up
  # the index is served on 127.0.0.53: the one loopback address that a lists unit may reach (osplan.Props), and one that no
  # other machine can. publish signs with a key made here, for a Date that the next step's clock will be at
  { cat <<'EOF'; } | root >>"$LOG" 2>&1 || die "lag: could not make the signed index (see $LOG)"
set -e
cat >> /var/lib/agentbox/kernel-gate/lib.sh <<'LIB'
W=/run/gate-index D=$W/ubuntu/dists/resolute-security K=7.0.0-99
# publish DAYS: the index, dated DAYS from now
publish() {
  a=$(dpkg --print-architecture); p=main/binary-$a/Packages; mkdir -p $D/main/binary-$a
  printf '%s\n' 'Package: linux-image-generic' 'Source: linux-meta' "Version: $K.99" "Architecture: $a" "Depends: linux-image-$K-generic, linux-modules-$K-generic, linux-firmware" \
    "Filename: pool/main/l/linux-meta/linux-image-generic_$K.99_$a.deb" 'Size: 1' "SHA256: $(printf x | sha256sum | cut -d' ' -f1)" '' > $D/$p
  { printf '%s\n' 'Origin: kernel gate' 'Suite: resolute-security' 'Codename: resolute' "Date: $(LC_ALL=C date -u -d "@$(( $(date +%s) + $1 * 86400 ))" '+%a, %d %b %Y %H:%M:%S UTC')" "Architectures: $a" 'Components: main' 'SHA256:'
    echo " $(sha256sum < $D/$p | cut -d' ' -f1) $(stat -c %s $D/$p) $p"; } > $N/Release
  gpg --homedir $N/gnupg --batch --yes --quiet --clearsign -o $D/InRelease $N/Release
}
# later DAYS [old]: the clock goes DAYS forward, with an index of that time, or with the last one
later() { [ "${2:-}" = old ] || publish $1; date -s "@$(( $(date +%s) + $1 * 86400 ))" && echo $(( $(cat $N/days) + $1 )) > $N/days; }
behind() { echo "Kernel $(uname -r) is old: this box first saw a newer signed one $1 days ago, and the newest is $K. Run agentbox os update: past 14 days"; }
LIB
. /var/lib/agentbox/kernel-gate/lib.sh
rm -rf $N/gnupg $W; mkdir -m 0700 $N/gnupg; mkdir -p $D
gpg --homedir $N/gnupg --batch --quiet --passphrase '' --quick-gen-key 'agentbox kernel gate' ed25519 sign never
gpg --homedir $N/gnupg --export > $N/index.gpg
printf '{"uri":"http://127.0.0.53:8099/ubuntu","keyFile":"%s"}\n' $N/index.gpg > $N/index.json
timedatectl set-ntp false; offline; echo 0 > $N/days; publish 0
# each step makes every timer due. Ubuntu's own say nothing about agentbox, and its fwupd-refresh fails now and then
systemctl list-units --no-legend --plain '*.timer' | awk '$1 !~ /^agentbox-/ {print $1}' | xargs systemctl stop
python3 -c "import sqlite3; c = sqlite3.connect('$M/rootd.db', timeout=10); c.execute('delete from kernel_seen'); c.commit()" # an earlier run's
systemctl stop gate-index.service 2>/dev/null || :
systemd-run --quiet --collect --unit=gate-index --property=DynamicUser=yes python3 -m http.server --bind 127.0.0.53 --directory $W 8099
EOF
  vcheck "lag: the gate's index answers on 127.0.0.53 and on no other address" <<'EOF'
within 30 curl -fsS -m 5 -o /dev/null http://127.0.0.53:8099/ubuntu/dists/resolute-security/InRelease; ss -Hltn 'sport = :8099' | tee /dev/stderr | awk '{print $4}' > $N/ss; [ "$(cat $N/ss)" = 127.0.0.53:8099 ]
EOF
  vcheck "day 0: a maint run records the newer signed kernel, with no alert, and a task starts" <<'EOF'
nohold; mark; hook AGENTBOX_TEST_KERNEL_INDEX=$N/index.json && maint && [ "$(sq "select version || ' ' || flavor || ' ' || (abs(first_seen_ms/1000 - ?) < 600) from kernel_seen order by first_seen_ms desc" $(date +%s))" = "$K generic 1" ] && starts day0 && quiet
EOF
  vcheck "day 6: no alert, and os status and status say how far behind the kernel is" <<'EOF'
later 6 && maint && quiet && $B os status > $N/status.out && $B status >> $N/status.out; cat $N/status.out
grep -qx "kernel:  *$(uname -r), 6 days behind (the newest signed one seen is $K)" $N/status.out && grep -qx "  daysBehind: 6" $N/status.out && grep -qx "  newest: $K" $N/status.out && grep -qx "  agents: may start" $N/status.out
EOF
  vcheck "day 8: one ALERT kernel_stale{days: 8} and one ntfy alert, and a task still starts" <<'EOF'
mark; later 2 && maint && alerted "$(behind 8)" '"reason":"kernel_stale"' '"days":8' && starts day8
EOF
  vcheck "  ... a second maint run and rootd's restart send no other" <<'EOF'
maint && restart && sleep 5 && alerted "$(behind 8)" '"days":8'
EOF
  vcheck "day 15: task new, task.start and attach get kernel_stale, naming agentbox os update" <<'EOF'
mark; later 7 && maint && refused "kernel $(uname -r) is old: this box first saw a newer signed one 15 days ago, and past 14 (kernel.stale_deny_days) no agent starts until agentbox os update installs it"
EOF
  vcheck "  ... the task of day 8 keeps running, and no second alert goes out" <<'EOF'
alive day8 && quiet
EOF
  vcheck "  ... with kernel.stale_deny_days at 90 a task starts again, and at its default none does" <<'EOF'
echo "kernel.stale_deny_days = 90" | $B budget set && starts day15; up=$?; printf "" | $B budget set && ! new no && [ $up = 0 ]
EOF
  vcheck "day 23, with no new index since: one ALERT lists_stale{days: 8} and one ntfy alert" <<'EOF'
mark; later 8 old && maint && alerted "For 8 days this box has read no new signed list of Ubuntu's security updates" '"reason":"lists_stale"' '"days":8' && maint && sleep 5 && alerted "For 8 days" '"days":8'
EOF
  vcheck "no unit failed, fwcheck passes, and the audit chain verifies" <<'EOF'
! systemctl --failed --no-legend --plain | grep . && $B fwcheck && $B audit verify
EOF
  vcheck "the clock is back, with no hook and no index served" <<'EOF'
hook; systemctl stop gate-index.service; gpgconf --homedir $N/gnupg --kill all; rm -rf $W $N/gnupg; date -s "@$(( $(date +%s) - $(cat $N/days) * 86400 ))"; timedatectl set-ntp true; online; ! ss -Hltn 'sport = :8099' | grep .
EOF
  ;;
*) die "unknown scenario $s (install, setup, index, fallback or lag)" ;;
esac; done
! running || { echo "== journal: rootd's kernel step and OS changes, health and the units that fetch and build, every boot" >>"$LOG"
  echo 'journalctl --no-pager -o short-iso -u agentbox-health.service -u agentbox-boot-deadline.service -u "osbuild-apply@*" -u "osbuild-fetch@*" -u gate-index.service | grep -v -e "Starting agentbox-health" -e "Deactivated successfully" -e "Finished agentbox-health" | tail -n 400; journalctl --no-pager -o short-iso -u agentbox-rootd.service | grep -e kernel -e " os: " -e "ALERT " -e "alert " -e "maint.run"' | root >>"$LOG" 2>&1 || :; }
echo 'systemctl poweroff' | root >/dev/null 2>&1 || :
while running; do sleep 2; done # a gate run next on this disk must not find the box still shutting down
grep -q '^[0-9:]* FAIL' "$OUT" && { echo "kernel floor gate: FAIL; see $OUT"; exit 1; }
grep -q 'ABORT' "$OUT" && exit 1
echo "kernel floor gate: all checks passed"
