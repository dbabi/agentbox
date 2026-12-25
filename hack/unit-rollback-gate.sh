#!/bin/sh
# Unit and rollback gate (#743, milestone 7; ARCHITECTURE.md §3.3, §5.2, §5.3, §15 row 11-12) on the local QEMU VM, arm64
# UEFI. Agent ua asks, boxadmin plans, and root applies. Every approval is ssh-keygen -Y sign on the Mac by approver #1,
# the VM key, over the row's H.
#   hack/unit-rollback-gate.sh none|tpm2 [uefi|bios] [install|setup|refusals|units|rollback|packages ...]
#   default: install setup refusals units (m7-os-units). m7-os-rollback-none runs install setup units rollback, and -tpm2
#   install setup rollback.
# install   hack/gate.sh: the unattended install and the release pipeline.
# setup     the test hooks, agent ua, and the units that the other blocks change.
# refusals  PLAN-5: os.unit.disable of nftables.service, of agentbox-firewall.service and of an alias of a protected unit,
#           and os.unit.enable of nftables.service and debug-shell.service, each through an agent's ask, boxadmin's os plan
#           and root's os apply, get FLOOR_NEVER{protected_unit}. An alias, a template and a request that changes nothing
#           are INVALID_ARGS at /unit. None leaves a row, lock, INTENT or generation, and fwcheck passes after.
# units     an agent's signed enable boots its trial once and commits, and only that unit's link differs between the two
#           generations. So does boxadmin's signed disable. A unit that fails keeps its trial from committing, and the boot
#           deadline falls back. A unit whose [Install] has Also=, Alias=ssh.service or a protected unit in WantedBy= fails
#           the build, with no reboot and nothing of the generation left.
# rollback  from two generations: a rollback to the committed one, to 0 or to one that is gone is INVALID_ARGS. A failed
#           build deleted the last of those, and after the units block retention has pruned one too. A signed rollback
#           boots the older generation once and commits. It keeps the one it left, and restores no state of ntfy or
#           Tailscale, though the snapshots that a commit should have deleted are there. A power cut right after the
#           committed file is written: the commit runs again, and still records the generation it left. A power cut inside
#           the arm boots the committed one. One that health never commits falls back at the boot deadline, and its target
#           stays.
# packages  PLAN-5: os.pkg.remove of nftables gets FLOOR_NEVER{protected_package} on the same three paths. Its plan needs the
#           apt lists, so Tailscale's repository (hack/preflight.sh).
# PASS/FAIL/ENV lines go to .vm/unit-rollback-gate-<mode>.txt, command output to .vm/unit-rollback-gate-<mode>.log; exit 1
# on any FAIL or ABORT, and 3 before the install where packages can't reach that repository. AGENTBOX_VM_ID and
# AGENTBOX_ISO_DIR pass through to vm.sh and gate.sh. DEADLINE is the boot deadline in seconds (default 180). Test VMs only
# (password "x").
set -eu
ROOT=$(cd "$(dirname "$0")/.." && pwd)
cd "$ROOT"
VM="$ROOT/.vm"
ENC=${1:-}
case $ENC in none|tpm2) shift ;; *) echo "usage: hack/unit-rollback-gate.sh none|tpm2 [uefi|bios] [install|setup|refusals|units|rollback|packages ...]" >&2; exit 2 ;; esac
BOOT=uefi; case ${1:-} in uefi|bios) BOOT=$1; shift ;; esac
TAG=$ENC; [ "$BOOT" = uefi ] || TAG=$ENC-bios
[ $# -gt 0 ] || set -- install setup refusals units
DEADLINE=${DEADLINE:-180}
OUT="$VM/unit-rollback-gate-$TAG.txt" LOG="$VM/unit-rollback-gate-$TAG.log"
A=/var/lib/agentbox/current/bin/agentbox
N=/var/lib/agentbox/unit-gate # the box half's dir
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
case " $* " in *" packages "*) tsrepo ;; esac # a change of a unit and a rollback plan nothing
# box CMD: CMD as root on the VM, after the box half's helpers; its stdout
box() { { echo ". $N/lib.sh"; printf '%s\n' "$1"; } | root 2>>"$LOG"; }
# vcheck NAME: stdin runs as root on the VM, after the helpers; PASS if it exits 0
vcheck() {
  echo "== $1" >>"$LOG"
  if { echo ". $N/lib.sh"; cat; } | root >>"$LOG" 2>&1; then log "PASS $1"; else log "FAIL $1"; fi
}
# approve NAME: the row that the box noted as NAME, signed here and approved through pending approve's stdin
approve() {
  id=$(box "cat \$N/$1") || die "no request to approve for $1"
  printf %s "$(box "sq 'select h from pending where id=?' $id")" | ssh-keygen -q -Y sign -n agentbox-approve-v1 -f "$VM/id_vm" > "$VM/unit-rollback.sig"
  r=$(hack/vm.sh ssh "$A pending approve --id $id" < "$VM/unit-rollback.sig" 2>>"$LOG" || :)
  if [ "$r" = '{"ok":true,"state":"approved"}' ]; then log "PASS   ... $id is approved"; else log "FAIL   ... $id is approved: $r"; fi
}

# setup: the drop-ins and the units are in /etc, which each build clones. What the blocks keep across a reboot is in N,
# which the generations share. rootd starts tasks with no launch, so the gate drives their sockets. Health holds a trial's
# commit while N/hold/commit stands, and a commit's unit waits before it writes os/previous while /run/unit-gate/previous
# does, which a power cut takes away.
setup() {
  up
  { echo "DEADLINE=$DEADLINE"; cat <<'EOF'; } | root >>"$LOG" 2>&1 || die "setup failed (see $LOG)"
set -e
N=/var/lib/agentbox/unit-gate
mkdir -p $N/hold && chmod 0700 $N
env_() { u=$1; shift; mkdir -p /etc/systemd/system/$u.d; { echo '[Service]'; printf 'Environment=%s\n' "$@"; } > /etc/systemd/system/$u.d/50-unit-gate.conf; }
env_ agentbox-rootd.service AGENTBOX_TEST_NO_LAUNCH=1
env_ agentboxd.service AGENTBOX_TEST_CLI=sh
env_ agentbox-health.service AGENTBOX_TEST_OS_HOLD=$N/hold
env_ agentbox-boot-deadline.service AGENTBOX_BOOT_DEADLINE_SEC=$DEADLINE
env_ osbuild-apply@.service AGENTBOX_TEST_OS_HOLD=/run/unit-gate
# unit_ NAME TRUE|FALSE LINES: a unit of the gate's whose [Install] section has LINES
unit_() {
  u=$1 x=$2; shift 2
  { printf '%s\n' '[Unit]' "Description=unit gate: $u" '[Service]' Type=oneshot RemainAfterExit=yes "ExecStart=/bin/$x" '[Install]'; printf '%s\n' "$@"; } > /etc/systemd/system/$u
}
for u in good other flip on; do unit_ gate-$u.service true WantedBy=multi-user.target; done
unit_ gate-tmpl@.service true WantedBy=multi-user.target
unit_ gate-bad.service false WantedBy=multi-user.target
unit_ gate-also.service true WantedBy=multi-user.target Also=gate-other.service
unit_ gate-alias.service true WantedBy=multi-user.target Alias=ssh.service
unit_ gate-wants.service true WantedBy=agentbox-rootd.service
ln -sfn gate-other.service /etc/systemd/system/gate-nick.service
unit_ gate-link.service true WantedBy=multi-user.target
mv /etc/systemd/system/gate-link.service $N/ && ln -sfn $N/gate-link.service /etc/systemd/system/gate-link.service
cat > $N/lib.sh <<'LIB'
cd /
M=/var/lib/agentbox B=$M/current/bin/agentbox N=$M/unit-gate S=/.snapshots
hold() { touch "/var/lib/agentbox/unit-gate/hold/$1"; }
go() { rm "/var/lib/agentbox/unit-gate/hold/$1"; }
nohold() { rm -f /var/lib/agentbox/unit-gate/hold/*; }
sq() { python3 -c "import sqlite3,sys; r=sqlite3.connect(\"file:\"+sys.argv[1]+\"?mode=ro\",uri=True).execute(sys.argv[2],sys.argv[3:]).fetchone(); print(\"\" if r is None else r[0])" $M/rootd.db "$@"; }
row() { sq "select state || ' ' || coalesce(reason, '') || ' ' || coalesce(result, '') from pending where id=?" "$(cat $N/$1)"; }
# within SECONDS CMD ARGS: until CMD succeeds, for at most SECONDS
within() { e=$(( $(date +%s) + $1 )); shift; until "$@"; do [ "$(date +%s)" -lt $e ] || return 1; sleep 1; done; }
is() { [ "$(row "$1")" = "$2" ]; }
# ends NAME SECONDS ROW: NAME's row ends as ROW within SECONDS
ends() { within $2 is "$1" "$3"; r=$?; echo "$1: $(row $1)"; return $r; }
lock() { sq "select op || ' ' || plan || ' ' || state || ' gen-' || gen from os_lock"; }
# holds NAME STATE: NAME's row has the OS lock, that far, for the generation in $N/m, with its own id as the plan
holds() { o=$(cat $N/$1); l=$(lock); echo "lock: $l"; [ "$l" = "$o $o $2 $(cat $N/m)" ]; }
bid() { cat /proc/sys/kernel/random/boot_id; }
boots() { journalctl --no-pager --list-boots | wc -l; }
once() { echo "boots: $(cat $N/boots), and now $(boots)"; [ "$(boots)" = $(( $(cat $N/boots) + 1 )) ]; } # the box booted once since boots > $N/boots
running() { g=$(findmnt -no FSROOT /); echo "${g#/@}"; } # the booted generation
booted() { echo "agentbox-$(running)-$(uname -r)"; }
committed() { cat /bootpart/agentbox/committed; }
here() { [ "$(booted)" = "$(committed)" ] && [ "$(running)" = "$1" ]; } # the box runs generation $1, and it is the committed one
# gens: each generation on disk, by its boot dir or its subvolume
gens() { { ls /bootpart/agentbox/gens; btrfs subvolume list / | sed -n 's/.* path @\(gen-[0-9]*\)$/\1/p'; } | sort -uV | xargs; }
kept() { echo "generations: $(gens); before: $(cat $N/gens)"; [ "$(gens)" = "$(cat $N/gens)" ]; } # the same as at gens > $N/gens
prev() { head -n 1 $M/os/previous; } # the generation that the committed one replaced
jl() { journalctl --no-pager -o cat "$@"; }
unarmed() { ge=$(grub-editenv /bootpart/grub/grubenv list) && ! echo "$ge" | grep '^next_entry=.' && [ ! -e $M/os/pending.json ]; }
# idle: nothing of an OS change is left: the lock is free, and no unit builds, arms, commits or fetches
idle() { [ -z "$(lock)" ] && [ -z "$(systemctl list-units --no-legend --plain 'osbuild-apply@*' 'osbuild-fetch@*' 'gen-*.scope')" ]; }
# marks: what a refused request must leave as it was
marks() { sq "select (select count(*) from pending) || ' rows, ' || (select count(*) from os_lock) || ' locks, the last generation is gen-' || last from gen_counter"; cat $M/audit/*.jsonl | grep '"type":"INTENT"' | grep -c '"name":"os\.' || :; gens; }
state() { systemctl show -P UnitFileState "$1"; }
healthy() { ! systemctl --failed --no-legend --plain | grep .; }
# ask NAME METHOD PARAMS: a new task of ua's sends METHOD; the reply lands in $N/ask.out, and its pending id, if it has one,
# in $N/NAME
ask() {
  t=$(echo "a unit gate task" | $B task new --agent ua --cli sh --asks 3 | sed -n 's/.*"task":"\(task_[0-9A-Z]*\)".*/\1/p')
  install -m 0644 $N/line.py /run/unit-gate-line.py; : > $N/$1
  runuser -u ag-ua -- python3 /run/unit-gate-line.py /run/agentbox-gate/t/$t/gate.sock "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"$2\",\"params\":$3}" > $N/ask.out
  echo "$2 $3: $(cat $N/ask.out)"
  grep -q '"code":"NEEDS_SIGNATURE"' $N/ask.out && grep -o '"id":"pnd_[0-9A-Z]*"' $N/ask.out | head -n 1 | cut -d'"' -f4 > $N/$1 && [ -s $N/$1 ]
}
# admin USER TARGET ARGS [,"now":true]: what rootd answers USER's os.plan, as agentbox os plan and root's os apply send it
admin() {
  install -m 0644 $N/line.py /run/unit-gate-line.py
  runuser -u $1 -- python3 /run/unit-gate-line.py /run/agentbox-rootd/rootd-admin.sock "{\"op\":\"os.plan\",\"target\":\"$2\",\"args\":$3${4:-}}" > $N/ask.out
  echo "$1 $2 $3: $(cat $N/ask.out)"
}
denied() { grep -q "\"code\":\"$1\"" $N/ask.out && grep -q "$2" $N/ask.out; }
# apply NAME WORDS: root's os apply WORDS --no-reboot, with its exit status; NAME's row and its generation are in $N/NAME and
# $N/m
apply() {
  n=$1 r=0; shift
  $B os apply "$@" --no-reboot > $N/$n.out 2>&1 || r=$?
  cat $N/$n.out; noted $n; return $r
}
noted() { sed -n 's/^\(pnd_[0-9A-Z]*\) [a-z ]* gen-[0-9]*$/\1/p' $N/$1.out > $N/$1; sed -n 's/^pnd_[0-9A-Z]* [a-z ]* \(gen-[0-9]*\)$/\1/p' $N/$1.out > $N/m; [ -s $N/$1 ] && [ -s $N/m ]; }
trialed() { sq "select 'gen-' || gen from os_lock" > $N/m; grep -q . $N/m; } # the generation that a signed row's trial runs, to $N/m
entry() { echo "agentbox-$(cat $N/m)-$(uname -r)"; }
# trial NAME: the box runs the trial of NAME's row, once: it is armed, not committed, and the next boot is the committed one's
trial() { booted; [ "$(booted)" = "$(entry)" ] && [ "$(committed)" != "$(entry)" ] && holds $1 armed && ! grub-editenv /bootpart/grub/grubenv list | grep '^next_entry=.'; }
# commits NAME: the trial commits, and NAME's row ends executed with its generation
commits() {
  systemctl start --no-block agentbox-health.service; g=$(cat $N/m)
  ends $1 240 "executed  {\"gen\":${g#gen-}}" || { jl -b -u agentbox-health.service | tail -n 5; return 1; }
  [ "$(committed)" = "$(entry)" ] && within 300 idle && unarmed
}
# fellback NAME WHY: the last boot was the trial of NAME's row, which health refused or held for WHY and the boot deadline
# ended; the row ends failed, and failed/ names it
fellback() {
  jl -b -1 -u agentbox-health.service | tail -n 30 > $N/health; cat $N/health
  grep -q "$2" $N/health && jl -b -1 -u agentbox-boot-deadline.service | grep -F "$(entry) is not committed; rebooting into the committed generation" &&
    ends $1 300 "failed EFFECT_FAILED " && within 300 idle && unarmed && grep "\"op\":\"$(cat $N/$1)\"" $M/os/failed/$(cat $N/m).json
}
# links GEN: every link in GEN's /etc/systemd/system, and where it leads
links() {
  t=/run/unit-gate-top; mkdir -p $t && mount -o ro,subvolid=5 "$(findmnt -n -v -o SOURCE /)" $t || return 1
  (cd $t/@$1/etc/systemd/system && find . -type l -printf '%P -> %l\n' | sort); umount $t
}
# the state of ntfy and Tailscale: ntfy's users, and a file of the gate's in Tailscale's dir. later changes both, and old
# makes the snapshots from before the trial of the committed generation, as a commit that could not delete them leaves them
svc() { runuser -u _ntfy -- ntfy user list 2>&1; cat /var/lib/tailscale/unit-gate; }
later() { NTFY_PASSWORD=unit-gate runuser -u _ntfy -- ntfy user add --role=user "gate-$(date +%s%N)" && date +%s%N > /var/lib/tailscale/unit-gate && svc > $N/svc; }
same() { svc | diff $N/svc -; }
snaps() { ls $S | grep -e -pre-gen- -e -failed-gen-; }
old() { for s in ntfy tailscale; do btrfs subvolume snapshot -r /var/lib/$s $S/$s-pre-$(running) || return 1; done; }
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
systemctl daemon-reload
systemctl enable --now gate-on.service
systemctl restart agentbox-rootd.service agentboxd.service
$B agent list | grep -q '"name":"ua"' || $B agent add --name ua >/dev/null
sync # a power cut must not lose the drop-ins
EOF
  log "PASS setup: the hooks, the units and agent ua"
}

# never ACTION UNIT [WHY]: PLAN-5 for one request, on each path
never() {
  { echo "a=$1 u=$2"; cat <<'EOF'; } | vcheck "PLAN-5: $1 $2${3:+, $3}: FLOOR_NEVER{protected_unit} for an agent's ask"
ask never os.unit.$a "{\"unit\":\"$u\"}" && exit 1; denied FLOOR_NEVER '"what":"protected_unit"'
EOF
  { echo "a=$1 u=$2"; cat <<'EOF'; } | vcheck "  ... for boxadmin's os plan, and for root's os apply, which say which unit"
for w in boxadmin root; do
  admin $w os.unit.$a "{\"unit\":\"$u\"}" "$([ $w = boxadmin ] || echo ',"now":true')" && denied FLOOR_NEVER '"what":"protected_unit"' || exit 1
done
o=$(runuser -u boxadmin -- $B os plan unit $a $u 2>&1) && exit 1; echo "$o"; echo "$o" | grep -q "\"error\":\"FLOOR_NEVER: the protected floor refuses to $a $u" || exit 1
o=$($B os apply unit $a $u 2>&1) && exit 1; echo "$o"; echo "$o" | grep -q "^agentbox: os apply: FLOOR_NEVER: the protected floor refuses to $a $u"
EOF
}

for s; do case $s in
install)
  hack/gate.sh "$ENC" "$BOOT" >>"$LOG" 2>&1 || die "hack/gate.sh $ENC failed; see $VM/gate-$TAG.txt"
  log "PASS install: hack/gate.sh $ENC (install, release pipeline, firstboot, reconcile, no failed units)" ;;
setup) setup ;;
refusals)
  up
  AL=dbus-org.freedesktop.resolve1.service
  { echo "a=$AL"; cat <<'EOF'; } | vcheck "refusals: debug-shell.service is masked, and $AL is another name of systemd-resolved.service"
nohold; marks > $N/marks; cat $N/marks; [ "$(state debug-shell.service)" = masked ] && [ "$(systemctl show -P Id $a)" = systemd-resolved.service ]
EOF
  never disable nftables.service
  never disable agentbox-firewall.service
  never disable $AL "an alias of systemd-resolved.service"
  never enable nftables.service
  never enable debug-shell.service
  vcheck "an alias, a template, a unit that is not there, one linked from elsewhere, and one that is as asked already: INVALID_ARGS at /unit" <<'EOF'
for r in "enable gate-nick.service" "enable gate-tmpl@.service" "enable gate-link.service" "enable gate-none.service" "disable gate-none.service" "enable gate-on.service" "disable gate-other.service"; do
  ask no os.unit.${r% *} "{\"unit\":\"${r#* }\"}" && exit 1; denied INVALID_ARGS '"pointer":"/unit"' || exit 1
done
EOF
  vcheck "PLAN-5: none left a row, a lock, an INTENT or a generation, and fwcheck passes" <<'EOF'
marks | tee /dev/stderr | diff $N/marks - && $B fwcheck && systemctl is-active agentbox-firewall.service
EOF
  vcheck "an instance of the template asks, and so does the disable of an enabled unit: NEEDS_SIGNATURE" <<'EOF'
ask yes os.unit.enable '{"unit":"gate-tmpl@a.service"}' && ask yes os.unit.disable '{"unit":"gate-on.service"}'
EOF
  ;;
units)
  up
  vcheck "units: ua asks to enable gate-good.service; health's commit is held" <<'EOF'
nohold; hold commit; gens > $N/gens; running > $N/from; boots > $N/boots; [ "$(state gate-good.service)" = disabled ] && ask good os.unit.enable '{"unit":"gate-good.service"}'
EOF
  approve good
  wait_boot 900 || die "units: the approved row rebooted nothing"
  vcheck "  ... the box rebooted into the trial by itself, where the unit runs, and the next boot is the committed one's again" <<'EOF'
trialed && trial good && [ "$(state gate-good.service)" = enabled ] && systemctl is-active gate-good.service && healthy
EOF
  vcheck "  ... pending.json names the row, as its plan too, and the generation it replaces" <<'EOF'
o=$(cat $N/good); cat $M/os/pending.json; for w in "\"op\":\"$o\"" "\"plan\":\"$o\"" "\"replaces\":\"$(cat $N/from)\""; do grep -q "$w" $M/os/pending.json || exit 1; done
EOF
  vcheck "  ... the build ran the package build's steps, and only gate-good.service's own link differs" <<'EOF'
jl -b -1 -u osbuild-apply@$(cat $N/m).service | grep '^os: ' > $N/steps; cat $N/steps
for w in "clone $(cat $N/from) -> $(cat $N/m)" "systemctl enable gate-good.service" "unit check" "initrd gate" "update-grub" "boot once: "; do grep -q "^os: $w" $N/steps || { echo "no step: $w"; exit 1; }; done
links $(cat $N/from) > $N/l1 && links $(cat $N/m) > $N/l2 || exit 1; diff $N/l1 $N/l2 > $N/l; cat $N/l
[ "$(grep -c '^[<>]' $N/l)" = 1 ] && grep -qx '> multi-user.target.wants/gate-good.service -> /etc/systemd/system/gate-good.service' $N/l
EOF
  vcheck "  ... released, it commits after that one boot: the row ends executed with its generation, and os/previous names the one it replaced" <<'EOF'
go commit; commits good && once && [ "$(prev)" = "$(cat $N/from)" ] && [ "$(gens)" = "$(cat $N/gens) $(cat $N/m)" ]
EOF
  vcheck "boxadmin's os plan to disable it waits for a signature, with nothing built" <<'EOF'
gens > $N/gens; running > $N/from; boots > $N/boots
runuser -u boxadmin -- $B os plan unit disable gate-good.service > $N/plan.out 2>&1; cat $N/plan.out
sed -n "s/^\(pnd_[0-9A-Z]*\) waits for an approver's signature: .*/\1/p" $N/plan.out > $N/off; [ -s $N/off ] && is off "pending  " && [ -z "$(lock)" ] && kept
EOF
  approve off
  wait_boot 900 || die "units: the approved disable rebooted nothing"
  vcheck "  ... signed, it reboots once and commits, and the unit is disabled" <<'EOF'
{ trialed || echo "gen-$(sq "select json_extract(result, '\$.gen') from pending where id=?" $(cat $N/off))" > $N/m; }
commits off && once && here $(cat $N/m) && [ "$(state gate-good.service)" = disabled ] && ! systemctl is-active gate-good.service && healthy && [ "$(prev)" = "$(cat $N/from)" ]
EOF
  vcheck "a unit that fails: ua asks to enable gate-bad.service" <<'EOF'
gens > $N/gens; running > $N/from; ask bad os.unit.enable '{"unit":"gate-bad.service"}'
EOF
  approve bad
  wait_boot 900 || die "units: the approved gate-bad.service rebooted nothing"
  vcheck "  ... its trial runs, with that unit failed" <<'EOF'
trialed && trial bad && systemctl is-failed gate-bad.service
EOF
  wait_boot $((DEADLINE + 600)) || die "units: the boot deadline never rebooted the trial of gate-bad.service"
  vcheck "  ... health refused it, and the boot deadline fell back; the row ends failed EFFECT_FAILED" <<'EOF'
here $(cat $N/from) && fellback bad "system is degraded, not running"
EOF
  vcheck "  ... nothing of the generation is left, and the unit is disabled" <<'EOF'
kept && [ "$(state gate-bad.service)" = disabled ] && healthy
EOF
  vcheck "Also=: ua asks to enable gate-also.service, which names gate-other.service" <<'EOF'
gens > $N/gens; bid > $N/boot; ask also os.unit.enable '{"unit":"gate-also.service"}'
EOF
  approve also
  vcheck "  ... the build is discarded for the other unit's link, with no arm and no reboot: failed EFFECT_FAILED" <<'EOF'
ends also 300 "failed EFFECT_FAILED " && within 60 idle && unarmed; r=$?; jl -b -u "osbuild-apply@*" | grep '^os: \|^agentbox: ' | tail -n 20
[ $r = 0 ] && jl -b -u "osbuild-apply@*" | grep -F 'discarded: systemctl enable gate-also.service also changes links that are not the unit'"'"'s own: ["multi-user.target.wants/gate-other.service"]' &&
  [ "$(bid)" = "$(cat $N/boot)" ] && kept
EOF
  for w in "alias Alias=ssh.service ssh.service" "wants WantedBy=agentbox-rootd.service agentbox-rootd.service.wants/gate-wants.service"; do
    # shellcheck disable=SC2086 # three words
    set -- $w
    { echo "n=$1 l=$3"; cat <<'EOF'; } | vcheck "$2: root's own os apply of gate-$1.service is discarded the same way, before any reboot"
marks=$(gens); apply $n unit enable gate-$n.service && exit 1
grep -F "agentbox: ALERT: build $(cat $N/m) discarded: systemctl enable gate-$n.service also changes links that are not the unit's own: [\"$l\"]" $N/$n.out && ! grep '^os: boot once' $N/$n.out &&
  ends $n 60 "failed EFFECT_FAILED " && within 60 idle && unarmed && [ "$(gens)" = "$marks" ] && [ "$(bid)" = "$(cat $N/boot)" ] && [ "$(systemctl show -P Id ssh.service)" = ssh.service ]
EOF
  done
  vcheck "no unit failed, fwcheck passes, and the audit chain verifies" <<'EOF'
nohold; healthy && $B fwcheck && $B audit verify
EOF
  ;;
rollback)
  up
  vcheck "rollback: root's own change of a unit is armed" <<'EOF'
nohold; running > $N/g1; a=enable; [ "$(state gate-flip.service)" = disabled ] || a=disable; state gate-flip.service > $N/was; apply flip unit $a gate-flip.service && cp $N/m $N/g2
EOF
  reboot_vm
  wait_boot 900 || die "rollback: no SSH after the change's reboot"
  vcheck "  ... it commits, so there are two generations; a build that is discarded then takes the next number" <<'EOF'
commits flip && here $(cat $N/g2) && gens | grep -w $(cat $N/g1) && ! apply lost unit enable gate-also.service && [ -s $N/m ] && within 60 idle || exit 1
gens > $N/gens; for i in $(seq 0 $(sed s/gen-// $N/m)); do grep -qw gen-$i $N/gens || echo gen-$i; done > $N/gone; echo "kept: $(cat $N/gens); gone: $(xargs < $N/gone)"; grep -x $(cat $N/m) $N/gone
EOF
  vcheck "a rollback to the committed generation, to 0 or to any that a prune or a failure deleted: INVALID_ARGS at /gen, with no row" <<'EOF'
marks > $N/marks; for g in $(cat $N/g2 $N/gone); do ask no os.rollback "{\"gen\":${g#gen-}}" && exit 1; denied INVALID_ARGS '"pointer":"/gen"' || exit 1; done; marks | diff $N/marks -
EOF
  vcheck "  ... os.generations lists what a rollback may go to and the committed one, and none that is gone" <<'EOF'
ask list os.generations '{}'; for g in $(cat $N/gens); do grep -q "\"gen\":${g#gen-}[,}]" $N/ask.out || exit 1; done; for g in $(cat $N/gone); do ! grep "\"gen\":${g#gen-}[,}]" $N/ask.out || exit 1; done
EOF
  vcheck "the last commit's snapshots of ntfy's and Tailscale's state are still there, and both have moved on; ua asks for the rollback" <<'EOF'
boots > $N/boots; later && old && later && snaps && hold commit && ask back os.rollback "{\"gen\":$(sed s/gen-// $N/g1)}"
EOF
  approve back
  wait_boot 900 || die "rollback: the approved rollback rebooted nothing"
  vcheck "  ... the box rebooted into the older generation by itself, once, with the unit as it was there" <<'EOF'
trialed && diff $N/g1 $N/m && trial back && state gate-flip.service | diff $N/was - && healthy
EOF
  vcheck "  ... pending.json names the row and the generation it leaves, and no service's state" <<'EOF'
o=$(cat $N/back); cat $M/os/pending.json; for w in "\"op\":\"$o\"" "\"plan\":\"$o\"" "\"replaces\":\"$(cat $N/g2)\""; do grep -q "$w" $M/os/pending.json || exit 1; done; ! grep serviceState $M/os/pending.json
EOF
  vcheck "  ... its arm cloned nothing, took no snapshot and deleted the old ones, and rootd stopped no service for it" <<'EOF'
jl -b -1 -u osbuild-apply@$(cat $N/m).service | grep '^os: ' > $N/steps; cat $N/steps; ls $S
for w in "delete ntfy-pre-$(cat $N/g2)$" "delete tailscale-pre-$(cat $N/g2)$" "boot once: "; do grep -q "^os: $w" $N/steps || { echo "no step: $w"; exit 1; }; done
! grep "^os: \(clone\|snapshot\)" $N/steps && ! snaps && [ ! -e $M/os/stopped.json ]
EOF
  vcheck "  ... released, it commits after that one boot: os/previous names the generation it left, which stays" <<'EOF'
go commit; commits back && once && here $(cat $N/g1) && prev | diff $N/g2 - && kept
EOF
  vcheck "  ... and the state of ntfy and Tailscale is as it was before the rollback, not as in the snapshots" <<'EOF'
same && ! snaps && healthy
EOF
  vcheck "a power cut right after the committed file is written: root's rollback to the newer generation is armed, and its commit held" <<'EOF'
hold commit; apply cut rollback $(cat $N/g2) && diff $N/g2 $N/m && ! grep "^os: clone" $N/cut.out
EOF
  reboot_vm
  wait_boot 900 || die "rollback: no SSH after root's rollback"
  vcheck "  ... the commit has written the committed file, and waits before os/previous, which still names this generation" <<'EOF'
trial cut && mkdir -p /run/unit-gate && touch /run/unit-gate/previous && go commit && sync || exit 1 # the cut must not bring the hold back
systemctl start --no-block agentbox-health.service
held() { jl -b -u osbuild-apply@$(cat $N/m).service | grep -F "osbuild apply holds before previous ("; }
within 120 held && [ "$(committed)" = "$(entry)" ] && prev | diff $N/g2 - && [ -e $M/os/pending.json ] && is cut "executing  "
EOF
  hack/vm.sh cut
  wait_boot 900 || die "rollback: no SSH after the power cut in the commit"
  vcheck "  ... after the cut the commit runs again, the row ends executed, and os/previous names the generation it left, which stays" <<'EOF'
commits cut && here $(cat $N/g2) && jl -b -u osbuild-apply@$(cat $N/m).service | grep "^os: committed $(entry)$" && prev | diff $N/g1 - && kept && healthy
EOF
  # a grub-editenv first on the unit's PATH holds the arm with pending.json on disk and next_entry not yet written
  vcheck "a power cut inside the arm: root's rollback to the older generation has its pending.json, and no next_entry" <<'EOF'
mkdir -p /run/gate-bin /run/systemd/system/osbuild-apply@.service.d
printf '%s\n' '[Service]' 'Environment=PATH=/run/gate-bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin' > /run/systemd/system/osbuild-apply@.service.d/60-gate.conf
printf '%s\n' '#!/bin/sh' 'case " $* " in *" set next_entry="*) : > /run/gate-bin/held; sleep 300 ;; esac' 'exec /usr/bin/grub-editenv "$@"' > /run/gate-bin/grub-editenv
chmod 0755 /run/gate-bin/grub-editenv; systemctl daemon-reload
systemd-run --quiet --collect sh -c "exec $B os apply rollback $(cat $N/g1) --no-reboot > $N/arm.out 2>&1"
within 120 test -e /run/gate-bin/held; cat $N/arm.out; noted arm && diff $N/g1 $N/m && [ -e /run/gate-bin/held ] && grep "\"op\":\"$(cat $N/arm)\"" $M/os/pending.json && ! grub-editenv /bootpart/grub/grubenv list | grep '^next_entry=.'; r=$?; sync; exit $r
EOF
  hack/vm.sh cut
  wait_boot 900 || die "rollback: no SSH after the power cut in the arm"
  vcheck "  ... the box boots the committed generation; the row ends failed EFFECT_FAILED, and the target stays" <<'EOF'
here $(cat $N/g2) && ends arm 300 "failed EFFECT_FAILED " && within 300 idle && unarmed && kept && prev | diff $N/g1 - && healthy
EOF
  vcheck "a rollback that health never commits: ua asks again for the older generation, with such snapshots there again" <<'EOF'
later && old && later && hold commit && ask fall os.rollback "{\"gen\":$(sed s/gen-// $N/g1)}"
EOF
  approve fall
  wait_boot 900 || die "rollback: the second approved rollback rebooted nothing"
  vcheck "  ... its trial runs" <<'EOF'
trialed && diff $N/g1 $N/m && trial fall
EOF
  wait_boot $((DEADLINE + 600)) || die "rollback: the boot deadline never rebooted the trial"
  vcheck "  ... the boot deadline fell back to the generation it left; the row ends failed EFFECT_FAILED" <<'EOF'
nohold; here $(cat $N/g2) && fellback fall "is healthy and held"
EOF
  vcheck "  ... its target stays, and the state of ntfy and Tailscale is as it was" <<'EOF'
kept && prev | diff $N/g1 - && same && ! snaps
EOF
  vcheck "no unit failed, fwcheck passes, and the audit chain verifies" <<'EOF'
healthy && $B fwcheck && $B audit verify
EOF
  ;;
packages)
  up
  vcheck "packages: the apt lists are refreshed" <<'EOF'
nohold; $B maint | tee /dev/stderr | grep -q '"lists":"refreshed"'; r=$?; marks > $N/marks; exit $r
EOF
  vcheck "PLAN-5: os.pkg.remove nftables: FLOOR_NEVER{protected_package} for an agent's ask, boxadmin's os plan and root's os apply" <<'EOF'
p='{"packages":["nftables"]}'; ask never os.pkg.remove "$p" && exit 1; denied FLOOR_NEVER '"what":"protected_package"' &&
  admin boxadmin os.pkg.remove "$p" && denied FLOOR_NEVER '"what":"protected_package"' && admin root os.pkg.remove "$p" ',"now":true' && denied FLOOR_NEVER '"what":"protected_package"'
EOF
  vcheck "  ... none left a row, a lock, an INTENT or a generation, and fwcheck passes" <<'EOF'
marks | tee /dev/stderr | diff $N/marks - && $B fwcheck
EOF
  ;;
*) die "unknown scenario $s (install, setup, refusals, units, rollback or packages)" ;;
esac; done
! running || { echo "== journal: rootd's OS changes, health and osbuild-apply@, every boot" >>"$LOG"
  echo 'journalctl --no-pager -o short-iso -u agentbox-health.service -u agentbox-boot-deadline.service -u "osbuild-apply@*" | grep -v -e "Starting agentbox-health" -e "Deactivated successfully" -e "Finished agentbox-health"; journalctl --no-pager -o short-iso -u agentbox-rootd.service | grep -e " os: " -e "ALERT " -e "alert " -e " pending pnd_"' | root >>"$LOG" 2>&1 || :; }
echo 'systemctl poweroff' | root >/dev/null 2>&1 || :
while running; do sleep 2; done # a gate run next on this disk must not find the box still shutting down
grep -q '^[0-9:]* FAIL' "$OUT" && { echo "unit and rollback gate: FAIL; see $OUT"; exit 1; }
grep -q 'ABORT' "$OUT" && exit 1
echo "unit and rollback gate: all checks passed"
