#!/bin/sh
# OS executor gate (#29, milestone 7; ARCHITECTURE.md §3.3 steps 3 to 7, §5.2, §15 row 11-12) on the local QEMU VM,
# arm64 UEFI, none mode, with internet: the Ubuntu archive and Tailscale's repository. Agents oa and ob ask for
# packages; every approval is ssh-keygen -Y sign on the Mac by approver #1, the VM key, over the row's H.
#   hack/osexec-gate.sh [uefi|bios] [install|release|refused|stops|fallback|trial|room ...]
#   default: install refused stops fallback trial room (m7-os-exec)
# install   hack/gate.sh none: the unattended install and the release pipeline.
# release   installs this checkout as a new release on the running VM with its own install.sh, for iterating on a box
#           that install made.
# refused   PLAN-7 and ARCH15-7: an approved os.pkg.install held before its claim, then apt-mark hold on the box: it ends
#           refused STALE:stale_base with no INTENT, no lock, no generation and no .deb. The same change after the
#           INTENT, held before the download, ends the row failed EFFECT_FAILED with nothing downloaded or installed. So
#           does a .deb that changes on disk between its download and the build, which checks its hash first.
# stops     rootd or the box stops a row before its reboot, and rootd's next start settles it: rootd killed at the crash
#           point os.build, while its unit builds; rootd restarted with the generation built; rootd killed with the trial
#           armed; and a power cut with the generation built. Each discards the generation, fails the row and frees the
#           lock, with no reboot of rootd's, and every file in /bootpart/grub and on the ESP keeps its SHA-256 (the
#           disarm clears next_entry in grubenv). While a row holds the lock, agentbox status and the login banner say so,
#           and root's own os apply is busy.
# fallback  a trial that health finds healthy and never commits (its commit held) falls back at the boot deadline with
#           no console input: the row ends failed, failed/<gen>.json names it, and the generation is pruned, with
#           grub.cfg as it was.
# trial     PLAN-8: with the trial booted and its commit held, another agent's approved row ends refused BUSY with no
#           INTENT, its next ask is BUSY with no pending row, maint logs busy and no further generation appears. Released,
#           health commits the trial, the row ends executed {gen: M}, and the package is there.
# room      with 2/0 full but for the next .debs, a plan larger than the room is refused BUSY with nothing downloaded,
#           and a build whose postinst writes without end stops at disk.reserve_bytes, before auditd's disk-full mode,
#           and its container with it.
#           The postinst is man-db's in the running generation, which the build clones and each package with a manual
#           page triggers.
# PASS/FAIL/ENV lines go to .vm/osexec-gate.txt, command output to .vm/osexec-gate.log; exit 1 on any FAIL or ABORT, and
# 3 before the install where Tailscale's repository, which every plan needs, doesn't answer (hack/preflight.sh).
# AGENTBOX_VM_ID and AGENTBOX_ISO_DIR pass through to vm.sh and gate.sh. DEADLINE is the boot deadline in seconds
# (default 180). Test VMs only (password "x").
set -eu
ROOT=$(cd "$(dirname "$0")/.." && pwd)
cd "$ROOT"
VM="$ROOT/.vm"
BOOT=uefi; case ${1:-} in uefi|bios) BOOT=$1; shift ;; esac
G=none; [ "$BOOT" = uefi ] || G=none-bios
[ $# -gt 0 ] || set -- install refused stops fallback trial room
DEADLINE=${DEADLINE:-180}
OUT="$VM/osexec-gate.txt" LOG="$VM/osexec-gate.log"
A=/var/lib/agentbox/current/bin/agentbox
N=/var/lib/agentbox/osexec-gate # the box half's dir
mkdir -p "$VM"
: > "$OUT"
! command -v caffeinate >/dev/null || { caffeinate -i -w $$ & }
log() { printf '%s %s\n' "$(date +%H:%M:%S)" "$*" | tee -a "$OUT"; }
die() { log "ABORT $*"; exit 1; }
root() { { echo x; cat; } | hack/vm.sh ssh 'sudo -S -p "" sh -s'; } # stdin: a script run as root on the VM
bootid() { hack/vm.sh ssh cat /proc/sys/kernel/random/boot_id 2>/dev/null || :; }
running() { [ -f "$VM/qemu.pid" ] && kill -0 "$(cat "$VM/qemu.pid")" 2>/dev/null; }
# wait_boot OLD SECONDS: until SSH answers from a boot other than OLD, and that boot has finished
wait_boot() {
  end=$(( $(date +%s) + $2 ))
  while :; do b=$(bootid); [ -n "$b" ] && [ "$b" != "$1" ] && break; [ "$(date +%s)" -lt $end ] || return 1; sleep 5; done
  echo 'timeout 300 systemctl is-system-running --wait' | root >>"$LOG" 2>&1 || :
}
# shellcheck source=hack/preflight.sh
. hack/preflight.sh
[ "$*" = install ] || tsrepo # the install alone plans nothing
# box CMD: CMD as root on the VM, after the box half's helpers; its stdout
box() { { echo ". $N/lib.sh"; echo "$1"; } | root 2>>"$LOG"; }
# vcheck NAME: stdin runs as root on the VM, after the helpers; PASS if it exits 0
vcheck() {
  echo "== $1" >>"$LOG"
  if { echo ". $N/lib.sh"; cat; } | root >>"$LOG" 2>&1; then log "PASS $1"; else log "FAIL $1"; fi
}
# approve NAME: the ask that the box noted as NAME, signed here and approved through pending approve's stdin
approve() {
  id=$(box "cat \$N/$1")
  printf %s "$(box "sq 'select h from pending where id=?' $id")" | ssh-keygen -q -Y sign -n agentbox-approve-v1 -f "$VM/id_vm" > "$VM/osexec.sig"
  r=$(hack/vm.sh ssh "$A pending approve --id $id" < "$VM/osexec.sig" 2>>"$LOG" || :)
  if [ "$r" = '{"ok":true,"state":"approved"}' ]; then log "PASS   ... $id is approved"; else log "FAIL   ... $id is approved: $r"; fi
}

# setup: the hooks and the helpers. The drop-ins are in /etc, which each build clones. What the blocks keep across a reboot
# is in N, which the generations share and rootd, which /home is hidden from, can read. rootd starts tasks with no launch,
# so the gate drives their sockets. It waits before a claim while the hold "claim" stands, and before a step of an os row
# while that step's does; the stops block has it die once at os.build. health holds a trial's commit while "commit" stands.
setup() {
  { echo "DEADLINE=$DEADLINE"; cat <<'EOF'; } | root >>"$LOG" 2>&1 || die "setup failed (see $LOG)"
set -e
N=/var/lib/agentbox/osexec-gate
mkdir -p $N/hold && chmod 0700 $N
env_() { u=$1; shift; mkdir -p /etc/systemd/system/$u.d; { echo '[Service]'; printf 'Environment=%s\n' "$@"; } > /etc/systemd/system/$u.d/50-osexec.conf; }
env_ agentbox-rootd.service AGENTBOX_TEST_NO_LAUNCH=1 AGENTBOX_TEST_OS_HOLD=$N/hold AGENTBOX_TEST_CLAIM_HOLD=$N/hold/claim
env_ agentboxd.service AGENTBOX_TEST_CLI=sh
env_ agentbox-health.service AGENTBOX_TEST_OS_HOLD=$N/hold
env_ agentbox-boot-deadline.service AGENTBOX_BOOT_DEADLINE_SEC=$DEADLINE
cat > $N/lib.sh <<'LIB'
M=/var/lib/agentbox B=$M/current/bin/agentbox N=$M/osexec-gate
hold() { touch "/var/lib/agentbox/osexec-gate/hold/$1"; }
go() { rm "/var/lib/agentbox/osexec-gate/hold/$1"; }
nohold() { rm -f /var/lib/agentbox/osexec-gate/hold/*; }
sq() { python3 -c "import sqlite3,sys; r=sqlite3.connect(\"file:\"+sys.argv[1]+\"?mode=ro\",uri=True).execute(sys.argv[2],sys.argv[3:]).fetchone(); print(\"\" if r is None else r[0])" $M/rootd.db "$@"; }
row() { sq "select state || ' ' || coalesce(reason, '') || ' ' || coalesce(result, '') from pending where id=?" "$(cat $N/$1)"; }
# within SECONDS CMD ARGS: until CMD succeeds, for at most SECONDS
within() { e=$(( $(date +%s) + $1 )); shift; until "$@"; do [ "$(date +%s)" -lt $e ] || return 1; sleep 1; done; }
is() { [ "$(row "$1")" = "$2" ]; }
# ends NAME SECONDS ROW: NAME's row ends as ROW within SECONDS
ends() { within $2 is "$1" "$3"; r=$?; echo "$1: $(row $1)"; return $r; }
# lock: the OS lock's row, state and generation; gen: that generation; holds NAME STATE [GEN]: whether NAME's row has it so
lock() { sq "select op || ' ' || state || ' gen-' || gen from os_lock"; }
gen() { lock | cut -d' ' -f3; }
holds() { l=$(lock); [ -n "$l" ] && [ "$l" = "$(cat $N/$1) $2 ${3:-${l##* }}" ]; }
free() { [ -z "$(lock)" ]; }
intents() { cat $M/audit/*.jsonl | grep '"type":"INTENT"' | grep -c "\"opId\":\"$(cat $N/$1)\"" || :; }
intent() { [ "$(intents $1)" = 1 ]; }
bid() { cat /proc/sys/kernel/random/boot_id; }
running() { g=$(findmnt -no FSROOT /); echo "${g#/@}"; } # the booted generation
booted() { echo "agentbox-$(running)-$(uname -r)"; }
committed() { cat /bootpart/agentbox/committed; }
# gens: each generation on disk, by its boot dir or its subvolume
gens() { { ls /bootpart/agentbox/gens; btrfs subvolume list / | sed -n 's/.* path @\(gen-[0-9]*\)$/\1/p'; } | sort -u | xargs; }
nodeb() { ! find $M/cas -name '*.deb' | grep .; }
ran() { journalctl -b -o cat --no-pager | grep -E "^Started osbuild-($1)"; } # a unit of these started this boot, as systemd says
rlog() { journalctl -b -o cat --no-pager -u agentbox-rootd.service; }
# sums: the SHA-256 of each file in /bootpart/grub and on the ESP; sums -e leaves out grubenv
sums() { { find /bootpart/grub -xdev -type f; find /boot/efi -xdev -type f; } | { if [ "${1:-}" = -e ]; then grep -v /grubenv$; else cat; fi; } | sort | xargs -d '\n' sha256sum; }
envhas() { grub-editenv /bootpart/grub/grubenv list | grep -qx "$1"; }
unarmed() { ge=$(grub-editenv /bootpart/grub/grubenv list) && ! echo "$ge" | grep '^next_entry=.' && [ ! -e $M/os/pending.json ]; }
# idle: nothing of an OS change is left: the lock is free, no unit builds or fetches, and no container of a build runs
idle() { free && [ -z "$(systemctl list-units --no-legend --plain 'osbuild-apply@*' 'osbuild-fetch@*' 'gen-*.scope')" ]; }
# ask AGENT PACKAGE NAME: a new task of AGENT's asks to install PACKAGE; its reply lands in $N/ask.out, and its pending id,
# if it has one, in $N/NAME
ask() {
  t=$(echo "an osexec gate task" | $B task new --agent $1 --cli sh --asks 3 | sed -n 's/.*"task":"\(task_[0-9A-Z]*\)".*/\1/p')
  install -m 0644 $N/line.py /run/osexec-line.py; : > $N/$3
  runuser -u ag-$1 -- python3 /run/osexec-line.py /run/agentbox-gate/t/$t/gate.sock "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"os.pkg.install\",\"params\":{\"packages\":[\"$2\"]}}" > $N/ask.out
  echo "$1 os.pkg.install $2: $(cat $N/ask.out)"
  grep -q '"code":"NEEDS_SIGNATURE"' $N/ask.out && grep -o '"id":"pnd_[0-9A-Z]*"' $N/ask.out | head -n 1 | cut -d'"' -f4 > $N/$3 && [ -s $N/$3 ]
}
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
systemctl daemon-reload
systemctl restart agentbox-rootd.service agentboxd.service
for a in oa ob; do $B agent list | grep -q "\"name\":\"$a\"" || $B agent add --name $a >/dev/null; done
$B maint | grep -q '"lists":"refreshed"'
EOF
}
up() { running || { hack/vm.sh boot >>"$LOG" 2>&1 & }; wait_boot none 900 || die "no SSH (see $VM/boot-*.log)"; setup; }

for s; do case $s in
install)
  hack/gate.sh none "$BOOT" >>"$LOG" 2>&1 || die "hack/gate.sh none failed; see $VM/gate-$G.txt"
  log "PASS install: hack/gate.sh none (install, release pipeline, firstboot, reconcile, no failed units)" ;;
release)
  up
  V=0.0.2-dev$(date +%s)
  R=$(mktemp -d "$VM/rel.XXXXXX")
  make -s release VERSION="$V" MINISIGN_KEY="$VM/keys/minisign.key" DIST="$R" >/dev/null
  hack/vm.sh ssh 'rm -rf /tmp/rel && mkdir /tmp/rel && tar -xz -C /tmp/rel' < "$R/agentbox-$V.tgz"
  rm -rf "${R:?}"
  echo "sh /tmp/rel/install.sh --from-firstboot && systemctl restart agentbox-rootd.service agentboxd.service" |
    root >>"$LOG" 2>&1 || die "install.sh $V failed; see $LOG"
  log "installed release $V" ;;
refused)
  up
  vcheck "refused: oa's os.pkg.install{hello} asks, and its claim is held" <<'EOF'
nohold; gens > $N/gens; for p in nano ed htop; do dpkg -s $p 2>/dev/null | grep -qx "Status: install ok installed" && break; done; echo $p > $N/held
hold claim; ask oa hello stale
EOF
  approve stale
  vcheck "PLAN-7, ARCH15-7: apt-mark hold changed the dpkg base after the approval: refused STALE:stale_base with no INTENT" <<'EOF'
sleep 2; is stale "approved  " && apt-mark hold $(cat $N/held) && go claim && ends stale 60 "refused STALE:stale_base " && [ "$(intents stale)" = 0 ]
EOF
  vcheck "  ... no lock, no generation, no .deb and no fetch or build unit" <<'EOF'
idle && [ "$(gens)" = "$(cat $N/gens)" ] && nodeb && ! ran "fetch@debs|apply@"
EOF
  vcheck "a base that changes after the INTENT: oa asks again, on the base as it was" <<'EOF'
apt-mark unhold $(cat $N/held) && hold fetch && ask oa hello late
EOF
  approve late
  vcheck "  ... its INTENT is written, and it holds the lock before the download" <<'EOF'
within 60 intent late && holds late build
EOF
  vcheck "  ... then apt-mark hold: it ends failed EFFECT_FAILED, with nothing downloaded or installed and the lock free" <<'EOF'
apt-mark hold $(cat $N/held) && go fetch && ends late 120 "failed EFFECT_FAILED " && idle && [ "$(gens)" = "$(cat $N/gens)" ] && nodeb && ! ran "fetch@debs" &&
  ! dpkg -s hello 2>/dev/null | grep -qx "Status: install ok installed"
EOF
  vcheck "  ... no trial is armed, and the committed generation runs" <<'EOF'
apt-mark unhold $(cat $N/held); unarmed && [ "$(booted)" = "$(committed)" ]
EOF
  vcheck "a .deb that changes after its download: oa asks, and the build is held" <<'EOF'
hold build && ask oa hello changed
EOF
  approve changed
  # the file is put back after: the next ask for hello gets the same tree from the store
  vcheck "  ... the build stops at its hash, and the row ends failed EFFECT_FAILED with no new generation and the lock free" <<'EOF'
deb() { ls $M/cas/debs/*/hello_*.deb; }
within 240 deb && d=$(deb) && printf x >> "$d" && go build && ends changed 120 "failed EFFECT_FAILED "; r=$?; truncate -s -1 "$d"; [ $r = 0 ] || exit 1
rlog | grep "pending $(cat $N/changed): gen-[0-9]*: hello_[^ ]*.deb does not match the approved sha" && within 30 idle && [ "$(gens)" = "$(cat $N/gens)" ] && unarmed
EOF
  ;;
stops)
  up
  vcheck "stops: oa asks, and rootd is to die at os.build" <<'EOF'
nohold; rm -f /var/lib/agentbox/osexec-gate/crashed; sums > $N/sums && [ -s $N/sums ] && gens > $N/gens && bid > $N/boot
printf '[Service]\nEnvironment=AGENTBOX_TEST_CRASH=os.build:%s\n' $N/crashed > /etc/systemd/system/agentbox-rootd.service.d/60-osexec-crash.conf
systemctl daemon-reload; systemctl restart agentbox-rootd.service agentboxd.service; ask oa hello crash
EOF
  approve crash
  vcheck "  ... it dies while its unit builds, and its next start stops that unit" <<'EOF'
within 240 test -e $N/crashed && within 60 sh -c 'journalctl -b -o cat --no-pager -u agentbox-rootd.service | grep -q "osbuild-apply@gen-[0-9]*.service is active: stopped$"'; r=$?; rlog | tail -n 30; exit $r
EOF
  vcheck "  ... the row ends failed EFFECT_FAILED, and the lock is free" <<'EOF'
ends crash 120 "failed EFFECT_FAILED " && within 30 idle
EOF
  vcheck "  ... the generation is discarded with no reboot, and every /bootpart/grub and ESP file keeps its SHA-256" <<'EOF'
m=$(rlog | sed -n "s/^.*pending $(cat $N/crash): holds the OS lock and builds \(gen-[0-9]*\)$/\1/p"); echo "$m: $(gens)"
[ -n "$m" ] && [ "$(gens)" = "$(cat $N/gens)" ] && [ "$(bid)" = "$(cat $N/boot)" ] && unarmed && sums | diff $N/sums -
EOF
  vcheck "rootd restarted with the generation built: oa asks" <<'EOF'
rm /etc/systemd/system/agentbox-rootd.service.d/60-osexec-crash.conf; systemctl daemon-reload; systemctl restart agentbox-rootd.service agentboxd.service && hold arm && ask oa hello restart
EOF
  approve restart
  vcheck "  ... it is built and not armed, and no file in /bootpart/grub or on the ESP changed" <<'EOF'
within 400 holds restart built && m=$(gen) && [ -e /bootpart/agentbox/gens/$m ] && unarmed && sums | diff $N/sums - &&
  journalctl -b -o cat --no-pager -u osbuild-apply@$m.service | grep -qx "os: clone $(running) -> $m"
EOF
  vcheck "  ... agentbox status and the login banner show the lock, and what is lost with it" <<'EOF'
$B status > $N/status; sed -n '/^os$/,/^[^ ]/p' $N/status; grep -q "^  lock: $(cat $N/restart) (os.pkg.install) holds it for $(gen): built, since " $N/status &&
  grep -q "^  warning: edits in /etc and manual apt runs made now are lost when $(gen) commits$" $N/status &&
  run-parts /etc/update-motd.d 2>/dev/null | grep -A 2 "^OS lock$" | tee /dev/stderr | grep -q "^  edits in /etc and manual apt runs made now are lost when $(gen) commits$"
EOF
  vcheck "  ... root's own os apply is busy, and builds nothing" <<'EOF'
o=$($B os apply --approve $(printf %064d 0) --no-reboot 2>&1) && exit 1; echo "$o"; echo "$o" | grep -q "^agentbox: os apply: busy: $(cat $N/restart) holds the OS lock for $(gen) (built)$"
EOF
  vcheck "  ... rootd stops within 30 s, and its next start discards the generation and fails the row, with no reboot" <<'EOF'
t0=$(date +%s); systemctl restart agentbox-rootd.service; t1=$(date +%s); echo "restarted in $((t1 - t0)) s"; systemctl restart agentboxd.service; go arm
[ $((t1 - t0)) -lt 30 ] && ends restart 120 "failed EFFECT_FAILED " && within 30 idle && [ "$(gens)" = "$(cat $N/gens)" ] && unarmed && [ "$(bid)" = "$(cat $N/boot)" ] && sums | diff $N/sums -
EOF
  vcheck "rootd killed with the trial armed: oa asks" <<'EOF'
hold reboot && ask oa hello armed
EOF
  approve armed
  vcheck "  ... pending.json names the row and the generation it replaces, and next_entry names the trial" <<'EOF'
within 400 holds armed armed && m=$(gen) && echo $m > $N/m && cat $M/os/pending.json && grep -q "\"op\":\"$(cat $N/armed)\"" $M/os/pending.json &&
  grep -q "\"replaces\":\"$(running)\"" $M/os/pending.json && envhas "next_entry=agentbox-$m-$(uname -r)"
EOF
  vcheck "  ... the row ends failed EFFECT_FAILED, with the one-time boot taken back and the lock free" <<'EOF'
systemctl kill -s KILL agentbox-rootd.service; ends armed 120 "failed EFFECT_FAILED " && within 30 idle && unarmed && envhas "saved_entry=$(committed)"; r=$?; go reboot; exit $r
EOF
  vcheck "  ... failed/ names the row; the generation is gone with no reboot, and grub.cfg and the ESP are as they were" <<'EOF'
m=$(cat $N/m); cat $M/os/failed/$m.json && grep -q "\"op\":\"$(cat $N/armed)\"" $M/os/failed/$m.json && [ "$(gens)" = "$(cat $N/gens)" ] && [ "$(bid)" = "$(cat $N/boot)" ] &&
  sums -e > $N/sums.now && grep -v /grubenv$ $N/sums | diff - $N/sums.now
EOF
  vcheck "a power cut after the INTENT: oa asks" <<'EOF'
systemctl restart agentboxd.service; hold arm && sums > $N/sums && ask oa hello cut
EOF
  approve cut
  vcheck "  ... its generation is built, and not armed" <<'EOF'
within 400 holds cut built && intent cut && unarmed
EOF
  old=$(bootid)
  hack/vm.sh cut
  wait_boot "$old" 900 || die "stops: no SSH after the power cut"
  vcheck "  ... the box boots the committed generation; the row ends failed EFFECT_FAILED, and the lock is free" <<'EOF'
go arm; [ "$(booted)" = "$(committed)" ] && ends cut 120 "failed EFFECT_FAILED " && within 60 idle
EOF
  vcheck "  ... the generation is discarded, and every /bootpart/grub and ESP file keeps its SHA-256" <<'EOF'
echo "$(gens)"; [ "$(gens)" = "$(cat $N/gens)" ] && unarmed && sums | diff $N/sums -
EOF
  ;;
fallback)
  up
  vcheck "fallback: health's commit is held; oa asks" <<'EOF'
nohold; hold commit && sums -e > $N/sums && gens > $N/gens && committed > $N/committed && ask oa hello fall
EOF
  old=$(bootid)
  approve fall
  wait_boot "$old" 900 || die "fallback: the approved row rebooted nothing"
  vcheck "  ... the box rebooted into the trial by itself; the row and its lock wait" <<'EOF'
gen > $N/m; m=$(cat $N/m); booted; row fall; [ "$(booted)" = "agentbox-$m-$(uname -r)" ] && [ "$(committed)" = "$(cat $N/committed)" ] && holds fall armed && is fall "executing  "
EOF
  old=$(bootid)
  wait_boot "$old" $((DEADLINE + 600)) || die "fallback: the boot deadline never rebooted the trial"
  vcheck "  ... health held a healthy trial, and the boot deadline fell back to the committed generation with no console input" <<'EOF'
[ "$(booted)" = "$(cat $N/committed)" ] && journalctl -b -1 -o cat --no-pager -u agentbox-health.service | grep "trial agentbox-$(cat $N/m)-.* is healthy and held" &&
  journalctl -b -1 -o cat --no-pager -u agentbox-boot-deadline.service | grep "agentbox-$(cat $N/m)-.* is not committed; rebooting into the committed generation"
EOF
  vcheck "  ... once health marked the trial failed, the row ends failed EFFECT_FAILED and the lock is free" <<'EOF'
ends fall 300 "failed EFFECT_FAILED " && within 60 idle; r=$?; nohold; journalctl -b -o cat --no-pager -u agentbox-health.service | tail -n 20; rlog | tail -n 20; exit $r
EOF
  vcheck "  ... failed/ names the row, the generation is pruned, and grub.cfg and the ESP are as they were" <<'EOF'
cat $M/os/failed/$(cat $N/m).json && grep -q "\"op\":\"$(cat $N/fall)\"" $M/os/failed/$(cat $N/m).json && [ "$(gens)" = "$(cat $N/gens)" ] && unarmed && sums -e | diff $N/sums -
EOF
  ;;
trial)
  up
  # ob's ask must live past the reboot, which ends its task: a task that ended completed keeps its asks
  vcheck "trial: health's commit is held; oa asks for hello, and ob, whose task then ends completed, for sl" <<'EOF'
nohold; hold commit && committed > $N/committed && ask oa hello first && ask ob sl second &&
  t=$(sq "select task from pending where id=?" "$(cat $N/second)") &&
  runuser -u agentbox -- python3 /run/osexec-line.py /run/agentbox-rootd/rootd.sock "{\"op\":\"task.stop\",\"task\":\"$t\",\"reason\":\"completed\"}" && is second "pending  "
EOF
  old=$(bootid)
  approve first
  wait_boot "$old" 900 || die "trial: the approved row rebooted nothing"
  vcheck "  ... the box rebooted into the trial, whose commit is held" <<'EOF'
gen > $N/m; m=$(cat $N/m); booted; [ "$(booted)" = "agentbox-$m-$(uname -r)" ] && holds first armed && gens > $N/gens && [ "$(committed)" = "$(cat $N/committed)" ]
EOF
  approve second
  vcheck "PLAN-8: ob's approved row ends refused BUSY during the trial, with no INTENT" <<'EOF'
ends second 60 "refused BUSY " && [ "$(intents second)" = 0 ] && holds first armed $(cat $N/m)
EOF
  vcheck "PLAN-8: ob's next ask is BUSY, with no pending row" <<'EOF'
n=$(sq "select count(*) from pending"); ask ob sl third && exit 1; grep -q '"code":"BUSY"' $N/ask.out && [ "$(sq "select count(*) from pending")" = "$n" ]
EOF
  vcheck "PLAN-8: maint logs busy, and no further generation appears" <<'EOF'
$B maint | tee /dev/stderr | grep -q '"os":"busy"' && rlog | grep "maint.run: busy: $(cat $N/first) holds the OS lock for $(cat $N/m)" && [ "$(gens)" = "$(cat $N/gens)" ]
EOF
  vcheck "  ... released, health commits the trial, and the row ends executed with its generation" <<'EOF'
m=$(cat $N/m); go commit; ends first 240 "executed  {\"gen\":${m#gen-}}" && [ "$(committed)" = "agentbox-$m-$(uname -r)" ] && within 60 idle && unarmed
EOF
  vcheck "  ... hello runs, agentbox status shows a free lock and the banner none, and no unit failed" <<'EOF'
hello && $B status | grep -A 1 "^os$" | tee /dev/stderr | grep -qx "  lock: free" && ! $B status --banner | grep "^OS lock$" && ! systemctl --failed --no-legend --plain | grep .
EOF
  vcheck "  ... RESULT names the generation, and the audit chain verifies" <<'EOF'
cat $M/audit/*.jsonl | grep '"type":"RESULT"' | grep "\"opId\":\"$(cat $N/first)\"" | tee /dev/stderr | grep -q "\"gen\":$(sed s/gen-// $N/m)" && $B audit verify
EOF
  ;;
room)
  up
  # 2/0 filled to 256 MiB below its limit, which leaves the .debs of a small closure their room in cas/; the pool then has
  # little more than quota.Reserve free. A package whose files alone take over 3 GiB, with a .deb below os.plan_max_bytes,
  # is the plan that is too large.
  vcheck "room: 2/0 is full but for 256 MiB, and oa asks for a package too large for the room" <<'EOF'
nohold; rm -f /var/lib/agentbox/data/osexec-filler
qg() { btrfs --format=json qgroup show -p -r -e $M | python3 -c "import json,sys; r=[q for q in json.load(sys.stdin)[\"qgroup-show\"] if q[\"qgroupid\"]==sys.argv[1]]; print(r[0][sys.argv[2]])" "$1" "$2"; }
btrfs filesystem sync $M; $B quota check
n=$(( $(qg 2/0 max_referenced) - $(qg 2/0 referenced) - (256 << 20) )); echo "filler $n"; fallocate -l $n $M/data/osexec-filler; btrfs filesystem sync $M; df -B1 $M
python3 - $M/os/lists > $N/big <<'P'
import glob, json, re, sys
d = sys.argv[1] + "/" + json.load(open(sys.argv[1] + "/current.json"))["id"] + "/lists/"
for f in sorted(glob.glob(d + "*Packages")):
    for s in open(f, encoding="utf-8").read().split("\n\n"):
        v = dict(re.findall(r"^([A-Za-z0-9-]+): (.*)$", s, re.M))
        if int(v.get("Installed-Size", 0)) > 3 << 20 and int(v.get("Size", 0)) < 3 << 29 and "Depends" not in v and "Pre-Depends" not in v:
            print(v["Package"])
            sys.exit()
P
cat $N/big; [ -s $N/big ] && sums > $N/sums && gens > $N/gens && ask oa $(cat $N/big) big
EOF
  approve big
  vcheck "  ... approved, it is refused BUSY with no INTENT and nothing downloaded" <<'EOF'
ends big 120 "refused BUSY " && [ "$(intents big)" = 0 ] && idle && nodeb && ! ran "fetch@debs-$(cat $N/big)" &&
  rlog | grep "pending $(cat $N/big)" | tee /dev/stderr | grep -q "the closure takes [0-9]* bytes, and the pool has"
EOF
  # an endless writer in man-db's postinst: random bytes, as the pool compresses
  vcheck "a postinst that writes without end: ob asks for a package with a manual page" <<'EOF'
cp -p /var/lib/dpkg/info/man-db.postinst $N/man-db.postinst && sed 's|^set -e$|set -e; while :; do dd if=/dev/urandom of=/var/lib/osexec-fill bs=1M \|\| :; done|' $N/man-db.postinst > /var/lib/dpkg/info/man-db.postinst &&
  grep -c osexec-fill /var/lib/dpkg/info/man-db.postinst && ask ob sl endless
EOF
  approve endless
  vcheck "  ... the build stops at disk.reserve_bytes, and the row ends failed EFFECT_FAILED with the lock free and its container gone" <<'EOF'
ends endless 600 "failed EFFECT_FAILED "; r=$?; cat $N/man-db.postinst > /var/lib/dpkg/info/man-db.postinst; within 300 idle || r=1
journalctl -b -o cat --no-pager -u "osbuild-apply@*" | tail -n 20
journalctl -b -o cat --no-pager -u "osbuild-apply@*" | grep "discarded: the pool has [0-9]* bytes free, below disk.reserve_bytes (2147483648): the build stops" && exit $r
exit 1
EOF
  vcheck "  ... auditd never entered its disk-full mode, and nothing of the generation is left" <<'EOF'
! journalctl -b -o cat --no-pager -u agentbox-auditd.service | grep "disk-full mode" && [ "$(gens)" = "$(cat $N/gens)" ] && sums | diff $N/sums - && $B audit verify
EOF
  vcheck "  ... and no unit failed" <<'EOF'
rm -f /var/lib/agentbox/data/osexec-filler; ! systemctl --failed --no-legend --plain | grep .
EOF
  ;;
*) die "unknown scenario $s (install, release, refused, stops, fallback, trial or room)" ;;
esac; done
echo 'systemctl poweroff' | root >/dev/null 2>&1 || :
while running; do sleep 2; done # a gate run next on this disk must not find the box still shutting down
grep -q '^[0-9:]* FAIL' "$OUT" && { echo "osexec gate: FAIL; see $OUT"; exit 1; }
grep -q 'ABORT' "$OUT" && exit 1
echo "osexec gate: all checks passed"
