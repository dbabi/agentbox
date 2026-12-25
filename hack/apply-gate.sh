#!/bin/sh
# os apply gates (PLAN.md week 1 day 4, ARCHITECTURE.md §3.3 and the §15 row 1-2) on the local QEMU VM. Each change of the
# OS runs on root's path (#740): `agentbox os apply ... --no-reboot` has rootd build it at once in osbuild-apply@, with an
# alert in place of an approver's signature, and the gate makes the reboot. Every scenario checks that alert, once in the
# audit chain and once to ntfy, and how rootd's row of the change ended.
#   hack/apply-gate.sh none|tpm2|tpm2+tang [uefi|bios] [install|setup|cycles|breaks|cuts|proposed|signed|health|bootchain ...]
#   default: the first five, in order; proposed, signed, health and bootchain run only when named
# uefi (default) is the host's arch, bios amd64 under TCG (hack/gate.sh's boot modes).
# install  hack/gate.sh's unattended install and install checks.
# setup    checks what firstboot left (gate.sh's release as /var/lib/agentbox/current, agentbox-health.timer enabled,
#          `os mark-last-good` run, which refuses from then on), and refreshes the apt lists that a change is planned
#          from. It sets a boot deadline of DEADLINE s (default 300) and two test hooks: root's change, and one that an
#          approver signs, may touch protected packages, as these scenarios change the kernel, systemd, dracut and the boot
#          loader (AGENTBOX_TEST_OS_PROTECTED), and a file keeps health from telling rootd that a trial is healthy
#          (AGENTBOX_TEST_OS_HOLD).
# cycles   holds systemd one archive version back (in place, a test fixture: the install took the newest), then gen-2
#          removes the newest kernel and gen-3 brings it back with every systemd binary upgraded (a kernel and systemd
#          change whose initrd dracut builds inside the nspawn), gen-4 reinstalls apt itself, over the lists and .debs its
#          build binds read-only (#739), and prunes gen-1; then current cold-boots and previous boots once, where health
#          alerts ntfy once though it runs more than once (#213). (Run again on a used box, the generation numbers are
#          higher and the oldest one is pruned.)
# breaks   first a build whose own initrd lacks clevis (btrfs in none mode): the initrd gate refuses it before any
#          reboot, with one alert and nothing of the new generation left. Then GRUB writers under names gen-1 doesn't
#          mask: a unit that runs grub-editenv, then a drop-in that gives another unit one, each fail the build the same
#          way, which names the unit, file, line and tool and says to mask the unit; masked, the build passes, and its
#          trial is the one broken in GRUB, whose kernel-less entry rootd has dropped from grub.cfg. Retention refuses to
#          prune a leftover while a kept fstab binds its boot dir. Then a trial broken in the initrd (clevis removed;
#          btrfs in none mode), in fstab (/boot bound to the parent's dir; a /boot device that never appears), by a unit
#          that blocks boot forever, and by its own GRUB settings (a grub.d snippet that adds a kernel argument, which
#          must not commit): each falls back to the committed generation with no console input, its row ends failed and
#          its generation goes. Then a clean apply commits, and an emptied grubenv boots that committed generation, not
#          entry 0, as does a saved_entry that names no entry: the boot deadline leaves both up while saved_entry is
#          still wrong, and rootd has it restored, at that boot and after one health run.
# cuts     QMP power cuts (vm.sh cut) at five points of an apply and right after it returns: rootd ends the row of each
#          interrupted build failed, with nothing of it left, and the last one's trial commits. Then the grubenv a cut can
#          leave split between GRUB and Linux, a next_entry write that fails after its rename, whose one-time boot rootd
#          takes back, and a clean apply that commits. At "boot once" a grub-editenv first on the unit's PATH holds
#          `set next_entry=`, so that cut lands with pending.json on disk and next_entry not yet written. The cuts hit a
#          bad moment for GRUB only by chance, so a run is logged (hack/powercut.sh log): one more apply, trial and
#          commit; a failed trial (its fstab names a /boot device that never appears, so emergency mode reboots it),
#          which rootd has settled and deleted on the committed boot; and the 6th and 7th tasks of agent pc, whose starts
#          each snapshot the workspace and prune the oldest snapshot past the newest 5. powercut.sh grub reads /bootpart as
#          GRUB does after every write to it, and each split it lists (GRUB reads the old grubenv, Linux the new) boots,
#          where rootd must settle it. Then the disk boots at 4 flushes from SSH on the failed trial's fallback boot to
#          the end of its row, and at 4 flushes of the two task starts: rootd.db must pass integrity_check, and once rootd
#          has started, its snapshot rows and the snapshot subvolumes must name each other (powercut.sh boot). Needs the
#          podman machine on a Mac, sudo podman on Linux, and the 25 GiB free that powercut.sh log needs, which cuts checks
#          before its first cut (powercut.sh room).
# proposed dracut's pending update from resolute-proposed (#111), whose initrd has busybox applets in place of
#          coreutils. rootd's planner gets the pocket (on the archive the seed checks) as a test origin of
#          AGENTBOX_TEST_OS_ORIGINS (#739), which may give only dracut's binaries and busybox-initramfs. The apply upgrades
#          every installed dracut binary and busybox-initramfs to the newest version that leaves, and must take nothing
#          else from the pocket; the trial boots and commits on those versions, its initrd has busybox, and clevis unlocks
#          LUKS from it. A second apply from that generation reinstalls the kernel, so that dracut builds the initrd and
#          its lsinitrd lists it for the initrd gate; that trial boots and unlocks too. tpm2+tang then boots once with Tang
#          down: no unlock and a reboot once the LUKS prompt times out, then an unlock with no input once Tang is back.
#          Rerun it when the pocket moves (#111).
# signed   the human's path (#740). boxadmin's `os plan`, with no sudo, leaves a row that waits, with nothing built and the
#          OS lock free. This machine is the laptop: its own agentbox approve, over ssh with the VM key, signs nothing when
#          a wrong closure prefix is typed, and signs once with the right one. The box then builds, reboots and commits by
#          itself, and the row ends executed, with no alert that root changed the OS. `os apply --approve` is an unknown
#          flag, and /bootpart is read-only in rootd's mount table. Last, with rootd stopped in a trial boot nothing
#          commits, and the boot deadline falls back.
# health   what a trial has to be before it commits (#741). Each of these is put in a trial after its build, alone: ntfy that
#          exits at each start, a masked agentbox-keys, a DNS server that never answers, a flush of the firewall at boot,
#          disk.reserve_bytes above the free space, and a tailnet that the base is in and the trial is logged out of. Health
#          finds that and nothing else, and the boot deadline falls back. A boot deadline that exits has health alert once
#          and reboot into the committed generation itself. A clean trial then commits, with the tailnet up in both. So do
#          four that differ from it only as their base does: with no DNS answer, with no IPv4 default route, with no default
#          route and no DNS server at all, and with 1.5 GiB free and a reserve of 1 GiB. That pool is over 92% full: health
#          alerts once, and a new task is refused disk_full. A stand-in for tailscale's CLI plays the tailnet: no gate box
#          has one.
# bootchain what a commit does to the boot loader, which all generations share (#742). First a signed change with no loader
#          package, on a box whose grubenv nothing can read and, with UEFI, whose loader is not the packages': its arm makes
#          a fresh grubenv, with one alert, and no loader file changes. Root's upgrade of shim-signed (grub-pc on BIOS), which
#          nobody signed, waits with one alert, and the next signed change writes it, whatever that changes. That commit is
#          logged (hack/powercut.sh log), and the disk then boots at every flush of its boot-chain step. With UEFI that step
#          has shim-signed's own check look at the kernel of every kept generation. The gate signs one of them with a key
#          named after a revoked one: here the shim before the newest is below the box's SBAT level, so the generation goes.
#          The new loader boots, and only then takes the place of the one before it at the disk's other path. Then two signed
#          upgrades of shim-signed, each with such a kernel: with a previous shim that this box starts, that one goes in and
#          boots, and the generation stays; with none, the generation goes. That last loader's GRUB is cut to half: the box
#          boots by the other path with no input, and puts the loader there back, with one alert. On BIOS the box instead
#          boots once with GRUB's modules out of /bootpart, and a debconf answer that names another disk has the step write
#          nothing, with one alert. Last, on both, a trial whose grub.d script makes a grub.cfg that GRUB can't read falls
#          back, and with a grubenv that GRUB can't read the box boots the committed generation. The laptop of signed signs
#          here too. Needs what cuts needs for its replays.
# Every apply also checks that apt ran none of the box's update hooks: update-success-stamp stays as it was.
# Checks print PASS/FAIL to .vm/apply-gate-<mode>[-bios].txt, command output goes to .vm/apply-gate-<mode>[-bios].log;
# exit 1 on any FAIL. AGENTBOX_VM_ID and AGENTBOX_ISO_DIR pass through to vm.sh and gate.sh. AGENTBOX_BOOTCHAIN_CUTS=<n> has
# bootchain boot the disk at n flushes of its logged step, spread over it, in place of each one: 80 of them take 3 to 4 hours.
# Test VMs only (password "x").
set -eu
ROOT=$(cd "$(dirname "$0")/.." && pwd)
cd "$ROOT"
VM="$ROOT/.vm"
ENC=${1:?usage: hack/apply-gate.sh none|tpm2|tpm2+tang [uefi|bios] [install|setup|cycles|breaks|cuts|proposed|signed|health|bootchain ...]}
case "$ENC" in none|tpm2|tpm2+tang) ;; *) echo "usage: hack/apply-gate.sh none|tpm2|tpm2+tang [uefi|bios] [scenario ...]" >&2; exit 2 ;; esac
shift
BOOT=uefi; case ${1:-} in uefi|bios) BOOT=$1; shift ;; esac
TAG=$ENC; [ "$BOOT" = uefi ] || TAG=$ENC-bios
[ $# -gt 0 ] || set -- install setup cycles breaks cuts
DEADLINE=${DEADLINE:-300}
OUT="$VM/apply-gate-$TAG.txt" LOG="$VM/apply-gate-$TAG.log"
A=/var/lib/agentbox/current/bin/agentbox
HOLD=/var/lib/agentbox/apply-gate # health waits to tell rootd of a healthy trial while $HOLD/commit exists
mkdir -p "$VM"
fails=0
# a laptop that idles to sleep freezes the VM and the Tang container mid-scenario, and the wall-clock waits then fail
! command -v caffeinate >/dev/null || { caffeinate -i -w $$ & }

log() { printf '%s %s\n' "$(date +%H:%M:%S)" "$*" | tee -a "$OUT"; }
die() { log "ABORT $*"; exit 1; }
# CODE names the variables it uses ("\$C" or '$C'), so eval expands what the guest reported as data, never as code
# (hack/apply_gate_test.go replays every check line with values that are shell syntax)
check() { if (eval "$2") >>"$LOG" 2>&1; then log "PASS $1"; else log "FAIL $1"; fails=$((fails+1)); fi; }
vssh() { hack/vm.sh ssh "$@"; }
root() { { echo x; cat; } | hack/vm.sh ssh 'sudo -S -p "" sh -s'; } # stdin: a script run as root on the VM
bootid() { vssh cat /proc/sys/kernel/random/boot_id 2>/dev/null || :; }
booted() { vssh 'g=$(findmnt -no FSROOT /); echo "agentbox-${g#/@}-$(uname -r)"'; }
committed() { vssh cat /bootpart/agentbox/committed; }
# deadline_fired ENTRY: the boot before this one ended with the boot deadline rebooting ENTRY, not with a crash or the
# watchdog (-b -1: journalctl rejects /proc's dashed boot_id)
deadline_fired() { echo 'journalctl -b -1 -o cat -u agentbox-boot-deadline.service' | root | grep -qxF "agentbox: boot deadline: $1 is not committed; rebooting into the committed generation"; }
# sysd: the versions of the installed binaries built from source systemd
sysd() { root <<'EOF'
dpkg-query -W -f '${source:Package} ${Version} ${db:Status-Abbrev}\n' | awk '$1 == "systemd" && $3 == "ii" {print $2}' | sort -u
EOF
}
running() { [ -f "$VM/qemu.pid" ] && kill -0 "$(cat "$VM/qemu.pid")" 2>/dev/null; }
# wait_boot OLD SECONDS [JOB]: until SSH answers from a boot other than OLD; false as soon as JOB, the background job
# that boots the VM, has exited (it runs until the VM powers off)
wait_boot() {
  end=$(( $(date +%s) + $2 ))
  while :; do
    b=$(bootid); [ -n "$b" ] && [ "$b" != "$1" ] && return 0
    [ "$(date +%s)" -lt $end ] && { [ -z "${3:-}" ] || kill -0 "$3" 2>/dev/null; } || return 1
    sleep 5
  done
}
# boot_bg CMD...: run CMD, a VM boot that runs until the VM powers off, in the background with its output in LOG, and
# wait for SSH. If CMD ends first (vm.sh or powercut.sh refused to start the VM), abort with what it printed (#545).
boot_bg() {
  n=$(( $(wc -c <"$LOG") ))
  "$@" >>"$LOG" 2>&1 &
  j=$!
  wait_boot none 900 $j && return 0
  ! kill -0 $j 2>/dev/null || die "$*: no SSH (see $VM/boot-*.log)"
  die "$* ended before SSH answered: $(tail -c +$((n + 1)) "$LOG" | tail -n 5)"
}
# wait_root SECONDS CMD: until CMD succeeds as root on the VM (the health timer runs every minute)
wait_root() {
  end=$(( $(date +%s) + $1 ))
  until printf '%s\n' "$2" | root >>"$LOG" 2>&1; do [ "$(date +%s)" -lt $end ] || return 1; sleep 10; done
}
settled() { wait_root 300 "test ! -e /var/lib/agentbox/os/pending.json"; }
up() {
  [ "$ENC" != tpm2+tang ] || hack/vm.sh tang up >>"$LOG"
  if running; then wait_boot none 900 || die "no SSH (see $VM/boot-*.log)"; else boot_bg hack/vm.sh boot; fi
}
status() { echo "$A os status" | root >>"$LOG" 2>&1 || :; }
# qstore: a test store in a new qgroup 1/999 under 2/0 with a 64 MiB exclusive limit, as agent add makes a 1/N
qstore() { root >>"$LOG" 2>&1 <<'EOF'
set -e
M=/var/lib/agentbox S=/var/lib/agentbox/data/gate-quota
btrfs subvolume create $S >/dev/null && chown nobody $S
btrfs qgroup create 1/999 $M && btrfs qgroup assign "0/$(btrfs inspect-internal rootid $S)" 1/999 $M && btrfs qgroup assign 1/999 2/0 $M
btrfs qgroup limit -e 64M 1/999 $M && btrfs quota rescan -W $M
EOF
}
# qfill: qgroups read consistent, and the test store's writer gets EDQUOT at 64 MiB; then the store goes
qfill() { root <<'EOF'
M=/var/lib/agentbox S=/var/lib/agentbox/data/gate-quota
F=/sys/fs/btrfs/$(btrfs filesystem show $M | sed -n "s/.* uuid: \([0-9a-f-]*\).*/\1/p")/qgroups/inconsistent; f=$(cat $F)
e=$(runuser -u nobody -- dd if=/dev/urandom of=$S/fill bs=1M count=200 conv=fsync 2>&1); n=$(stat -c %s $S/fill)
echo "inconsistent $f, wrote $n: $e"; journalctl -k -b -o cat | grep "qgroup marked inconsistent" || :
btrfs subvolume delete $S >/dev/null && btrfs subvolume sync $M && btrfs qgroup destroy 1/999 $M; btrfs qgroup clear-stale $M >/dev/null 2>&1 || :
[ "$f" = 0 ] && echo "$e" | grep -aq "Disk quota exceeded" && [ "$n" -le $((64 << 20)) ]
EOF
}
# stamp: the mtime of the file apt's 15update-stamp hook touches after every successful apt-get update
stamp() { echo 'stat -c %Y /var/lib/apt/periodic/update-success-stamp 2>/dev/null || :' | root; }
# shellcheck source=hack/preflight.sh
. hack/preflight.sh
tsrepo
# op_gen: from apply.out, OP, rootd's row of the change, and M, the generation it builds; false if it started none
op_gen() {
  OP=$(sed -n 's/^\(pnd_[0-9A-Z]*\) builds gen-[0-9]*$/\1/p' "$VM/apply.out")
  M=$(sed -n 's/^pnd_[0-9A-Z]* builds \(gen-[0-9]*\)$/\1/p' "$VM/apply.out")
  [ -n "$M" ]
}
# row: the state, reason and result of rootd's row OP, those it has
row() { root <<EOF
python3 - $OP <<'P'
import sqlite3, sys
db = sqlite3.connect("file:/var/lib/agentbox/rootd.db?mode=ro", uri=True)
print(*filter(None, db.execute("SELECT state, reason, result FROM pending WHERE id = ?", sys.argv[1:]).fetchone() or ()))
P
EOF
}
# closure: what the row OP binds: its closure hash, then each entry's action, package, version and suite
closure() { root <<EOF
python3 - $OP <<'P'
import json, sqlite3, sys
db = sqlite3.connect("file:/var/lib/agentbox/rootd.db?mode=ro", uri=True)
b = json.loads(db.execute("SELECT bound FROM pending WHERE id = ?", sys.argv[1:]).fetchone()[0])
print(b["closureHash"])
for e in b["entries"]:
    print(e["op"], e["package"], e["version"], e["suite"])
P
EOF
}
# ended ROW: the row OP reads as ROW within 5 minutes
ended() {
  end=$(( $(date +%s) + 300 ))
  until r=$(row); [ "$r" = "$1" ]; do [ "$(date +%s)" -lt $end ] || { echo "$OP: $r, not $1"; return 1; }; sleep 5; done
}
# alerts: how often the audit chain has the alert that root changes the OS by OP, then how often ntfy took it
alerts() { root <<EOF
cat /var/lib/agentbox/audit/*.jsonl | grep '"reason":"os_root_apply"' | grep -c '"op":"$OP"' || :
journalctl -o cat --no-pager -u agentbox-rootd.service | grep -c 'alert sent: root changes the OS .* $OP builds ' || :
EOF
}
# alerted N: both have it N times within a minute
alerted() {
  end=$(( $(date +%s) + 60 ))
  until n=$(alerts | xargs); [ "$n" = "$1 $1" ]; do [ "$(date +%s)" -lt $end ] || { echo "$OP: alerts $n"; return 1; }; sleep 3; done
}
# gone: nothing of the generation M is left, and no one-time boot is set
gone() { root <<EOF
! btrfs subvolume list / | grep -qw @$M && test ! -e /bootpart/agentbox/gens/$M && ! grep -qF agentbox-$M- /boot/grub/grub.cfg &&
  ! grub-editenv /boot/grub/grubenv list | grep -q '^next_entry=.' && test ! -e /var/lib/agentbox/os/pending.json
EOF
}
# apply ARGS: root's os apply ARGS --no-reboot, which follows the build to its end, with its exit status; sets OP and M
# shellcheck disable=SC2034 # s is read by the check string, which check evals
apply() {
  s=$(stamp) R=0
  echo "$A os apply $* --no-reboot" | root >"$VM/apply.out" 2>&1 || R=$?
  cat "$VM/apply.out" >>"$LOG"
  op_gen || die "os apply $* started nothing: $(tail -n 3 "$VM/apply.out")"
  check "os apply $*: apt ran no update hook on the running generation" '[ "$(stamp)" = "$s" ]'
  check "os apply $*: one alert that root changes the OS, in the audit chain and to ntfy" 'alerted 1'
  return "$R"
}
# build ARGS: apply ARGS, which must build; sets E, the entry of the new generation, and K, its kernel
build() {
  apply "$@" || die "os apply $* failed: $(tail -n 3 "$VM/apply.out")"
  E=$(sed -n 's/^built gen-[0-9]*: the next boot tries \(agentbox-[^ ]*\) once.*/\1/p' "$VM/apply.out")
  [ -n "$E" ] || die "no boot entry in the apply output"
  K=${E#agentbox-"$M"-}
}
# refused NAME WHY ARGS: os apply ARGS must fail, discarding the generation it cloned (M) for WHY in its one ALERT, sent to
# ntfy once, and leave nothing of M; its row ends failed, and the committed C stays committed and booted
# shellcheck disable=SC2034 # WHY is read by the check strings, which check evals
refused() {
  N=$1 WHY=$2; shift 2
  ! apply "$@" || die "$N: os apply built a trial"
  check "$N: os apply discarded $M for exactly the reason expected" 'grep -qxF "agentbox: ALERT: build $M discarded: $WHY" "$VM/apply.out"'
  check "$N: one ALERT, sent to ntfy once" '[ "$(grep -c "^agentbox: ALERT:" "$VM/apply.out")" = 1 ] && [ "$(grep -cF "agentbox: alert sent: os apply discarded the generation it was building" "$VM/apply.out")" = 1 ]'
  check "$N: its row failed, with no subvolume, boot dir, grub.cfg entry, next_entry or pending.json for $M; $C still committed and booted" '[ "$(row)" = "failed EFFECT_FAILED" ] && gone && [ "$(committed)" = "$C" ] && [ "$(booted)" = "$C" ]'
}
# hold SECONDS: from now on, and across a reboot of this generation, each osbuild-apply@ unit first waits for /run/gate-go,
# for SECONDS at most: a check then reads what a boot found before rootd has it settled. release ends that.
hold() { root >>"$LOG" 2>&1 <<EOF
set -e
rm -f /run/gate-go
mkdir -p /etc/systemd/system/osbuild-apply@.service.d
cat > /etc/systemd/system/osbuild-apply@.service.d/50-gate.conf <<'D'
[Service]
TimeoutStartSec=infinity
ExecStartPre=/bin/sh -c "i=0; until [ -e /run/gate-go ] || [ \$\$i -ge $1 ]; do i=\$\$((i + 1)); sleep 1; done"
D
systemctl daemon-reload
sync
EOF
}
release() { echo 'set -e; touch /run/gate-go; rm -r /etc/systemd/system/osbuild-apply@.service.d; systemctl daemon-reload; sync' | root >>"$LOG" 2>&1; }
reboot_vm() { echo 'systemctl reboot' | root >/dev/null 2>&1 || :; }
# the §3.3 build left nothing behind in the running generation
clean_root() {
  check "$1: no grub diversion, no policy-rc.d" "echo '! dpkg-divert --list | grep -q -e update-grub -e grub-install && test ! -e /usr/sbin/policy-rc.d' | root"
  check "$1: /boot is the booted generation's own dir, modules present" "echo 'g=\$(findmnt -no FSROOT /); [ \"\$(findmnt -n -o FSROOT /boot)\" = /agentbox/gens/\${g#/@} ] && test -d /lib/modules/\$(uname -r)' | root"
}
# trial NAME: reboot into the built trial E, which commits
trial() {
  old=$(bootid); reboot_vm
  wait_boot "$old" 900 || die "$1: no SSH after the trial reboot"
  commits "$1"
}
# commits NAME: the box runs the trial E; health finds it healthy, and rootd starts the unit that commits it and ends its
# row. That unit then prunes and has rootd check qgroups, whose rescan refuses the next apply as busy: wait for its end.
commits() {
  check "$1: boots $M (rootflags=subvol=@$M)" 'vssh grep -qw "rootflags=subvol=@$M" /proc/cmdline'
  wait_root 420 "[ \"\$(cat /bootpart/agentbox/committed)\" = $E ] && test ! -e /var/lib/agentbox/os/pending.json" || :
  check "$1: osbuild-apply@$M committed $E" '[ "$(committed)" = "$E" ] && vssh "grub-editenv /boot/grub/grubenv list" | grep -qx "saved_entry=$E" && echo "journalctl -b -o cat -u osbuild-apply@$M.service" | root | grep -qxF "os: committed $E"'
  check "$1: its row $OP is executed" 'ended "executed {\"gen\":${M#gen-}}"'
  wait_root 600 "! systemctl is-active -q osbuild-apply@$M.service" || die "$1: osbuild-apply@$M still runs 10 minutes after its commit"
  clean_root "$1"
  status
}
# wait_gen ENTRY OLD SECONDS: until a boot other than OLD runs ENTRY
wait_gen() {
  end=$(( $(date +%s) + $3 ))
  while :; do
    id=$(bootid)
    [ -n "$id" ] && [ "$id" != "$2" ] && [ "$(booted 2>/dev/null)" = "$1" ] && return 0
    [ "$(date +%s)" -lt $end ] || return 1
    sleep 5
  done
}
# fallback NAME SECONDS [TRIED]: reboot into the broken trial E; within SECONDS, with no console input, the box must run
# the committed generation C again, after GRUB took the one-shot boot of E. Settle marks a trial failed once any other
# generation boots, so the console since the reboot must also show TRIED (the trial's kernel ran). A trial that comes
# up (and so needs health plus the deadline) is logged. rootd then ends the row OP failed, and M goes with it.
# shellcheck disable=SC2034 # off and I are read by the check strings, which check evals
fallback() {
  C=$(committed); old=$(bootid); t0=$(date +%s); seen=; TRIED=${3:-}
  S=$(ls -t "$VM"/boot-*.log | head -n 1); off=$(( $(wc -c <"$S") + 1 )) # vm.sh boot logs every reboot to one file
  I=$(vssh stat -c %i /boot/grub/grubenv)
  reboot_vm
  while :; do
    id=$(bootid) b=
    [ -z "$id" ] || [ "$id" = "$old" ] || b=$(booted 2>/dev/null) || :
    [ "$b" = "$C" ] && break
    if [ "$b" = "$E" ] && [ -z "$seen" ]; then seen=1; log "$1: the trial came up ($(vssh systemctl is-system-running)); health must refuse it"; fi
    if [ $(( $(date +%s) - t0 )) -ge "$2" ]; then # no unattended fallback: record it, power-cycle, go on
      log "FAIL $1: not back on $C within $2 s; QMP reset"; fails=$((fails+1))
      hack/vm.sh cut; wait_gen "$C" "$old" 900 || die "$1: no $C after the reset"; settled || :; return 0
    fi
    sleep 5
  done
  log "$1: back on $C after $(( $(date +%s) - t0 )) s"
  check "$1: falls back to the committed $C" '[ "$(committed)" = "$C" ]'
  # GRUB's 00_header empties next_entry when it boots it, in place (same inode); Linux replaces grubenv by rename
  check "$1: GRUB took the one-shot boot of $E" '[ -n "$I" ] && [ "$(vssh stat -c %i /boot/grub/grubenv)" = "$I" ] && vssh "grub-editenv /boot/grub/grubenv list" | grep -qx next_entry='
  [ -z "$TRIED" ] || check "$1: the console shows the trial $M ran ($TRIED)" 'tail -c +"$off" "$S" | grep -aqwF -e "$TRIED"'
  failed "$1"
  status
}
# failed NAME: the trial of M, which the box fell back from, is marked failed, its row OP ends failed, and M goes with it
failed() {
  settled || :
  check "$1: trial $M marked failed" 'echo "test -e /var/lib/agentbox/os/failed/$M.json && test ! -e /var/lib/agentbox/os/pending.json" | root'
  check "$1: its row $OP failed, and nothing of $M is left" 'ended "failed EFFECT_FAILED" && gone'
}
# agent pc's sh tasks (AGENTBOX_TEST_CLI=sh in /run, as hack/tasks-gate.sh has it, so each boot needs pc_cli again)
pc_cli() { root >>"$LOG" 2>&1 <<'EOF'
set -e
mkdir -p /run/systemd/system/agentboxd.service.d
printf '[Service]\nEnvironment=AGENTBOX_TEST_CLI=sh\n' > /run/systemd/system/agentboxd.service.d/50-apply-gate.conf
systemctl daemon-reload
systemctl restart agentboxd.service
EOF
}
pc_add() { root >>"$LOG" 2>&1 <<EOF
set -e
$A agent add --name pc || $A agent list | grep -q '"name":"pc","active":true'
u=\$(id -u ag-pc) i=0
until systemctl is-active -q user@\$u.service; do i=\$((i + 1)); [ \$i -lt 50 ] || exit 1; sleep 0.2; done
EOF
}
# pc_task: one sh task of agent pc, run to completion; its start snapshots the workspace, then prunes past the newest 5.
# It waits out a quota fence first: Linux can mark qgroups inconsistent once it has dropped the generations an apply
# pruned, and rootd then refuses writing ops, task.new among them, until its rescan ends (#209). A drop can also mark
# them between that wait and task new (#665). So a task new refused BUSY with the reason quota_fence waits the fence
# out and runs again, 3 times at most, as nofence does in hack/tasks-gate.sh (#230). Any other refusal fails at once.
pc_task() { root >>"$LOG" 2>&1 <<EOF
set -e
n=0
while :; do
  i=0; until $A quota check | grep -q '"fenced":false'; do i=\$((i + 1)); [ \$i -lt 300 ] || exit 1; sleep 1; done
  echo 'date +%s%N >> /workspace/pc.log' | $A task new --agent pc --cli sh --deadline 2m > /tmp/pc-new && break
  cat /tmp/pc-new; n=\$((n + 1))
  [ \$n -le 3 ] && grep -q '"code":"BUSY"' /tmp/pc-new && grep -q '"reason":"quota_fence"' /tmp/pc-new || exit 1
done
cat /tmp/pc-new
t=\$(sed -n 's/.*"task":"\(task_[0-9A-Z]*\)".*/\1/p' /tmp/pc-new); [ -n "\$t" ]
i=0
until $A task list | python3 -c 'import json, sys
r = [x.get("end_reason") for x in json.load(sys.stdin)["tasks"] if x["task"] == sys.argv[1]]
sys.exit(0 if r == ["completed"] else 2 if r and r[0] else 1)' "\$t"; do
  [ \$? = 1 ] || exit 1; i=\$((i + 1)); [ \$i -lt 300 ] || exit 1; sleep 0.2
done
EOF
}
# pc_snaps TASKS SNAPS: rootd.db has at least TASKS tasks of agent pc (on a fresh box exactly that many, and one more
# for each start the quota fence refused after its snapshot) and SNAPS task-start snapshot rows, and its snapshots dir
# holds those SNAPS subvolumes
pc_snaps() { root <<EOF
python3 - $1 $2 <<'P'
import glob, sqlite3, sys
db = sqlite3.connect("file:/var/lib/agentbox/rootd.db?mode=ro", uri=True)
tasks = db.execute("SELECT count(*) FROM task_registry WHERE agent = 'pc'").fetchone()[0]
rows = {i for (i,) in db.execute("SELECT id FROM workspace_snapshots WHERE agent = 'pc' AND kind = 'task-start'")}
subs = {p.split("/")[-1] for p in glob.glob("/var/lib/agentbox/data/agents/pc/snapshots/snap_*")}
print("agent pc: %d tasks, %d task-start rows, %d snapshot subvolumes" % (tasks, len(rows), len(subs)))
sys.exit(not (tasks >= int(sys.argv[1]) and len(rows) == int(sys.argv[2]) and rows == subs))
P
EOF
}
# with_top CMDS: run CMDS as root with the btrfs top level at $T
with_top() {
  { echo 'set -e; T=/run/gate-top; mkdir -p $T; mount -o subvolid=5 "$(findmnt -n -v -o SOURCE /)" $T'; printf '%s\n' "$1"; echo 'umount $T'; } | root >>"$LOG" 2>&1
}

sc_install() { hack/gate.sh "$ENC" "$BOOT" >>"$LOG" 2>&1 || die "install gate failed (see $LOG and $VM/gate-$TAG.txt)"; cat "$VM/gate-$TAG.txt" >>"$OUT"; }

sc_setup() {
  up
  root >>"$LOG" 2>&1 <<EOF || die "setup failed"
set -e
# a name of its own: gate.sh's 50-gate.conf is what keeps rootd from building the task image at every boot (#757)
hook() { mkdir -p /etc/systemd/system/\$1.d; printf '%s\n' '[Service]' "Environment=\$2" > /etc/systemd/system/\$1.d/50-apply-gate.conf; }
hook agentbox-boot-deadline.service AGENTBOX_BOOT_DEADLINE_SEC=$DEADLINE
hook agentbox-rootd.service AGENTBOX_TEST_OS_PROTECTED=1
hook agentbox-health.service AGENTBOX_TEST_OS_HOLD=$HOLD
systemctl daemon-reload
systemctl show -p Environment agentbox-rootd.service | grep AGENTBOX_TEST_NO_IMAGE_BUILD=1
systemctl restart agentbox-rootd.service agentboxd.service
$A maint | tee /dev/stderr | grep -q '"lists":"refreshed"'
sync # a power cut right after setup must not lose the drop-ins
EOF
  check "setup: the box boots by $BOOT" '[ "$(vssh "test -d /sys/firmware/efi && echo uefi || echo bios")" = "$BOOT" ]'
  check "setup: firstboot installed the release and enabled the health timer" 'echo "test -x $A && test -e /var/lib/agentbox/.firstboot-done && systemctl is-enabled agentbox-health.timer" | root'
  check "setup: the booted generation is committed, and os mark-last-good, firstboot's own, refuses" '[ "$(committed)" = "$(booted)" ] && ! r=$(echo "$A os mark-last-good 2>&1" | root) && printf "%s\n" "$r" | grep -q "^agentbox: os mark-last-good: only firstboot runs it, "'
  check "setup: boot deadline armed" "vssh systemctl is-active agentbox-boot-deadline.service"
  status
}

sc_cycles() {
  up
  # the install took the archive's newest systemd, so no closure could upgrade it: set every installed binary of source
  # systemd one archive version back, in place (os.apply itself never downgrades), and cycle 2 upgrades them for real
  root >"$VM/systemd.out" 2>&1 <<'EOF' || { cat "$VM/systemd.out" >>"$LOG"; die "cycles: could not set systemd one archive version back"; }
set -e
export DEBIAN_FRONTEND=noninteractive NEEDRESTART_SUSPEND=1
apt-get -q update </dev/null
SN=$(apt-cache policy systemd | sed -n 's/^ *Candidate: //p') SO=
for v in $(apt-cache madison systemd | awk -F'|' '{gsub(/ /, "", $2); print $2}'); do
  dpkg --compare-versions "$v" lt "$SN" && { [ -z "$SO" ] || dpkg --compare-versions "$v" gt "$SO"; } && SO=$v
done
[ -n "$SO" ] || { echo "the archive has no systemd older than $SN"; exit 1; }
P=$(dpkg-query -W -f '${binary:Package} ${source:Package} ${db:Status-Abbrev}\n' | awk -v v="$SO" '$2 == "systemd" && $3 == "ii" {printf "%s=%s ", $1, v}')
if apt-get -s install --allow-downgrades $P </dev/null | grep '^Remv'; then exit 1; fi # it must only swap versions
apt-get install -y --allow-downgrades -o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold $P </dev/null
echo "gate: systemd $SO $SN"
EOF
  cat "$VM/systemd.out" >>"$LOG"
  SO=$(sed -n 's/^gate: systemd \([^ ]*\) .*/\1/p' "$VM/systemd.out")
  SN=$(sed -n 's/^gate: systemd [^ ]* \([^ ]*\)$/\1/p' "$VM/systemd.out")
  [ -n "$SO" ] && [ -n "$SN" ] || die "cycles: no systemd versions in $VM/systemd.out"
  old=$(bootid); reboot_vm; wait_boot "$old" 900 || die "cycles: no SSH after setting systemd back to $SO"
  check "cycles: the committed generation boots with systemd $SO (the archive has $SN)" '[ "$(sysd)" = "$SO" ] && [ "$(committed)" = "$(booted)" ]'
  KN=$(vssh uname -r)
  G0=$(vssh findmnt -no FSROOT /); G0=${G0#/@} # the generation cycles starts from: retention keeps it through cycle 2
  KO=$(vssh ls /boot | sed -n 's/^vmlinuz-//p' | grep -vx "$KN" | sort -rV | head -1)
  [ -n "$KO" ] || die "cycles: needs a second, older kernel next to $KN"
  O=$(vssh ls /bootpart/agentbox/gens | sed -n 's/^gen-\([1-9][0-9]*\)$/\1/p' | sort -n | head -1) # gen-1 on a fresh box
  log "cycles: kernels $KN (newest) and $KO; oldest generation gen-$O"
  build --remove "linux-image-$KN" --remove "linux-modules-$KN"
  check "cycle 1: cas/ is its own btrfs subvolume (§3.2)" "echo '[ \"\$(stat -c %i /var/lib/agentbox/cas)\" = 256 ]' | root"
  trial "cycle 1 (remove $KN)"
  check "cycle 1: runs the older kernel $KO" '[ "$(vssh uname -r)" = "$KO" ]'
  build --install linux-generic --install systemd
  check "cycle 2: the build re-made initrd.img-$KN in the nspawn (newer than $G0's)" 'echo "test -e /bootpart/agentbox/gens/$G0/initrd.img-$KN && test /bootpart/agentbox/gens/$M/initrd.img-$KN -nt /bootpart/agentbox/gens/$G0/initrd.img-$KN" | root'
  trial "cycle 2 (kernel $KO -> $KN, systemd $SO -> $SN)"
  check "cycle 2: kernel upgraded to $KN" '[ "$(vssh uname -r)" = "$KN" ]'
  check "cycle 2: every systemd binary upgraded to $SN" '[ "$(sysd)" = "$SN" ]'
  check "cycle 2: the nspawn-built initrd loads the watchdog driver (force_drivers), PID 1 arms it" "echo 'grep -qx active /sys/class/watchdog/watchdog0/state' | root"
  [ "$ENC" = none ] || check "cycle 2: LUKS unlocked by clevis from the nspawn-built initrd" "vssh 'journalctl -b -o cat' | grep -q 'Finished systemd-cryptsetup@croot.service' && echo 'journalctl -b -t clevis-luks-askpass -o cat' | root | grep -q '^Unlocked '"
  qstore || die "cycles: could not make the 1/999 test store" # before the prune: no assign or rescan after it
  build --reinstall --install base-files --install apt; trial "cycle 3"
  check "cycle 3: gen-$O pruned with its boot dir, gone from grub.cfg" 'echo "test ! -e /bootpart/agentbox/gens/gen-$O && ! grep -q agentbox-gen-$O- /boot/grub/grub.cfg && ! btrfs subvolume list / | grep -qw @gen-$O" | root'
  # #209: Linux drops @gen-$O after the commit and can mark qgroups inconsistent at the very end, so 1/N and 2/0 limit
  # nothing. The unit waits for that and has rootd check at once; rootd's 5-minute timer has not run yet here.
  check "cycle 3: once @gen-$O was dropped, the unit had rootd check qgroups, and they were not left fenced" 'echo "journalctl -b -o cat -u osbuild-apply@$M.service" | root | grep "^os: qgroups checked after deleting subvolumes " | grep -qF "\"fenced\":false"'
  check "cycle 3: right after, qgroups are consistent and a writer at its 64 MiB 1/N quota gets EDQUOT" 'qfill >>"$LOG" 2>&1'
  CUR=$E PREV="agentbox-gen-$(( ${M#gen-} - 1 ))-$KN"
  # current cold-boots
  echo 'systemctl poweroff' | root >/dev/null 2>&1 || :
  while running; do sleep 2; done
  up
  check "cold boot: current $CUR" '[ "$(booted)" = "$CUR" ]'
  clean_root "cold boot"
  # previous boots once (next_entry written the §3.3 way: copy, edit, fsync, rename), then the deadline returns to current
  echo "cd /boot/grub && cp grubenv grubenv.new && grub-editenv grubenv.new set next_entry=$PREV && sync grubenv.new && mv grubenv.new grubenv && sync ." | root >>"$LOG" 2>&1
  old=$(bootid); reboot_vm; wait_boot "$old" 900 || die "previous: no SSH"
  check "previous: $PREV boots" '[ "$(booted)" = "$PREV" ]'
  clean_root "previous"
  old=$(bootid); t0=$(date +%s)
  wait_boot "$old" $((DEADLINE + 600)) || die "previous: never rebooted"
  log "previous: rebooted after $(( $(date +%s) - t0 )) s"
  check "previous: the boot deadline returned to $CUR, still committed" '[ "$(booted)" = "$CUR" ] && [ "$(committed)" = "$CUR" ] && deadline_fired "$PREV"'
  # #213: each health run on $PREV prints the ALERT; ntfy gets it once
  check "previous: health alerted ntfy once that $PREV was not committed, though it ran more than once" 'h=$(echo "journalctl -b -1 -o cat -u agentbox-health.service" | root) && [ "$(printf "%s\n" "$h" | grep -cF "agentbox: ALERT: booted $PREV is not the committed")" -ge 2 ] && [ "$(printf "%s\n" "$h" | grep -cF "agentbox: alert sent: the box booted a generation that is not the committed one")" = 1 ]'
  status
}

sc_breaks() {
  up
  # the build makes the bad initrd itself (#215): a dracut conf in the committed generation, which the build clones,
  # leaves clevis out (btrfs in none mode), and a kernel reinstall has the nspawn's dracut rebuild initrd.img-K. The
  # initrd gate must refuse it before update-grub, alert once and leave nothing of the new generation. The running
  # crypttab splits croot's fields with a tab, as crypttab(5) allows: the mode comes from the open croot, not that line.
  K=$(vssh uname -r) C=$(committed)
  GC='omit_dracutmodules+=" clevis clevis-pin-null clevis-pin-sss clevis-pin-tang clevis-pin-tpm2 "'
  case $ENC in
    none) GC='omit_drivers+=" btrfs "' WANT="no btrfs.ko" ;;
    tpm2) WANT="no clevis-luks-askpass; no clevis-decrypt-tpm2" ;;
    *) WANT="no clevis-luks-askpass; no clevis-decrypt-tpm2; no clevis-decrypt-sss; no clevis-decrypt-tang" ;;
  esac
  root >>"$LOG" 2>&1 <<EOF || die "initrd gate refusal: could not set up the bad initrd"
set -e
printf '%s\n' '$GC' > /etc/dracut.conf.d/99-gate.conf
[ ! -e /etc/crypttab ] || sed -i 's/^croot /croot\t/' /etc/crypttab
EOF
  refused "initrd gate refusal" "initrd gate: initrd.img-$K: $WANT" --reinstall --install "linux-image-$K"
  root >>"$LOG" 2>&1 <<'EOF' || die "initrd gate refusal: could not undo the setup"
set -e
rm /etc/dracut.conf.d/99-gate.conf
[ ! -e /etc/crypttab ] || sed -i 's/^croot\t/croot /' /etc/crypttab
EOF
  status
  # GRUB writers found by what they run (§3.3 step 8): a unit under a name gen-1 doesn't mask that runs grub-editenv
  # fails the build, which names its unit, file, line and tool and ends with the fix, and leaves nothing of the new
  # generation. So does a drop-in that gives another unit an Exec line running it. Neither unit is enabled: a disabled
  # unit counts, since another unit can pull it in. Masked, the build passes, and its trial is the GRUB break below. The
  # planted commands would only write a file in /run, should anything start them.
  WU=agentbox-gate-grubenv.service WD=agentbox-gate-dropin.service
  FIX="At boot, each would rewrite grubenv or grub.cfg in place and break the one-time boot. Fix it on the running box, then apply again: systemctl mask"
  root >>"$LOG" 2>&1 <<EOF || die "GRUB writer: could not plant $WU"
set -e
printf '%s\n' '[Unit]' 'Description=gate: a GRUB writer under a new name' '[Service]' 'Type=oneshot' \
  'ExecStart=/usr/bin/grub-editenv /run/agentbox-gate.env create' > /usr/lib/systemd/system/$WU
EOF
  refused "GRUB writer unit" "GRUB writer check: $WU runs grub-editenv (/usr/lib/systemd/system/$WU:5). $FIX $WU" --reinstall --install base-files
  root >>"$LOG" 2>&1 <<EOF || die "GRUB writer: could not mask $WU or plant the drop-in"
set -e
systemctl mask $WU
printf '%s\n' '[Unit]' 'Description=gate: a unit with no GRUB writer of its own' '[Service]' 'Type=oneshot' 'ExecStart=/bin/true' \
  > /usr/lib/systemd/system/$WD
mkdir -p /etc/systemd/system/$WD.d
printf '%s\n' '[Service]' 'ExecStartPost=/usr/bin/grub-editenv /run/agentbox-gate.env list' > /etc/systemd/system/$WD.d/50-gate.conf
EOF
  refused "GRUB writer drop-in" "GRUB writer check: $WD runs grub-editenv (/etc/systemd/system/$WD.d/50-gate.conf:2). $FIX $WD" --reinstall --install base-files
  echo "systemctl mask $WD" | root >>"$LOG" 2>&1 || die "GRUB writer: could not mask $WD"
  build --reinstall --install base-files
  check "GRUB writers masked: os apply built $M past its GRUB writer check" 'grep -qx "os: GRUB writer check" "$VM/apply.out" && grep -q "^built $M: " "$VM/apply.out"'
  root >>"$LOG" 2>&1 <<EOF || die "GRUB writer: could not remove the planted units"
set -e
rm -r /usr/lib/systemd/system/$WU /usr/lib/systemd/system/$WD /etc/systemd/system/$WU /etc/systemd/system/$WD /etc/systemd/system/$WD.d
systemctl daemon-reload
EOF
  # each health run, every 50 s, has rootd look at grub.cfg: one before the reboot would drop the entry that GRUB is to meet
  echo "systemctl stop agentbox-health.timer agentbox-health.service && rm /bootpart/agentbox/gens/$M/vmlinuz-$K" | root >>"$LOG" 2>&1 || die "could not delete vmlinuz-$K"
  fallback "GRUB break (vmlinuz-$K deleted after update-grub)" 600
  check "GRUB break: rootd had osbuild-apply@ drop $E, whose vmlinuz is gone, from grub.cfg" 'echo "journalctl -b -o cat -u agentbox-rootd.service" | root | grep -F "os: grub.cfg lists $E, whose vmlinuz-$K is gone: osbuild-apply@" | grep -q -e "--fixgrub\$" && echo "! grep -qF $E /boot/grub/grub.cfg" | root'
  # the retention guard. rootd deletes a failed trial as it ends the row, so the leftover that a build prunes is made by
  # hand here, as a cut can leave one; a kept generation's fstab (the running one's) binds its boot dir
  L=$M
  with_top "btrfs subvolume create \$T/@$L && mkdir /bootpart/agentbox/gens/$L" || die "retention guard: could not make the leftover $L"
  echo "echo '/bootpart/agentbox/gens/$L /mnt none bind,noauto 0 0' >> /etc/fstab" | root >>"$LOG" 2>&1
  ! apply --reinstall --install base-files || die "retention guard: os apply built a trial"
  check "retention guard: os apply refuses to prune $L while a kept fstab binds it, and deletes nothing" 'grep -q "^agentbox: ALERT: retention refused: kept gen-[0-9]*.s fstab still binds /bootpart/agentbox/gens/$L\$" "$VM/apply.out" && [ "$(row)" = "failed EFFECT_FAILED" ] && echo "test -d /bootpart/agentbox/gens/$L && btrfs subvolume list / | grep -qw @$L" | root'
  echo "sed -i '\\|^/bootpart/agentbox/gens/$L /mnt |d' /etc/fstab" | root >>"$LOG" 2>&1
  build --reinstall --install base-files
  check "retention guard: with that line gone, the next build prunes $L" 'echo "test ! -e /bootpart/agentbox/gens/$L && ! btrfs subvolume list / | grep -qw @$L" | root'
  if [ "$ENC" = none ]; then
    echo "dracut --force --omit-drivers btrfs /bootpart/agentbox/gens/$M/initrd.img-$K $K && ! lsinitrd /bootpart/agentbox/gens/$M/initrd.img-$K | grep -q /btrfs.ko" | root >>"$LOG" 2>&1 || die "could not break the initrd"
    fallback "initrd break (btrfs.ko removed)" 900 "rootflags=subvol=@$M"
  else
    echo "dracut --force --omit 'clevis clevis-pin-null clevis-pin-sss clevis-pin-tang clevis-pin-tpm2' /bootpart/agentbox/gens/$M/initrd.img-$K $K && ! lsinitrd /bootpart/agentbox/gens/$M/initrd.img-$K | grep -q clevis-luks-askpass" | root >>"$LOG" 2>&1 || die "could not break the initrd"
    fallback "initrd break (clevis removed: LUKS prompt times out)" 1200 "rootflags=subvol=@$M"
  fi
  # the clone bug the fstab rewrite prevents: systemd mounts the parent's dir (and would mkdir a missing bind source),
  # so the boot succeeds; health's /boot check refuses it and the deadline falls back
  build --reinstall --install base-files
  P=$(vssh findmnt -no FSROOT /); P=${P#/@} # the committed generation the box runs now
  with_top "sed -i 's|^/bootpart/agentbox/gens/$M /boot |/bootpart/agentbox/gens/$P /boot |' \$T/@$M/etc/fstab && grep -q '^/bootpart/agentbox/gens/$P /boot ' \$T/@$M/etc/fstab" || die "could not break fstab"
  fallback "fstab break (/boot still bound to the parent's gens/$P)" $((DEADLINE + 900)) "rootflags=subvol=@$M"
  check "fstab break: health refused $M for its /boot" "echo 'journalctl -u agentbox-health.service -o cat' | root | grep -qF \"not \$M's boot dir\""
  # a mount that can't happen: local-fs.target fails, and the emergency drop-in reboots after 120 s
  build --reinstall --install base-files
  with_top "sed -i 's|^/bootpart/agentbox/gens/$M /boot none bind[^ ]*|/dev/disk/by-uuid/00000000-0000-4000-8000-000000000000 /boot ext4 defaults|' \$T/@$M/etc/fstab && grep -q '^/dev/disk/by-uuid/00000000-0000-4000-8000-000000000000 /boot ' \$T/@$M/etc/fstab" || die "could not break fstab"
  fallback "fstab break (/boot device missing: emergency mode)" 1200 "rootflags=subvol=@$M"
  build --reinstall --install base-files
  with_top "printf '%s\n' '[Unit]' 'Description=gate: blocks boot forever' '[Service]' 'Type=oneshot' 'ExecStart=/bin/sleep infinity' 'TimeoutStartSec=infinity' > \$T/@$M/etc/systemd/system/agentbox-gate-block.service && ln -s ../agentbox-gate-block.service \$T/@$M/etc/systemd/system/multi-user.target.wants/" || die "could not add the blocking unit"
  C=$(committed); old=$(bootid); reboot_vm
  wait_gen "$E" "$old" 900 || die "blocking unit: the trial never came up"
  check "blocking unit: the trial $M boots and never finishes" "[ \"\$(vssh systemctl is-system-running)\" = starting ]"
  sleep 90
  check "blocking unit: health ran on $M and did not commit it" '[ "$(committed)" = "$C" ] && echo "journalctl -b -u agentbox-health.service -o cat" | root | grep -qF "trial $E not committed yet"'
  old=$(bootid); t0=$(date +%s)
  wait_gen "$C" "$old" $((DEADLINE + 600)) || die "blocking unit: never fell back"
  log "blocking unit: back on $C $(( $(date +%s) - t0 )) s later"
  check "blocking unit: the boot deadline fell back to the committed $C" '[ "$(committed)" = "$C" ] && deadline_fired "$E"'
  failed "blocking unit"
  status
  # GRUB settings the trial never booted with (#215): the build's update-grub ran the committed generation's, so the
  # trial boots without the snippet's argument. It must not commit: its update-grub would add it to every entry.
  build --reinstall --install base-files
  with_top "printf '%s\n' 'GRUB_CMDLINE_LINUX_DEFAULT=\"\$GRUB_CMDLINE_LINUX_DEFAULT agentbox.gate=1\"' > \$T/@$M/etc/default/grub.d/99-gate.cfg && grep -qF agentbox.gate=1 \$T/@$M/etc/default/grub.d/99-gate.cfg" || die "could not add the grub.d snippet"
  fallback "GRUB settings break (a grub.d snippet adds a kernel argument)" $((DEADLINE + 900)) "rootflags=subvol=@$M"
  check "GRUB settings break: the commit of $M was refused after each health run, alerted ntfy once, and grub.cfg never got the argument" 'h=$(echo "journalctl -b -1 -o cat -u osbuild-apply@$M.service" | root) && [ "$(printf "%s\n" "$h" | grep -cF "agentbox: ALERT: not committing $E: with its own GRUB settings")" -ge 2 ] && [ "$(printf "%s\n" "$h" | grep -cF "agentbox: alert sent: os apply did not commit the trial")" = 1 ] && echo "test -s /boot/grub/grub.cfg && ! grep -qF agentbox.gate=1 /boot/grub/grub.cfg" | root'
  # a clean apply commits first: on a fresh box the committed gen-1 is entry 0 too (09_agentbox lists the oldest first),
  # and a GRUB that ignored the fallback below would boot it all the same
  build --reinstall --install base-files; trial "before the empty grubenv"
  # grubenv emptied (what a cut during an in-place grub-editenv leaves): GRUB boots the committed entry through
  # 09_agentbox's fallback, not entry 0 (the oldest generation), and the deadline keeps that boot up. rootd has a unit
  # restore saved_entry as soon as it starts, so that unit is held until the deadline has passed
  C=$(committed); old=$(bootid)
  Z=$(echo "awk '/^(menuentry|submenu) /{print; exit}' /boot/grub/grub.cfg" | root | sed -n "s/^menuentry .* --id '\([^']*\)'.*/\1/p")
  check "empty grubenv: entry 0 ($Z) is not the committed $C" '[ -n "$Z" ] && [ "$Z" != "$C" ]'
  hold $((DEADLINE + 300)) || die "empty grubenv: could not hold the units"
  echo ': > /boot/grub/grubenv && sync' | root >>"$LOG" 2>&1 || die "empty grubenv: could not empty it"
  reboot_vm; wait_boot "$old" 900 || die "empty grubenv: no SSH"
  check "empty grubenv: the boot had no saved_entry" 'vssh "test -e /boot/grub/grubenv && ! grep -qa saved_entry= /boot/grub/grubenv"'
  check "empty grubenv: boots the committed $C, not entry 0" '[ "$(booted)" = "$C" ]'
  old=$(bootid); sleep $((DEADLINE + 60))
  check "empty grubenv: the boot deadline leaves the committed boot up, with no saved_entry yet" '[ -n "$old" ] && [ "$(bootid)" = "$old" ] && vssh "! grep -qa saved_entry= /boot/grub/grubenv"'
  release || die "empty grubenv: could not release the units"
  check "empty grubenv: rootd has saved_entry restored" 'wait_root 120 "grub-editenv /boot/grub/grubenv list | grep -qx saved_entry=$C"'
  echo ': > /boot/grub/grubenv && systemctl start agentbox-health.service' | root >>"$LOG" 2>&1 || die "empty grubenv: no health run"
  check "empty grubenv: emptied again on the running box, saved_entry is back after one health run" 'wait_root 120 "grub-editenv /boot/grub/grubenv list | grep -qx saved_entry=$C"'
  # a saved_entry that names no entry (a damaged value, or a deleted generation's id: no build makes gen-0), set under
  # the os lock as os commands set it. GRUB's own default then names nothing and boots entry 0. 09_agentbox's last line
  # tests agentbox_known, which only the entry saved_entry names sets, so the committed entry boots; a test of an empty
  # saved_entry, which the emptied grubenv above passes, would boot entry 0 here (#417)
  U=agentbox-gen-0-${C#agentbox-gen-*-} old=$(bootid)
  hold $((DEADLINE + 300)) || die "unknown saved_entry: could not hold the units"
  echo "flock /var/lib/agentbox/os/lock grub-editenv /boot/grub/grubenv set saved_entry=$U && sync" | root >>"$LOG" 2>&1 || die "unknown saved_entry: could not set it"
  reboot_vm; wait_boot "$old" 900 || die "unknown saved_entry: no SSH"
  check "unknown saved_entry: the boot had saved_entry=$U, which no grub.cfg entry has" 'vssh "grub-editenv /boot/grub/grubenv list" | grep -qxF "saved_entry=$U" && [ "$(echo "grep -cF -e $U /boot/grub/grub.cfg" | root)" = 0 ]'
  check "unknown saved_entry: boots the committed $C, not entry 0 ($Z)" '[ "$(booted)" = "$C" ]'
  old=$(bootid); sleep $((DEADLINE + 60))
  check "unknown saved_entry: the boot deadline leaves the committed boot up, with that saved_entry still there" '[ -n "$old" ] && [ "$(bootid)" = "$old" ] && vssh "grub-editenv /boot/grub/grubenv list" | grep -qxF "saved_entry=$U"'
  release || die "unknown saved_entry: could not release the units"
  check "unknown saved_entry: rootd has saved_entry restored" 'wait_root 120 "grub-editenv /boot/grub/grubenv list | grep -qx saved_entry=$C"'
}

# last_run: of a health journal on stdin, the problems the last whole run found in the trial E. A run that finds one ends
# with the line that E is not committed yet. Its report of a failed unit to rootd (#755) is no problem of its own
last_run() {
  awk -v e="trial $E not committed yet" '!sub(/^agentbox: health: /, "") || / sent to rootd; triage queued: / { next } index($0, e) == 1 { last = run; run = ""; next } { run = run $0 "\n" } END { printf "%s", last }'
}
# unfit NAME WHY [ALSO]: the trial E, broken after its build, comes up, and the box falls back from it at the boot deadline.
# Health found WHY in it, an extended regular expression for a whole problem, and nothing else but ALSO
# shellcheck disable=SC2034 # WHY and ALSO are read by the check string, which check evals
unfit() {
  WHY=$2 ALSO=${3:-}
  fallback "$1" $((DEADLINE + 900)) "rootflags=subvol=@$M"
  check "$1: health found that in $M and nothing else, and the boot deadline fell back" 'h=$(echo "journalctl -b -1 -o cat -u agentbox-health.service" | root | last_run) && printf "%s\n" "$h" | grep -xE "$WHY" && ! printf "%s\n" "$h" | grep -vxE "$WHY|$ALSO" && deadline_fired "$E"'
}
# armed BASE: the arm of the trial that waits for its reboot recorded BASE, whether the base had a default route, a DNS answer
# and a running Tailscale
armed() { echo 'cat /var/lib/agentbox/os/pending.json' | root | grep -F "\"base\":{\"route\":$1,\"dns\":$2,\"tailscale\":$3}"; }
# budget LINE: budgets.toml holds LINE alone, or the defaults with none
budget() { echo "printf '%s\n' '$1' | $A budget set" | root >>"$LOG" 2>&1; }

sc_health() {
  up
  NODNS='[Resolve]\nDNS=192.0.2.1\nDomains=~.\n' RC=/etc/systemd/resolved.conf.d
  build --reinstall --install base-files
  check "health: the arm of $M recorded that its base has a default route and DNS, and no Tailscale" 'armed true true false'
  with_top "printf '%s\n' '[Service]' 'ExecStart=' 'ExecStart=/bin/false' > \$T/@$M/etc/systemd/system/ntfy.service.d/99-gate.conf" || die "could not break ntfy"
  unfit "ntfy exits at each start" 'ntfy\.service does not stay up: systemd restarted it [0-9]+ times'
  # its socket fails with it, as systemd starts no socket of a masked service
  build --reinstall --install base-files
  with_top "ln -sf /dev/null \$T/@$M/etc/systemd/system/agentbox-keys.service" || die "could not mask agentbox-keys"
  unfit "agentbox-keys masked" 'agentbox-keys\.service is masked, not loaded' 'agentbox-keys-svc\.socket .*|system is degraded, .*'
  build --reinstall --install base-files
  with_top "mkdir -p \$T/@$M$RC && printf '$NODNS' > \$T/@$M$RC/50-gate.conf" || die "could not break the resolver"
  unfit "a DNS server that never answers" 'network: the base had a DNS answer, and this trial has none'
  # fwcheck repairs the firewall before the first health run, so only its mark stands between this trial and a commit
  build --reinstall --install base-files
  with_top "printf '%s\n' '[Unit]' 'Description=gate: flushes the firewall at boot' 'After=agentbox-firewall.service agentbox-rootd.service ntfy.service' '[Service]' 'Type=oneshot' 'ExecStart=/usr/sbin/nft flush ruleset' > \$T/@$M/etc/systemd/system/agentbox-gate-flush.service && ln -s ../agentbox-gate-flush.service \$T/@$M/etc/systemd/system/multi-user.target.wants/" || die "could not add the flush"
  unfit "an nft flush at boot" 'firewall: fwcheck repaired it in this boot, so no trial commits in it'
  # budgets.toml is in no generation, so this one is raised for the trial's boot and put back after it
  build --reinstall --install base-files
  budget 'disk.reserve_bytes = 1125899906842624' || die "could not raise disk.reserve_bytes"
  unfit "disk.reserve_bytes above the free space" '[0-9]+ bytes free, less than budgets\.toml.s disk\.reserve_bytes \(1125899906842624\)'
  budget '' || die "could not put the budgets back"
  build --reinstall --install base-files
  with_top "printf '%s\n' '[Service]' 'ExecStart=' 'ExecStart=/bin/true' > \$T/@$M/etc/systemd/system/agentbox-boot-deadline.service.d/99-gate.conf" || die "could not break the boot deadline"
  fallback "a boot deadline that exits" 900 "rootflags=subvol=@$M"
  check "a boot deadline that exits: health alerted once and rebooted, not the deadline" 'h=$(echo "journalctl -b -1 -o cat -u agentbox-health.service" | root) && [ "$(printf "%s\n" "$h" | grep -cxF "agentbox: ALERT: trial $E runs without agentbox-boot-deadline.service; rebooting into the committed generation")" = 1 ] && [ "$(printf "%s\n" "$h" | grep -cF "agentbox: alert sent: an os apply trial ran without its boot deadline")" = 1 ] && ! deadline_fired "$E"'
  # tailscale's stand-in: the tailnet is a file of the running generation, and its other two reads are of an empty config
  root >>"$LOG" 2>&1 <<'EOF' || die "could not install the tailscale stand-in"
set -e
[ ! -e /usr/bin/tailscale ]
echo '{"BackendState": "Running"}' > /etc/agentbox-gate-tailnet.json
printf '%s\n' '#!/bin/sh' 'case $1 in status) cat /etc/agentbox-gate-tailnet.json ;; *) echo "{}" ;; esac' > /usr/bin/tailscale
chmod 0755 /usr/bin/tailscale
EOF
  build --reinstall --install base-files
  check "tailnet: the arm of $M recorded that its base is in one" 'armed true true true'
  with_top "echo '{\"BackendState\": \"NeedsLogin\"}' > \$T/@$M/etc/agentbox-gate-tailnet.json" || die "could not log the trial out"
  unfit "logged out of the tailnet" 'network: the base had a running Tailscale, and this trial has none'
  build --install hello --install sl --install cmatrix
  trial "a clean trial"
  echo 'rm /usr/bin/tailscale /etc/agentbox-gate-tailnet.json' | root >>"$LOG" 2>&1 || die "could not remove the tailscale stand-in"
  # the space goes once the generation is built, as a build needs more. The file is on @var_log, which every generation
  # mounts and no quota limits
  pc_add || die "could not add agent pc"
  budget 'disk.reserve_bytes = 1073741824' || die "could not set disk.reserve_bytes"
  build --reinstall --install base-files
  root >>"$LOG" 2>&1 <<'EOF' || die "could not fill the pool"
set -e
sync
fallocate -l $(( $(stat -f -c '%a * %S' /var/lib/agentbox) - 1610612736 )) /var/log/gate-fill
sync
EOF
  trial "1.5 GiB free, with a reserve of 1 GiB"
  check "1.5 GiB free: the trial had between 1 and 2 GiB" "echo 'f=\$(( \$(stat -f -c \"%a * %S\" /var/lib/agentbox) )); echo \"\$f bytes free\"; [ \$f -ge 1073741824 ] && [ \$f -lt 2147483648 ]' | root"
  check "1.5 GiB free: a new task is refused disk_full, and none is registered" 'r=$(echo "echo gate | $A task new --agent pc --cli claude 2>&1" | root || :); printf "%s\n" "$r"; printf "%s\n" "$r" | grep -qF "\"reason\":\"disk_full\"" && pc_snaps 0 0 && ! pc_snaps 1 0'
  check "1.5 GiB free: health alerted once that the disk fills up, though it ran more than once" 'wait_root 180 "[ \$(journalctl -b -o cat -u agentbox-health.service | grep -c \"^agentbox: ALERT: disk use: \") -ge 2 ]" && [ "$(echo "journalctl -b -o cat -u agentbox-health.service" | root | grep -c "^agentbox: alert sent: the box.s disk is at least 85% full")" = 1 ]'
  echo 'rm /var/log/gate-fill && btrfs filesystem sync /' | root >>"$LOG" 2>&1 && budget '' || die "could not free the space"
  check "the space back: the disk alert's condition ends, and a task of pc runs" 'wait_root 120 "test ! -e /run/agentbox-alerts/disk" && pc_cli && pc_task'
  # the last three changes only remove a package, which needs no download
  echo "mkdir -p $RC && printf '$NODNS' > $RC/50-gate.conf && systemctl restart systemd-resolved.service" | root >>"$LOG" 2>&1 || die "could not cut DNS"
  build --remove hello
  check "no DNS: the arm of $M recorded that its base has none" 'armed true false false'
  trial "no DNS, as its base"
  echo "rm $RC/50-gate.conf && systemctl restart systemd-resolved.service" | root >>"$LOG" 2>&1 || die "could not put DNS back"
  # DHCP gives no route, so the default route is the router advertisement's, over IPv6
  root >>"$LOG" 2>&1 <<'EOF' || die "could not make the box IPv6-only"
set -e
for d in /etc/systemd/network/*.network.d; do printf '%s\n' '[DHCPv4]' 'UseRoutes=no' > "$d/95-gate.conf"; done
networkctl reload
i=0
until ip -6 route show default | grep . && ! ip -4 route show default | grep .; do i=$((i + 1)); [ $i -lt 60 ]; sleep 1; done
EOF
  build --remove sl
  check "IPv6-only: the arm of $M recorded that its base has a default route and DNS" 'armed true true false'
  trial "IPv6-only, as its base"
  check "IPv6-only: the trial has a default route over IPv6 and none over IPv4" "echo 'ip -6 route show default | grep . && ! ip -4 route show default | grep .' | root"
  # offline: SSH reaches the VM at the address it has, now a static one, and nothing gives it a route or a DNS server. So
  # systemd's wait for the network fails at each boot
  root >>"$LOG" 2>&1 <<'EOF' || die "could not take the box offline"
set -e
a=$(ip -4 -o addr show scope global | awk '{print $4; exit}')
[ -n "$a" ]
for d in /etc/systemd/network/*.network.d; do printf '%s\n' '[Network]' 'DHCP=no' 'IPv6AcceptRA=no' "Address=$a" > "$d/95-gate.conf"; done
networkctl reload
i=0
while ip -4 route show default | grep . || ip -6 route show default | grep .; do i=$((i + 1)); [ $i -lt 60 ]; sleep 1; done
EOF
  build --remove cmatrix
  check "offline: the arm of $M recorded that its base has no default route and no DNS" 'armed false false false'
  trial "offline, as its base"
  check "offline: systemd's wait for the network is the one unit that failed in the trial" 'f=$(echo "systemctl show --state=failed -p Id --value \"*\"" | root) && printf "%s\n" "$f" && [ "$f" = systemd-networkd-wait-online.service ]'
  echo 'rm /etc/systemd/network/*.network.d/95-gate.conf && networkctl reload' | root >>"$LOG" 2>&1 || die "could not put the network back"
}

# SHIM: root's first lines to put a grub-editenv of its own first on the PATH of each osbuild-apply@ unit, in /run, so a
# reset takes it away
SHIM='set -e
mkdir -p /run/gate-bin /run/systemd/system/osbuild-apply@.service.d
printf "%s\n" "[Service]" "Environment=PATH=/run/gate-bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin" > /run/systemd/system/osbuild-apply@.service.d/60-gate.conf
systemctl daemon-reload'
# cut_at PHASE DELAY: power-cut the VM DELAY s after apply prints "os: PHASE" (PHASE built: its last line). At
# "boot once" the unit sets next_entry milliseconds later, so a grub-editenv first on its PATH holds `set next_entry=`:
# the cut lands with pending.json on disk and next_entry not written (powercut.sh grub covers the grubenv write itself).
cut_at() {
  C=$(committed); old=$(bootid); PAT="^os: $1"
  [ "$1" != built ] || PAT='^built '
  if [ "$1" = "boot once" ]; then
    { printf '%s\n' "$SHIM"; cat <<'EOF'; } | root >>"$LOG" 2>&1 || die "cut at boot once: could not install the grub-editenv pause"
cat >/run/gate-bin/grub-editenv <<'P'
#!/bin/sh
case " $* " in *" set next_entry="*) : >/run/gate-bin/held; sleep 300 ;; esac
exec /usr/bin/grub-editenv "$@"
P
chmod 0755 /run/gate-bin/grub-editenv
EOF
  fi
  echo "$A os apply --reinstall --install base-files --no-reboot" | root >"$VM/apply.out" 2>&1 &
  sp=$! end=$(( $(date +%s) + 1200 ))
  until grep -q "$PAT" "$VM/apply.out"; do # the last grep: "built" comes right before the apply exits
    { [ "$(date +%s)" -lt $end ] && kill -0 $sp 2>/dev/null; } || grep -q "$PAT" "$VM/apply.out" || { cat "$VM/apply.out" >>"$LOG"; die "cut: apply never reached '$1'"; }
    sleep 0.2
  done
  [ "$1" != "boot once" ] || wait_root 120 "test -e /run/gate-bin/held" || { cat "$VM/apply.out" >>"$LOG"; die "cut at $1: the grub-editenv pause never held"; }
  sleep "$2"
  hack/vm.sh cut
  kill $sp 2>/dev/null || : # the reset guest never closes the session
  wait $sp 2>/dev/null || :
  cat "$VM/apply.out" >>"$LOG"
  # the reset guest prints nothing more: a "built" line means the apply had returned, and promised the one-time boot
  T=$(sed -n 's/.* tries \(agentbox-[^ ]*\) once.*/\1/p' "$VM/apply.out")
  op_gen || die "cut at $1: no row in the apply output"
  log "cut: QMP system_reset $2 s after '${PAT#^}'${T:+, after the apply returned}"
  wait_boot "$old" 900 || die "cut at $1: no SSH after the reset"
  b=$(booted)
  log "cut at $1: back on $b"
  if [ -n "$T" ]; then
    wait_root 420 "test ! -e /var/lib/agentbox/os/pending.json" || :
    check "cut at $1, after the apply returned: the trial $T boots and commits, and its row $OP is executed" '[ "$b" = "$T" ] && [ "$(committed)" = "$T" ] && ended "executed {\"gen\":${M#gen-}}"'
  else
    check "cut at $1: boots the committed $C; the row $OP failed, and nothing of $M is left" '[ "$b" = "$C" ] && [ "$(committed)" = "$C" ] && ended "failed EFFECT_FAILED" && gone'
  fi
  check "cut at $1: the audit chain has the alert that root changes the OS" '[ "$(alerts | head -n 1)" = 1 ]'
  [ "$1" != "boot once" ] || check "cut at boot once: pending.json was on disk, next_entry was not: $M is marked failed" 'echo "test -e /var/lib/agentbox/os/failed/$M.json" | root'
  check "cut at $1: grub.cfg intact, grubenv names the committed entry, no next_entry armed" "echo 'grub-script-check /boot/grub/grub.cfg && e=\$(grub-editenv /boot/grub/grubenv list) && echo \"\$e\" | grep -qxF \"saved_entry=\$(cat /bootpart/agentbox/committed)\" && ! echo \"\$e\" | grep -q \"^next_entry=.\"' | root"
  clean_root "cut at $1 (running $b)"
  status
}

# split_env: Linux's view after a cut inside the trial's SetGrubEnv, where GRUB booted the committed generation from the
# old grubenv while the replayed journal names the trial in next_entry and saved_entry (review-crash/both.txt). The
# settle that a health run has rootd start must undo both before it marks the trial failed, or a later boot runs it.
split_env() {
  build --reinstall --install base-files
  C=$(committed)
  root >>"$LOG" 2>&1 <<EOF || die "split grubenv: could not set it up"
flock /var/lib/agentbox/os/lock sh -ec 'grub-editenv /boot/grub/grubenv set saved_entry=$E; sed -i "s/\"bootId\":\"[^\"]*\"/\"bootId\":\"gate\"/" /var/lib/agentbox/os/pending.json; grep -q "\"bootId\":\"gate\"" /var/lib/agentbox/os/pending.json'
EOF
  check "split grubenv: settling puts back saved_entry=$C and clears next_entry" 'wait_root 180 "$A os health; test ! -e /var/lib/agentbox/os/pending.json" && echo "l=\$(grub-editenv /boot/grub/grubenv list) && echo \"\$l\" | grep -qx saved_entry=$C && echo \"\$l\" | grep -qx next_entry=" | root'
  failed "split grubenv"
  status
}

# env_fail: the next_entry write fails after its rename (a grub-editenv shim fails its list check once), so GRUB may boot
# gen-M, which the arm leaves pending, as a power cut there does. No reboot follows: rootd takes the one-time boot back,
# and only then ends the row.
env_fail() {
  { printf '%s\n' "$SHIM"; cat <<'EOF'; } | root >>"$LOG" 2>&1 || die "next_entry write: could not install the grub-editenv shim"
printf '%s\n' '#!/bin/sh' 'if [ "$2" = list ] && grep -q "^next_entry=agentbox-" "$1" && rm /run/gate-bin/once 2>/dev/null; then exit 1; fi' \
  'exec /usr/bin/grub-editenv "$@"' > /run/gate-bin/grub-editenv
chmod 0755 /run/gate-bin/grub-editenv
touch /run/gate-bin/once
EOF
  C=$(committed) old=$(bootid)
  ! apply --reinstall --install base-files || die "next_entry write: the apply did not fail"
  echo 'rm -r /run/gate-bin /run/systemd/system/osbuild-apply@.service.d && systemctl daemon-reload' | root >>"$LOG" 2>&1
  check "next_entry write fails after its rename: the arm left $M pending, and rootd took its one-time boot back" 'grep -q "stays pending: the next boot tries it once or falls back" "$VM/apply.out" && grep -q "^agentbox: ALERT: trial agentbox-$M-.* disarmed: the box never rebooted into it" "$VM/apply.out"'
  failed "next_entry write"
  check "next_entry write: saved_entry names $C, which still runs, with no reboot" 'vssh "grub-editenv /boot/grub/grubenv list" | grep -qx "saved_entry=$C" && [ "$(bootid)" = "$old" ] && [ "$(booted)" = "$C" ]'
  status
}

sc_cuts() {
  # the logged run at the end needs room on the replay disk: a short one fails now, not after the cuts (#545)
  r=$(hack/powercut.sh room 2>&1) || die "cuts: $r"
  up
  cut_at clone 0
  cut_at "nspawn: apt-get install" 3
  cut_at "initrd gate" 0
  cut_at update-grub 0
  cut_at "boot once" 0
  cut_at built 0
  split_env
  env_fail
  build --reinstall --install base-files; trial "after the cuts"
  check "after the cuts: at most three generations (boot dirs and subvolumes)" '[ "$(echo "ls -d /bootpart/agentbox/gens/gen-[1-9]* | wc -l" | root)" -le 3 ] && [ "$(echo "btrfs subvolume list / | grep -cx \".* path @gen-[1-9][0-9]*\"" | root)" -le 3 ]'
  # agent pc's first 5 tasks run before the log, so that each logged task start also prunes (KeepTaskStart is 5)
  pc_cli || die "agent pc: could not set up sh tasks"
  check "agent pc: added, and its first 5 tasks complete, each start snapshotting the workspace" 'pc_add && for i in 1 2 3 4 5; do pc_task || exit 1; done && pc_snaps 5 5'
  echo 'systemctl poweroff' | root >/dev/null 2>&1 || :
  while running; do sleep 2; done
  boot_bg hack/powercut.sh log boot
  build --reinstall --install base-files; trial "logged apply"
  # a failed trial, logged. It breaks in its own subvolume, not in /bootpart: a deleted kernel would leave GRUB a
  # next_entry with no kernel, which powercut.sh grub fails. Its /boot device never appears, emergency mode reboots
  # it, and on the committed boot rootd has it settled and deleted, by units that are held until W1 is read. W1..W2 runs
  # from SSH on that boot to the end of the row.
  build --reinstall --install base-files
  with_top "sed -i 's|^/bootpart/agentbox/gens/$M /boot none bind[^ ]*|/dev/disk/by-uuid/00000000-0000-4000-8000-000000000000 /boot ext4 defaults|' \$T/@$M/etc/fstab && grep -q '^/dev/disk/by-uuid/00000000-0000-4000-8000-000000000000 /boot ' \$T/@$M/etc/fstab" || die "logged failed trial: could not break fstab"
  hold 300 || die "logged failed trial: could not hold the units"
  C=$(committed); old=$(bootid); reboot_vm
  wait_gen "$C" "$old" 1200 || die "logged failed trial: not back on $C"
  W1=$(hack/powercut.sh at)
  check "logged failed trial: back on $C, with $M still pending" 'echo "test -e /var/lib/agentbox/os/pending.json" | root'
  release || die "logged failed trial: could not release the units"
  failed "logged failed trial"
  W2=$(hack/powercut.sh at)
  # agent pc's 6th and 7th tasks, logged: each start takes a task-start snapshot, then prune deletes the oldest past 5
  pc_cli || die "agent pc: could not set up sh tasks"
  W3=$(hack/powercut.sh at)
  check "logged tasks: agent pc's 6th and 7th tasks complete, and prune left 5 task-start snapshots, each with its row" 'pc_task && pc_task && pc_snaps 7 5'
  W4=$(hack/powercut.sh at)
  echo 'systemctl poweroff' | root >/dev/null 2>&1 || :
  while running; do sleep 2; done
  check "logged run: after every write to /bootpart, GRUB finds its entry, kernel and initrd (powercut.sh grub)" 'hack/powercut.sh grub > "$VM/powercut-grub.txt"'
  cat "$VM/powercut-grub.txt" >>"$LOG"
  # the next_entry and the saved_entry replace each leave one, so none at all means the scan is broken
  S=$(sed -n 's/^entry \([0-9]*\): split: .*/\1/p' "$VM/powercut-grub.txt" | xargs)
  check "logged run: a cut at each split ($S) boots clean and settles on the committed generation (powercut.sh boot)" '[ -n "$S" ] && hack/powercut.sh boot $S'
  check "logged failed trial: a cut at 4 flushes in log sectors $W1..$W2 boots clean and settles (powercut.sh window, boot)" 'w=$(hack/powercut.sh window "$W1" "$W2") && echo "flushes $w" && hack/powercut.sh boot $w'
  check "logged tasks: a cut at 4 flushes in log sectors $W3..$W4 boots clean, rootd.db whole and its snapshot rows matching the subvolumes" 'w=$(hack/powercut.sh window "$W3" "$W4") && echo "flushes $w" && hack/powercut.sh boot $w'
}

# dracut_bins: an --install for every installed binary built from source dracut
dracut_bins() { root <<'EOF'
dpkg-query -W -f '${binary:Package} ${source:Package} ${db:Status-Abbrev}\n' | awk '$2 == "dracut" && $3 == "ii" {printf "--install %s ", $1}'
EOF
}
# pvers: the version of every installed binary built from source dracut (one line when they agree), then
# busybox-initramfs's
pvers() { root <<'EOF'
dpkg-query -W -f '${source:Package} ${Version} ${db:Status-Abbrev}\n' | awk '$1 == "dracut" && $3 == "ii" {print $2}' | sort -u
dpkg-query -W -f '${Version} ${db:Status-Abbrev}\n' busybox-initramfs | awk '$2 == "ii" {print $1}'
EOF
}
# taken: the packages that the row OP takes from the pocket PRO, a test origin
taken() { closure | awk -v s="test/$PRO" '$1 == "Inst" && $4 == s {print $2}'; }
# initrd_busybox: the booted kernel's initrd has busybox as a file and cat as a link to it (dracut's busybox module runs
# before its base module, so the applet links take the place of coreutils)
initrd_busybox() { root <<'EOF'
l=$(lsinitrd "/boot/initrd.img-$(uname -r)") || exit 1
printf '%s\n' "$l" | grep -e '/busybox$' -e '/cat$' -e '/cat -> '
printf '%s\n' "$l" | awk '$1 ~ /^-/ && $NF ~ /(^|\/)busybox$/ {b = 1} NF > 2 && $(NF-1) == "->" && $(NF-2) ~ /(^|\/)cat$/ && $NF ~ /(^|\/)busybox$/ {c = 1} END {exit !(b && c)}'
EOF
}
# initrd_ok NAME: the booted trial's initrd has busybox, and clevis unlocked LUKS from it
initrd_ok() {
  check "$1: its initrd has busybox, and cat there is a link to it" 'initrd_busybox'
  [ "$ENC" = none ] || check "$1: LUKS unlocked by clevis from that initrd" "vssh 'journalctl -b -o cat' | grep -q 'Finished systemd-cryptsetup@croot.service' && echo 'journalctl -b -t clevis-luks-askpass -o cat' | root | grep -q '^Unlocked '"
}
# seen TEXT N SECONDS: until the console log S has N lines with TEXT
seen() { end=$(( $(date +%s) + $3 )); until [ "$(grep -ac "$1" "$S")" -ge "$2" ]; do [ "$(date +%s)" -lt $end ] || return 1; sleep 2; done; }

sc_proposed() {
  up
  PRO=resolute-proposed ALLOW='dracut dracut-core dracut-install dracut-network busybox-initramfs'
  # the planner reads only the release's sources: the pocket is a test origin of AGENTBOX_TEST_OS_ORIGINS (#739), signed
  # by the release's own Ubuntu key, which may give only ALLOW
  root >>"$LOG" 2>&1 <<EOF || die "proposed: could not add $PRO"
set -e
M=http://archive.ubuntu.com/ubuntu; [ "\$(dpkg --print-architecture)" = amd64 ] || M=http://ports.ubuntu.com/ubuntu-ports
printf '[{"uri": "%s", "suite": "$PRO", "keyFile": "/var/lib/agentbox/current/apt/trusted.gpg.d/ubuntu-archive.gpg", "packages": [%s]}]\n' \
  "\$M" "\$(printf '"%s",' $ALLOW | sed 's/,\$//')" > /etc/agentbox/test-os-origins.json
printf '%s\n' '[Service]' 'Environment=AGENTBOX_TEST_OS_ORIGINS=/etc/agentbox/test-os-origins.json' > /etc/systemd/system/agentbox-rootd.service.d/60-gate.conf
systemctl daemon-reload
systemctl restart agentbox-rootd.service agentboxd.service
$A maint | tee /dev/stderr | grep -q '"lists":"refreshed"'
EOF
  P0=$(vssh findmnt -no FSROOT /); P0=${P0#/@}
  build "$(dracut_bins)--install busybox-initramfs"
  DV=$(closure | sed -n 's/^Inst dracut-core \([^ ]*\) .*/\1/p') BV=$(closure | sed -n 's/^Inst busybox-initramfs \([^ ]*\) .*/\1/p')
  [ -n "$DV" ] && [ -n "$BV" ] || die "proposed: $OP upgrades no dracut-core or installs no busybox-initramfs"
  log "proposed: $OP takes $(taken | xargs) from $PRO"
  check "proposed: $OP takes nothing from $PRO but $ALLOW" 'p=$(taken) && [ -n "$p" ] && for p in $p; do case " $ALLOW " in *" $p "*) ;; *) exit 1 ;; esac; done'
  check "proposed: dracut $DV re-made initrd.img-$K in the nspawn (newer than $P0's)" 'echo "test /bootpart/agentbox/gens/$M/initrd.img-$K -nt /bootpart/agentbox/gens/$P0/initrd.img-$K" | root'
  trial "proposed: dracut $DV, busybox-initramfs $BV"
  check "proposed: every installed dracut binary at $DV, busybox-initramfs at $BV" '[ "$(pvers | xargs)" = "$DV $BV" ]'
  initrd_ok proposed
  # the initrd gate of this build runs the lsinitrd of dracut $DV, which the running generation now has
  M1=$M
  build --reinstall --install "linux-image-$K"
  check "second apply from $M1: dracut $DV rebuilt initrd.img-$K in the nspawn, and its lsinitrd listed it for the initrd gate" 'echo "test /bootpart/agentbox/gens/$M/initrd.img-$K -nt /bootpart/agentbox/gens/$M1/initrd.img-$K" | root'
  trial "second apply from $M1"
  initrd_ok "second apply"
  [ "$ENC" = tpm2+tang ] || return 0
  # one Tang-down boot of that initrd, as hack/gate.sh does it: clevis cannot unlock, so the prompt waits out crypttab's
  # timeout=300s and dracut's rd.retry, and rd.emergency=reboot reboots; Tang back while the next prompt waits, clevis
  # unlocks with no input
  echo 'systemctl poweroff' | root >/dev/null 2>&1 || :
  while running; do sleep 2; done
  hack/vm.sh tang down >>"$LOG" 2>&1
  last=$(ls -t "$VM"/boot-*.log | head -n 1)
  hack/vm.sh boot >>"$LOG" 2>&1 &
  i=0; until S=$(ls -t "$VM"/boot-*.log | head -n 1) && [ "$S" != "$last" ]; do i=$((i+1)); [ $i -lt 60 ] || die "Tang down: the VM did not boot"; sleep 1; done
  t1=0 t2=0
  seen 'Please enter passphrase for disk' 1 900 && t1=$(date +%s) && seen 'reboot: Restarting system' 1 900 && t2=$(date +%s)
  d=$((t2 - t1))
  check "Tang down: no unlock; the box rebooted $d s after the LUKS prompt (timeout=300s, then rd.retry)" '[ "$t1" -gt 0 ] && [ "$d" -ge 300 ] && grep -aq "Could not boot" "$S"'
  seen 'Please enter passphrase for disk' 2 900 && hack/vm.sh tang up >>"$LOG"
  wait_boot none 900 || die "Tang back: no SSH (see $S)"
  check "Tang back while the LUKS prompt waits: clevis unlocks with no input, no reboot" 'echo "journalctl -b -t clevis-luks-askpass -o cat" | root | grep -q "^Unlocked " && [ "$(grep -ac "reboot: Restarting system" "$S")" = 1 ]'
}

# bootpart_ro: rootd's mount table has /bootpart read-only
bootpart_ro() { root <<'EOF'
awk '$5 == "/bootpart" {n++; print; if ($6 !~ /^ro(,|$)/) rw = 1} END {exit !(n && !rw)}' "/proc/$(systemctl show -P MainPID agentbox-rootd.service)/mountinfo"
EOF
}

# propose ARGS: boxadmin's os plan ARGS, with no sudo; sets OP, the row that waits for an approver's signature
propose() {
  vssh "$A os plan $*" >"$VM/plan.out" 2>&1 || { cat "$VM/plan.out" >>"$LOG"; die "boxadmin's os plan $* failed: $(tail -n 3 "$VM/plan.out")"; }
  cat "$VM/plan.out" >>"$LOG"
  OP=$(sed -n 's/^\(pnd_[0-9A-Z]*\) waits for an approver.s signature: .*/\1/p' "$VM/plan.out")
  [ -n "$OP" ] || die "no row in the output of os plan $*"
}

# shellcheck disable=SC2034 # GENS is read by the check strings, which check evals, and TYPED by mac in host.sh
sc_signed() {
  up
  # laptop, mac and lapprove: this machine as the laptop, its agentbox and ssh-keygen run logged, as phone-gate.sh has it
  # shellcheck source=hack/phone-gate/host.sh
  . hack/phone-gate/host.sh
  laptop
  C=$(committed) GENS=$(vssh ls /bootpart/agentbox/gens | xargs)
  propose --install hello
  check "signed: boxadmin's os plan, with no sudo, leaves $OP pending, with nothing built and the OS lock free" '[ "$(row)" = pending ] && [ "$(vssh ls /bootpart/agentbox/gens | xargs)" = "$GENS" ] && vssh "$A os status" | grep -qx "OS lock:     free"'
  X=$(closure | head -n 1 | cut -c 1-8)
  TYPED="$(printf %s "$X" | tr 0-9a-f 1-9a-f0)\n"
  lapprove wrong "$VM/id_vm" "$OP" || :
  check "signed: a wrong closure prefix signs nothing: typed_mismatch, no ssh-keygen run, and $OP still waits" 'grep -q "Type the first 8 hex digits of the closure hash: " "$L/wrong.out" && grep -q "$X" "$L/wrong.out" && grep -q "^agentbox: typed_mismatch: " "$L/wrong.err" && [ "$(cat "$L/wrong.rc")" = 1 ] && [ ! -e "$L/keygen" ] && [ "$(row)" = pending ]'
  old=$(bootid) TYPED="$X\n"
  lapprove right "$VM/id_vm" "$OP" || :
  check "signed: the right prefix signs once, and the box takes it" '[ "$(cat "$L/right.rc")" = 0 ] && grep -q ": $OP: approved; " "$L/right.out" && [ "$(wc -l <"$L/keygen")" -eq 1 ]'
  rm -r "${L:?}"
  wait_boot "$old" 1800 || die "signed: the approved $OP rebooted nothing: $(row)"
  M=$(vssh findmnt -no FSROOT /); M=${M#/@} E=$(booted)
  check "signed: the box built $M and rebooted into it by itself" 'case " $GENS " in *" $M "*) exit 1 ;; esac; [ "$E" != "$C" ]'
  commits signed
  check "signed: hello runs, and no alert says that root changed the OS" 'vssh hello && alerted 0'
  check "signed: os apply --approve is an unknown flag, and changes nothing" '! r=$(echo "$A os apply --approve $X 2>&1" | root) && printf "%s\n" "$r" | grep -qx "flag provided but not defined: -approve" && [ "$(committed)" = "$E" ]'
  check "signed: rootd's mount table has /bootpart read-only" 'bootpart_ro'
  # rootd stopped in a trial boot. Health's word is held until rootd is down, so the trial can't commit first. A plain stop
  # of rootd's sockets would stop auditd too, which requires one of them
  echo "mkdir -p $HOLD && touch $HOLD/commit" | root >>"$LOG" 2>&1 || die "rootd stopped: could not hold the commit"
  build --reinstall --install base-files
  C=$(committed); old=$(bootid); reboot_vm
  wait_gen "$E" "$old" 900 || die "rootd stopped: the trial never came up"
  old=$(bootid) t0=$(date +%s)
  root >>"$LOG" 2>&1 <<EOF || die "rootd stopped: could not stop it"
systemctl stop --job-mode=ignore-requirements \$(systemctl show -P TriggeredBy agentbox-rootd.service) agentbox-rootd.service && rm $HOLD/commit
EOF
  wait_gen "$C" "$old" $((DEADLINE + 900)) || die "rootd stopped: never fell back"
  log "rootd stopped: back on $C $(( $(date +%s) - t0 )) s later"
  check "rootd stopped in the trial boot of $M: health ran on, nothing committed it, and the boot deadline fell back to $C" '[ "$(committed)" = "$C" ] && deadline_fired "$E" && echo "journalctl -b -1 -o cat -u agentbox-health.service" | root | grep -qF "trial $E not committed yet" && echo "! journalctl -o cat -u osbuild-apply@$M.service | grep -qF \"os: committed \"" | root'
  failed "rootd stopped"
  status
}

# signs ARGS: boxadmin's os plan ARGS, signed on this machine (laptop) once. The box builds it and boots its trial by
# itself, and there health's word waits for let_commit, so the gate can set up what the commit finds. Sets OP, M, E and K
signs() {
  echo "mkdir -p $HOLD && touch $HOLD/commit" | root >>"$LOG" 2>&1 || die "os plan $*: could not hold the commit"
  propose "$@"
  # shellcheck disable=SC2034 # mac in host.sh types it
  old=$(bootid) TYPED="$(closure | head -n 1 | cut -c 1-8)\n"
  lapprove signs "$VM/id_vm" "$OP" || :
  [ "$(cat "$L/signs.rc")" = 0 ] || die "os plan $*: $OP was not approved: $(tail -n 3 "$L/signs.err")"
  wait_boot "$old" 1800 || die "os plan $*: the approved $OP rebooted nothing: $(row)"
  M=$(vssh findmnt -no FSROOT /); M=${M#/@} E=$(booted); K=${E#agentbox-"$M"-}
}
let_commit() { echo "rm $HOLD/commit && sync" | root >>"$LOG" 2>&1 || die "could not let $M commit"; }
# older PKG: dpkg has an older version of PKG on record, so that the archive's is an upgrade
older() { echo "sed -i '/^Package: $1\$/,/^\$/s/^Version: .*/&~gate/' /var/lib/dpkg/status && dpkg-query -W $1 | grep '~gate\$'" | root >>"$LOG" 2>&1 || die "could not set $1 back"; }
# other FILE OUT: OUT is the EFI program FILE with the next checksum in its PE header, which no signature covers: the same
# program in other bytes
other() { root >>"$LOG" 2>&1 <<EOF
python3 -c 'import struct, sys
b = bytearray(open(sys.argv[1], "rb").read())
i = struct.unpack_from("<I", b, 60)[0] + 88
b[i] = (b[i] + 1) % 256
open(sys.argv[2], "wb").write(b)' $1 $2 && ! cmp -s $1 $2
EOF
}
# loaders: the SHA-256 of all that a boot-chain step may write: each file on the ESP, or on BIOS the boot sector, the BIOS
# boot partition and GRUB's modules
loaders() { root <<'EOF'
set -e
if [ -d /sys/firmware/efi ]; then
  cd /boot/efi
else
  d=/dev/$(lsblk -dno PKNAME "$(findmnt -n -o SOURCE /bootpart)")
  # GNU's dd, into a file: the box's own dd, of uutils, can't read a device past the page cache, and a pipe hides that
  t=$(mktemp)
  gnudd if="$d" of="$t" iflag=direct bs=512 count=1 status=none
  sha256sum <"$t"
  gnudd if="$(lsblk -nrpo NAME,PARTTYPE "$d" | sed -n 's/ 21686148-6449-6e6f-744e-656564454649$//p')" of="$t" iflag=direct bs=64k status=none
  sha256sum <"$t"
  rm "$t"
  cd /boot/grub/i386-pc
fi
find . -type f -exec sha256sum {} + | sort -k 2
EOF
}
# owed: what os/bootchain.json has a later commit or boot do, or none. owes STATE: it is the write of M's packages, by STATE
owed() { echo 'cat /var/lib/agentbox/os/bootchain.json 2>/dev/null || echo none' | root; }
owes() { owed | grep -x "{\"bootChain\":\"$1\",\"gen\":\"$M\",\"packages\":\"[^\"]*$PKG [^\"]*\"}"; }
# audited REASON N: within a minute, as rootd takes them from its outbox, the audit chain has N ALERTs of REASON
audited() {
  end=$(( $(date +%s) + 60 ))
  until n=$(echo "cat /var/lib/agentbox/audit/*.jsonl | grep '\"type\":\"ALERT\"' | grep -c '\"reason\":\"$1\"' || :" | root); [ "$n" = "$2" ]; do
    [ "$(date +%s)" -lt $end ] || { echo "$1: $n ALERTs, not $2"; return 1; }; sleep 3
  done
}
# step: what the osbuild-apply@ units of M wrote to the journal in this boot, and checked the generations whose kernel they
# had shim-signed's check look at
step() { echo "journalctl -b -o cat -u osbuild-apply@$M.service" | root; }
checked() { step | sed -n 's/^os: is-not-revoked: agentbox-\(gen-[0-9]*\)-.*/\1/p' | sort -Vu | xargs; }
# kept: KEPT, the generations that retention leaves once the trial M has committed, and G, the oldest of them
kept() { KEPT=$(vssh ls /bootpart/agentbox/gens | sort -V | tail -n 3 | xargs) G=${KEPT%% *}; }
# retired N: G is gone, with the Nth such ALERT, and only the others of KEPT stay, whose kernels the check saw
retired() { [ "$(vssh ls /bootpart/agentbox/gens | sort -V | xargs)" = "${KEPT#* }" ] && M=$G && gone && audited bootchain_retired "$1"; }
# revoke: G's kernel gets one more signature, by a key of this gate's with the name of a key that the newest shim revokes
revoke() { root >>"$LOG" 2>&1 <<EOF || die "could not sign the kernel of $G"
set -e
d=\$(mktemp -d) k=/bootpart/agentbox/gens/$G/vmlinuz-$K
openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj "/CN=Canonical Ltd. Secure Boot Signing (2021 v3)" -keyout \$d/key -out \$d/crt
gzip -dcf <\$k >\$d/k # arm64's is gzipped
sbsign --key \$d/key --cert \$d/crt --output \$k \$d/k
rm -r \$d
sync
! /usr/lib/shim/is-not-revoked \$k
EOF
}
# esp_has DIR SHIM GRUB: EFI/DIR on the ESP has the files SHIM and GRUB as its shim and its GRUB. esp_fallback FILE: EFI/BOOT
# has FILE as shim's fallback program, and no other waits there. no_fallback: it has none. by_ubuntu: the firmware started
# this boot by its entry for the shim in EFI/ubuntu
esp_has() { echo "cd /boot/efi/EFI/$1 && cmp $2 \"\$(ls | grep -ix -e shim$X.efi -e boot$X.efi)\" && cmp $3 grub$X.efi" | root; }
esp_fallback() { echo "cmp $1 /boot/efi/EFI/BOOT/fb$X.efi && ! ls /boot/efi/EFI/BOOT/fb$X.efi.*" | root; }
no_fallback() { echo "test ! -e /boot/efi/EFI/BOOT/fb$X.efi" | root; }
by_ubuntu() { root <<'EOF'
n=$(efibootmgr | sed -n 's/^BootCurrent: //p') && efibootmgr -v | grep "^Boot$n" | grep -i '\\EFI\\ubuntu\\shim'
EOF
}
# loads NAME SHIM: the box, in its first boot after the commit of M, came through the new loader in EFI/ubuntu, whose shim is
# SHIM, and rootd then has EFI/BOOT follow it
# shellcheck disable=SC2034 # NEW is read by the check string, which check evals
loads() {
  NEW=$2
  check "$1 boots the box from EFI/ubuntu" '[ "$(booted)" = "$E" ] && by_ubuntu'
  check "$1: EFI/BOOT then follows it, with its own fallback program" 'wait_root 300 "test ! -e /var/lib/agentbox/os/bootchain.json" && step | grep -qxF "os: the new boot loader of $M booted the box" && esp_has ubuntu "$NEW" "$GRUB" && esp_has BOOT "$NEW" "$GRUB" && esp_fallback /usr/lib/shim/fb$X.efi'
}
again() { old=$(bootid); reboot_vm; wait_boot "$old" 900 || die "$1: no SSH"; }
# garbage: grubenv is random bytes. health has rootd put a damaged one right, so its timer is off until the next boot
garbage() { echo 'systemctl stop agentbox-health.timer agentbox-health.service && head -c 1024 /dev/urandom >/boot/grub/grubenv && sync && ! grub-editenv /boot/grub/grubenv list' | root >>"$LOG" 2>&1 || die "could not damage grubenv"; }

# shellcheck disable=SC2034 # B, G, NOW, W1 and W2 are read by the check strings, which check evals
sc_bootchain() {
  r=$(hack/powercut.sh room 2>&1) || die "bootchain: $r"
  up
  # shellcheck source=hack/phone-gate/host.sh
  . hack/phone-gate/host.sh
  laptop
  PKG=grub-pc
  if [ "$BOOT" = uefi ]; then
    # the box as an older release of the packages left it: their loader in other bytes
    PKG=shim-signed X=$(vssh ls /usr/lib/shim | sed -n 's/^mm\(.*\)\.efi$/\1/p')
    LATEST=/usr/lib/shim/shim$X.efi.signed.latest PREVIOUS=/usr/lib/shim/shim$X.efi.signed.previous GRUB=$(vssh "ls /usr/lib/grub/*-signed/grub$X.efi.signed")
    echo "mkdir -p $HOLD" | root && other "$LATEST" $HOLD/shim && other "$GRUB" $HOLD/grub && other /usr/lib/shim/fb$X.efi $HOLD/fb || die "bootchain: could not make an older loader"
    root >>"$LOG" 2>&1 <<EOF || die "bootchain: could not put the older loader on the ESP"
set -e
cd /boot/efi/EFI
cp $HOLD/shim ubuntu/shim$X.efi
cp $HOLD/grub ubuntu/grub$X.efi
cp $HOLD/shim "BOOT/\$(ls BOOT | grep -ix boot$X.efi)"
cp $HOLD/fb BOOT/fb$X.efi
sync
EOF
  fi
  B=$(loaders) || die "bootchain: could not read the boot loader's files"
  garbage
  N="a signed change with no loader package"
  signs --install hello
  check "damaged grubenv: the arm of $M wrote a fresh block, by which GRUB booted it, with one alert" '[ "$(vssh stat -c %s /boot/grub/grubenv)" = 1024 ] && vssh "grub-editenv /boot/grub/grubenv list" && audited grubenv_reset 1'
  let_commit
  commits "$N"
  check "$N: no loader file changed, and nothing is owed" '[ "$(loaders)" = "$B" ] && [ "$(owed)" = none ]'

  N="root's upgrade of $PKG, which nobody signed"
  older "$PKG"
  build --install "$PKG"
  trial "$N"
  check "$N: no loader file changed, and the write waits, with one alert in the audit chain and to ntfy" 'closure | grep "^Inst $PKG " && [ "$(loaders)" = "$B" ] && owes deferred && audited bootchain_deferred 1 && [ "$(step | grep -c "^agentbox: alert sent: an OS change that nobody signed has a boot loader update")" = 1 ]'

  # the logged step. A tool that it runs first, on each firmware one, waits until W1 is read
  N="the next signed change, with no loader package"
  echo 'systemctl poweroff' | root >/dev/null 2>&1 || :
  while running; do sleep 2; done
  boot_bg hack/powercut.sh log boot
  signs --remove hello
  kept
  [ "$BOOT" = bios ] || revoke
  { printf '%s\n' "$SHIM"; cat <<'EOF'; } | root >>"$LOG" 2>&1 || die "$N: could not hold its boot-chain step"
for t in sbverify debconf-show; do
  printf '%s\n' '#!/bin/sh' ': >/run/gate-bin/held; until [ -e /run/gate-bin/go ]; do sleep 0.2; done' "exec /usr/bin/$t \"\$@\"" >/run/gate-bin/$t
  chmod 0755 /run/gate-bin/$t
done
EOF
  let_commit
  wait_root 420 "test -e /run/gate-bin/held" || die "$N: its commit never came to the boot-chain step"
  W1=$(hack/powercut.sh at)
  root >>"$LOG" 2>&1 <<EOF || die "$N: its commit did not end"
touch /run/gate-bin/go
timeout 420 sh -c 'until journalctl -b -o cat -u osbuild-apply@$M.service | grep -qxF "os: committed $E"; do sleep 0.2; done'
EOF
  W2=$(hack/powercut.sh at)
  commits "$N"
  if [ "$BOOT" = uefi ]; then
    check "$N: shim-signed's check saw the kernel of each of $KEPT" '[ "$(checked)" = "$KEPT" ]'
    check "$N: the newest shim refuses the kernel of $G, and this box does not start the shim before it: $G is gone, with one alert, and ${KEPT#* } stay" 'step | grep "^os: no previous shim: shim has SBAT generation " && retired 1'
    check "$N: EFI/ubuntu has the packages' loader, and EFI/BOOT the one that booted the box, with no fallback program" 'esp_has ubuntu "$LATEST" "$GRUB" && esp_has BOOT "$HOLD/shim" "$HOLD/grub" && no_fallback && owed | grep "^{\"written\":{\"gen\":\"$M\","'
  else
    NOW=$(loaders) || die "$N: could not read the boot loader's files"
    check "$N: the boot sector loads the packages' GRUB from the other half of the BIOS boot partition, and /bootpart has its modules" 'step | grep "^os: boot disk: core.img at sector " && step | grep -x "os: boot disk: the boot sector" && for i in 1 2; do [ "$(echo "$NOW" | sed -n ${i}p)" != "$(echo "$B" | sed -n ${i}p)" ] || exit 1; done && echo "diff -rq /usr/lib/grub/i386-pc /boot/grub/i386-pc" | root && [ "$(owed)" = none ]'
  fi
  echo 'systemctl poweroff' | root >/dev/null 2>&1 || :
  while running; do sleep 2; done
  check "logged step: a cut at ${AGENTBOX_BOOTCHAIN_CUTS:-every} flush${AGENTBOX_BOOTCHAIN_CUTS:+es} in log sectors $W1..$W2 boots clean and settles (powercut.sh window, boot)" 'w=$(hack/powercut.sh window "$W1" "$W2" "${AGENTBOX_BOOTCHAIN_CUTS:-999}") && echo "flushes $w" && hack/powercut.sh boot $w'
  up
  if [ "$BOOT" = uefi ]; then
    loads "the packages' loader" "$LATEST"

    N="a signed upgrade of shim-signed, with a previous shim that this box starts"
    older shim-signed
    signs --install shim-signed
    kept
    revoke
    # the newest shim in other bytes too: with the one that the ESP has, there is nothing to write
    echo "cp $LATEST $HOLD/latest" | root && other $HOLD/latest $HOLD/new && other $HOLD/new $HOLD/previous && echo "cp $HOLD/new $LATEST && cp $HOLD/previous $PREVIOUS && sync" | root || die "$N: could not make its shims"
    let_commit
    commits "$N"
    check "$N: shim-signed's check saw the kernel of each of $KEPT, and $G, whose kernel the newest shim refuses, stays" '[ "$(checked)" = "$KEPT" ] && echo "test -e /bootpart/agentbox/gens/$G/vmlinuz-$K && grep -qF agentbox-$G- /boot/grub/grub.cfg" | root && audited bootchain_retired 1'
    check "$N: EFI/ubuntu has the previous shim, and EFI/BOOT the loader that booted the box" 'esp_has ubuntu "$HOLD/previous" "$GRUB" && esp_has BOOT "$HOLD/latest" "$GRUB" && no_fallback'
    again "$N"
    loads "the previous shim" "$HOLD/previous"

    N="a signed upgrade of shim-signed, with no previous shim"
    older shim-signed
    signs --install shim-signed
    kept
    revoke
    # and a fallback program that is not the packages': it belongs to the loader that this one replaces
    echo "rm $PREVIOUS && cp $HOLD/fb /boot/efi/EFI/BOOT/fb$X.efi && sync" | root || die "$N: could not hide the previous shim"
    let_commit
    commits "$N"
    check "$N: $G, whose kernel the newest shim refuses, is gone and has left grub.cfg, with one alert, and ${KEPT#* } stay" '[ "$(checked)" = "$KEPT" ] && retired 2'
    check "$N: EFI/ubuntu has the newest shim, and EFI/BOOT the loader that booted the box" 'esp_has ubuntu "$LATEST" "$GRUB" && esp_has BOOT "$HOLD/previous" "$GRUB" && no_fallback'
    # what no cut leaves behind, as the step syncs a file before it has a name: half of the new GRUB
    echo "f=/boot/efi/EFI/ubuntu/grub$X.efi && truncate -s \$((\$(stat -c %s \$f) / 2)) \$f && sync" | root || die "half a GRUB: could not cut it"
    again "half a GRUB"
    check "half a GRUB in EFI/ubuntu: the box boots the committed $E by EFI/BOOT, with no input" '[ "$(booted)" = "$E" ] && [ "$(committed)" = "$E" ] && ! by_ubuntu'
    check "half a GRUB: rootd has the loader that booted the box put back, with its own fallback program and one alert, and the new one is not written again" 'wait_root 300 "grep didNotBoot /var/lib/agentbox/os/bootchain.json" && esp_has ubuntu "$HOLD/previous" "$GRUB" && esp_has BOOT "$HOLD/previous" "$GRUB" && esp_fallback $HOLD/fb && audited bootchain_failed 1'
  else
    echo 'mv /boot/grub/i386-pc /boot/grub/gate-hidden && sync' | root || die "could not hide GRUB's modules"
    again "GRUB's modules hidden"
    check "the box boots $E with GRUB's modules out of /bootpart: core.img has all that grub.cfg loads" '[ "$(booted)" = "$E" ] && echo "test ! -e /boot/grub/i386-pc" | root'
    echo 'mv /boot/grub/gate-hidden /boot/grub/i386-pc && sync' | root || die "could not put GRUB's modules back"

    N="a signed upgrade of grub-pc, with another disk in debconf"
    B=$(loaders) || die "bootchain: could not read the boot loader's files"
    older grub-pc
    signs --install grub-pc
    echo 'echo "grub-pc grub-pc/install_devices multiselect /dev/disk/by-id/gate-other" | debconf-set-selections && sync' | root || die "$N: could not set it"
    let_commit
    commits "$N"
    check "$N: no loader file changed, and the write is owed, with one alert" '[ "$(loaders)" = "$B" ] && owes failed && audited bootchain_failed 1'
  fi
  rm -r "${L:?}"

  N="a grub.d script whose output GRUB can't read"
  build --reinstall --install base-files
  with_top "printf '%s\n' '#!/bin/sh' 'echo \"if {\"' > \$T/@$M/etc/grub.d/99_gate && chmod 0755 \$T/@$M/etc/grub.d/99_gate" || die "$N: could not add it"
  fallback "$N" $((DEADLINE + 900)) "rootflags=subvol=@$M"
  check "$N: the commit of $M stopped before it wrote anything, with one alert, and the box is on $C as grubenv and grub.cfg say" 'h=$(echo "journalctl -b -1 -o cat -u osbuild-apply@$M.service" | root) && printf "%s\n" "$h" | grep -F "agentbox: ALERT: not committing $E: with its own GRUB settings" && [ "$(printf "%s\n" "$h" | grep -cF "agentbox: alert sent: os apply did not commit the trial")" = 1 ] && deadline_fired "$E" && vssh "grub-editenv /boot/grub/grubenv list" | grep -qx "saved_entry=$C" && echo "grub-script-check /boot/grub/grub.cfg" | root'

  garbage
  again "damaged grubenv"
  check "damaged grubenv: GRUB boots the committed $C with no input, and rootd has a fresh one name it, with one alert; no earlier alert came twice" '[ "$(booted)" = "$C" ] && wait_root 300 "grub-editenv /boot/grub/grubenv list | grep -qx saved_entry=$C" && audited grubenv_reset 2 && audited bootchain_deferred 1 && audited bootchain_failed 1'
}

: >"$LOG"
[ "$1" != install ] || : >"$OUT"
[ "$ENC" != tpm2+tang ] || trap 'hack/vm.sh tang down >/dev/null 2>&1 || :' EXIT
for s; do
  case "$s" in install|setup|cycles|breaks|cuts|proposed|signed|health|bootchain) log "== $s ($TAG)"; "sc_$s" ;; *) die "unknown scenario $s" ;; esac
done
{ echo "== journal: agentbox-health, agentbox-boot-deadline, rootd's OS changes (every boot; @var_log persists across generations)"
  echo 'journalctl --no-pager -o short-iso -u agentbox-health.service -u agentbox-boot-deadline.service | grep -v -e "Starting agentbox-health" -e "Deactivated successfully" -e "Finished agentbox-health"' | root
  echo 'journalctl --no-pager -o short-iso -u agentbox-rootd.service | grep -e " os: " -e " os.healthy: " -e "ALERT " -e "alert " -e " pending pnd_" -e " gen-[0-9]* is healthy" -e " the commit of "' | root
} >>"$LOG" 2>&1 || :
echo 'systemctl poweroff' | root >/dev/null 2>&1 || :
while running; do sleep 2; done
log "fails=$fails"
[ "$fails" -eq 0 ]
