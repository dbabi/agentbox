#!/bin/sh
# Box update gate (#1167; ARCHITECTURE.md §3.2, Whose data it is) on the local QEMU VM, none mode: agentbox update, and what each
# boot does for it, which finds out whose data is on the disk.
#   hack/box-update-gate.sh [uefi|bios] [install|refuse|data|update|fails|cuts|kept|from ...]   default: install refuse data update
# install  hack/gate.sh none: the unattended install and the release pipeline. It leaves two releases on the disk, 0.0.0-gate and
#          0.0.1-gate, and the system is for 0.0.1-gate.
# refuse   the record says that the data is 0.0.0-gate's. The boot ends, SSH answers and the firewall is up. No service that opens
#          agentbox's data runs, nor when one is started by hand, nor in the two minutes after, in which health is due again and
#          again. The PC's screen and an SSH login say why. A second such boot leaves every file of the data as it was. Then the
#          record gets right, and the next run of health brings the whole box up, with no restart.
# data     what a boot does in an update, by the shipped unit, on the real btrfs with its quotas. In a boot as above nothing uses
#          the data, so the gate can play both releases. A trial's first start copies the data, and the way back brings each file back
#          with its mode, owner, time and content, also a row that only SQLite's log had. git/ and its copy stay in quota group 2/0,
#          and the kernel doesn't have to count the groups anew. Then once more with that group over its limit.
# update   two updates with agentbox update, from 0.0.1-gate to 0.0.2-gate: the gate builds and signs that one of this tree with
#          a unit and a user more, and gives the box a unit that only its own release has. In the first update's new system
#          agentbox-keys can't start. While that is on trial, rootd takes nothing new, and the nightly run does nothing. The
#          boot deadline then brings back the older release with its data. The gate cuts the 15 minutes of that wait short. In
#          the second one the command loses its connection, and the update goes on. It is kept, although somebody made a
#          subvolume in the older system, which btrfs doesn't delete then. Once that is gone by hand, nothing of the older
#          release is left, and rootd takes new things again. So nothing of the older release can go on after this stage.
# fails    three updates to 0.0.2-gate that fail, each in its own way: the new release's program doesn't start, no name can be
#          looked up in the new system, and rootd is killed 8 seconds after each start. Each time the boot deadline brings the
#          older release back, and the PC's screen says so. Before any service of it starts, each file of the data is as it was.
#          Then all runs again with the same limits. The second and the third show first that the data had changed. The audit log
#          names three failed updates then, and the stage update looks for one: so that one doesn't go after this one.
# cuts     the power goes after every single command of the check, in an update's first start and on the way back, in boots where
#          nothing uses the data. After each of these cuts the older release starts once, as if somebody had picked its system in
#          GRUB's menu, and the new one once. One system plays both of them. The older one has its data then, and the new one goes
#          on with the trial. That makes about 90 restarts.
# kept     an update to 0.0.2-gate. The power goes before each of four steps of what keeps the new release, and it is kept all the
#          same. The older system, started by hand in between, starts no service that opens the data. Then an update from there
#          to 0.0.3-gate. So nothing of the older releases can go on after this stage either.
# from     the box is one of an older release that has neither the check nor agentbox update: of m9-rc1, or of the tag on GitHub that
#          AGENTBOX_FROM names. That tag's own hack/gate.sh makes the box, so the stage install has no part in this one. The gate
#          types what the box's owner does then: a check of the signature, and a start of the newer release's own program. The first
#          update fails, and the boot deadline brings the older release back with its data. The second one is kept.
# PASS/FAIL lines go to .vm/box-update-gate.txt, command output to .vm/box-update-gate.log; exit 1 on any FAIL.
# AGENTBOX_VM_ID and AGENTBOX_ISO_DIR pass through to vm.sh and gate.sh. Test VMs only (password "x").
set -eu
ROOT=$(cd "$(dirname "$0")/.." && pwd)
cd "$ROOT"
VM="$ROOT/.vm"
BOOT=uefi; case ${1:-} in uefi|bios) BOOT=$1; shift ;; esac
G=none; [ "$BOOT" = uefi ] || G=none-bios # gate.sh writes .vm/gate-$G.txt
[ $# -gt 0 ] || set -- install refuse data update # one box can't go back from the last of them
OUT="$VM/box-update-gate.txt" LOG="$VM/box-update-gate.log"
N=/var/lib/agentbox/box-update # the box half's dir, which a reboot keeps
NEWER=0.0.2-gate FROM=${AGENTBOX_FROM:-m9-rc1}
mkdir -p "$VM"
: > "$OUT"
! command -v caffeinate >/dev/null || { caffeinate -i -w $$ & }
log() { printf '%s %s\n' "$(date +%H:%M:%S)" "$*" | tee -a "$OUT"; }
die() { log "ABORT $*"; exit 1; }
root() { { echo x; cat; } | hack/vm.sh ssh 'sudo -S -p "" sh -s'; } # stdin: a script run as root on the VM
bootid() { hack/vm.sh ssh cat /proc/sys/kernel/random/boot_id 2>/dev/null || :; }
running() { [ -f "$VM/qemu.pid" ] && kill -0 "$(cat "$VM/qemu.pid")" 2>/dev/null; }
# wait_boot OLD: until SSH answers from another boot than OLD, and that boot has ended
wait_boot() {
  end=$(( $(date +%s) + 900 ))
  while :; do b=$(bootid); [ -n "$b" ] && [ "$b" != "$1" ] && break; [ "$(date +%s)" -lt $end ] || die "no SSH (see $VM/boot-*.log)"; sleep 5; done
  echo 'timeout 600 systemctl is-system-running --wait' | root >>"$LOG" 2>&1 || :
}
# vcheck NAME: stdin runs as root on the VM, after the box half's helpers; PASS if it exits 0
vcheck() {
  echo "== $1" >>"$LOG"; r=PASS
  { echo ". $N/lib.sh"; cat; } | root >"$VM/guest.out" 2>&1 || r=FAIL
  cat "$VM/guest.out" >>"$LOG"; log "$r $1"
  grep '^ENV ' "$VM/guest.out" | while IFS= read -r l; do log "$l"; done
}
# boots CMD: CMD on the VM as root, which restarts it. again CMD: CMD, then a restart
boots() { old=$(bootid); { echo ". $N/lib.sh"; printf '%s\n' "$1"; } | root >>"$LOG" 2>&1 || :; wait_boot "$old"; }
again() { boots "$1
systemctl reboot"; }
. hack/box-update-gate/host.sh

# give RELEASE: that newer one (hack/box-update-gate/host.sh), on the box as new.tgz
give() {
  newer "$1"
  for f in tgz tgz.minisig; do
    { echo x; cat "$VM/release/agentbox-$1.$f"; } | hack/vm.sh ssh "sudo -S -p '' sh -c 'cat > $N/new.$f'" || die "copy new.$f"
  done
}

# setup OLD NEW: the box half, for an update from release OLD to NEW
setup() {
  running || { hack/vm.sh boot >>"$LOG" 2>&1 & }
  wait_boot none
  { echo "N=$N OLD=$1 NEW=$2"; cat <<'EOF'; } | root >>"$LOG" 2>&1 || die "setup failed (see $LOG)"
mkdir -p $N && chmod 0700 $N && echo "OLD=$OLD NEW=$NEW" > $N/lib.sh && cat >> $N/lib.sh <<'LIB'
N=/var/lib/agentbox/box-update A=/var/lib/agentbox K=$(uname -r)
B=$A/current/bin/agentbox ISSUE=/run/issue.d/agentbox-release.issue
# what runs where the release check failed: the seed's deadline, the firewall, and a sleep
IDLE="agentbox-boot-deadline.service agentbox-firewall.service agentbox-modprobe.service "
# data_is RELEASE: the record says that the data is that release's. root_is RELEASE: this system is for that one
data_is() { printf 'release=%s\n' "$1" > $A/os/data-release; }
root_is() { printf '%s\n' "$1" > /etc/agentbox-release; }
# past 1: no quota holds root. past 0: they hold it again
past() { sync; echo "$1" | tee /sys/fs/btrfs/*-*/quota_override > /dev/null; }
# the check itself may be at it again, for health
services() { systemctl list-units --plain --no-legend --state=active,activating,reloading 'agentbox*.service' | cut -d' ' -f1 | grep -vx agentbox-release.service | sort | tr '\n' ' '; }
# idle: none but those runs, and no process has a file of agentbox's open
idle() { services; [ "$(services)" = "$IDLE" ] && ! ls -l /proc/[0-9]*/fd 2>/dev/null | grep -F -- "-> $A/"; }
# never: in this boot neither reconcile nor health has begun, not even beside a check that fails a moment later
never() { ! journalctl -b -u agentbox-reconcile.service -u agentbox-health.service -o cat | grep '^Starting'; }
# refused: how often the check has found another release's data in this boot
refused() { journalctl -b -u agentbox-release.service -o cat | grep -c '^agentbox-release: The data is'; }
# runs RELEASE: the whole box runs with that release's programs, also what no call would start
runs() {
  systemctl --failed --no-pager --plain --no-legend; p=$(readlink "/proc/$(systemctl show -P MainPID agentbox-rootd.service)/exe"); echo "rootd is $p"
  [ "$(systemctl is-system-running)" = running ] && [ "$(systemctl is-active agentbox-release agentbox-reconcile agentbox-rootd agentboxd agentbox-auditd agentbox-keys ntfy agentbox-health.timer | sort -u)" = active ] &&
    [ "$p" = $A/releases/$1/bin/agentbox ] && [ "$(readlink $A/current)" = releases/$1 ] && $B audit verify && $B agent list | grep -q box-update
}
# well: it runs with the programs of this system's release, and no text on the screen says anything else
well() { runs "$(cat /etc/agentbox-release)" && [ ! -e $ISSUE ] && [ ! -e $A/os/before ]; }
# gen: the system that runs. gens: all that the disk or GRUB's menu has
gen() { findmnt -no FSROOT / | tr -d /@; }
gens() { { ls /bootpart/agentbox/gens; btrfs subvolume list / | sed -n 's/.* path @\(gen-[0-9]*\)$/\1/p'; grep -o 'agentbox-gen-[0-9]*' /boot/grub/grub.cfg | cut -d- -f2-; } | sort -u | xargs; }
# within SECONDS CMD ARGS: until CMD succeeds, for at most SECONDS
within() { e=$(( $(date +%s) + $1 )); shift; until "$@"; do [ "$(date +%s)" -lt $e ] || return 1; sleep 3; done; }
unarmed() { [ ! -e $A/os/pending.json ]; }
only() { [ "$(gens)" = "$1" ]; }
# holding: the next update waits before its arm. breaks CMD: then CMD runs in the root of its new system, and the update goes on
holding() { d=/run/systemd/system/update-agentbox.service.d; mkdir -p $d $N/hold && : > $N/hold/arm && printf "[Service]\nEnvironment=AGENTBOX_TEST_OS_HOLD=$N/hold\n" > $d/50-gate.conf && systemctl daemon-reload; }
breaks() {
  within 900 sh -c 'journalctl -b -u update-agentbox.service -o cat | grep "holds before arm"' && m=$(ls /bootpart/agentbox/gens | sort -V | tail -n 1) && t=/run/box-update && mkdir -p $t &&
    mount -o subvolid=5 "$(findmnt -n -v -o SOURCE /)" $t && (set -x; cd "$t/@$m" && eval "$1") && umount $t; r=$?; rm -f $N/hold/arm; return $r
}
# dropin UNIT LINE...: that unit of the system whose root is the working directory has these lines of its own. idler: no service
# that uses the data starts there any more, as reconcile fails. Nothing that needs it starts, and health and the screen's text
# don't begin. busy: in this system they do again
dropin() { d=etc/systemd/system/$1.d; shift; mkdir -p $d && printf '%s\n' "$@" > $d/50-gate.conf; }
idler() { dropin agentbox-reconcile.service '[Service]' ExecStartPre=/usr/bin/false && rm -f etc/systemd/system/timers.target.wants/agentbox-health.timer etc/systemd/system/multi-user.target.wants/agentbox-screen.service; }
busy() { rm -rf /etc/systemd/system/agentbox-reconcile.service.d && systemctl daemon-reload && systemctl enable agentbox-health.timer agentbox-screen.service; }
# three ways to spoil a new system, in its root: the release's program is junk, no name can be looked up, and rootd never runs for the
# 10 seconds that health asks for after a restart
no_program() { echo junk > $A/releases/$NEW/bin/agentbox; }
no_names() { mkdir -p etc/systemd/resolved.conf.d && printf '%s\n' '[Resolve]' DNS=192.0.2.1 'Domains=~.' > etc/systemd/resolved.conf.d/50-gate.conf; }
no_rootd() { dropin agentbox-rootd.service '[Service]' RuntimeMaxSec=8 KillSignal=SIGKILL; }
# by_hand: what the owner of a box types whose release has no agentbox update
by_hand() (
  set -e; cd $N; rm -rf agentbox-new
  sudo sh -c '. /etc/agentbox-firstboot.env && minisign -Vm new.tgz -P "$AGENTBOX_MINISIGN_PUBKEY"'
  mkdir agentbox-new && tar -xzf new.tgz -C agentbox-new
  echo yes | sudo agentbox-new/bin/linux-$(dpkg --print-architecture)/agentbox update new.tgz
)
# changes: the new release, on trial, changes the data, and health doesn't keep it. deadline: the 15 minutes that it has are over now
changes() { sql close "create table of_the_new_release(x)" "update box_update set x = 'new'" && echo new > $A/keys/new && within 180 sh -c 'journalctl -b -u agentbox-health.service -o cat | grep "trial .* not committed yet"' && ! unarmed; }
deadline() { pkill -x -P "$(systemctl show -P MainPID agentbox-boot-deadline.service)" sleep; }
# limits: what each subvolume of the data and each agent may hold. The limit of group 2/0 isn't here, as it follows the free space
limits() { btrfs --format=json qgroup show -r -e $A | python3 -I -c 'import json, sys
for q in json.load(sys.stdin)["qgroup-show"]:
  n = q["path"] or q["qgroupid"]
  if n.startswith(("@var_lib_agentbox", "1/")) and "/os/before/" not in n: print(n, q["max_referenced"], q["max_exclusive"])' | sort; }
# on_screen LINE...: each of these stands on the PC's screen. shown LINE...: and a login over SSH shows it too
on_screen() {
  tr -c ' -~' '?' < /dev/vcs1 | fold -w $(od -An -tu1 -j1 -N1 /dev/vcsa1) | sed 's/ *$//' | grep . > $N/screen; tail -n 12 $N/screen
  for l; do grep -qxF "$l" $N/screen || return; done
}
shown() { on_screen "$@" || return; for l; do /etc/update-motd.d/60-agentbox | grep -qxF "$l" || return; done; }
# alone: this system and its release are the only ones on the disk, and the data is that release's
alone() { gens; ls $A/releases; cat $A/os/data-release; only "$(gen)" && [ "$(ls $A/releases)" = $NEW ] && [ ! -e $A/os/before ] && data_of $NEW; }
# newest [old]: this system has the newer release's unit and its user, and not the older one's unit. With old: the other way round
newest() {
  has=new no=old; [ $# = 0 ] || has=old no=new
  systemctl is-active agentbox-gate-$has && ! systemctl cat agentbox-gate-$no && ! find /etc/systemd/system -name agentbox-gate-$no.service | grep . || return
  if [ $# = 0 ]; then journalctl -b -u agentbox-gate-new -o cat | grep '(agentbox-gate-new)'; else ! getent passwd agentbox-gate-new; fi
}
# audited REASON N: the audit log has N ALERTs of it
audited() { [ "$(cat $A/audit/*.jsonl | grep '"type":"ALERT"' | grep -c "\"reason\":\"$1\"")" = $2 ]; }
# files DIR: each file of the data below DIR, with its kind, mode, owner, time and content. The tasks' seccomp profile is the
# running release's, and rootd.db-shm is made anew. An empty log of SQLite's says nothing: each login makes one, as its banner
# reads rootd.db
files() {
  (cd "$1" && set -- state memory git keys control rootd.db && { [ ! -s rootd.db-wal ] || set -- "$@" rootd.db-wal; } && for p; do [ ! -e $p ] ||
    { find $p ! -name 'seccomp-task.json*' -printf '%p %y %m %U:%G %T@ %l\n'; find $p -type f ! -name 'seccomp-task.json*' -print0 | xargs -0r sha256sum; }; done | LC_ALL=C sort)
}
# parents DIR: the quota groups that hold the group of that subvolume
parents() { btrfs --format=json qgroup show -p $A | python3 -I -c 'import json, sys; print(*[p for q in json.load(sys.stdin)["qgroup-show"] if q["qgroupid"] == sys.argv[1] for p in q["parents"]])' "0/$(btrfs inspect-internal rootid "$1")"; }
counted() { set -- "$(cat /sys/fs/btrfs/*-*/qgroups/inconsistent)"; echo "inconsistent $1"; [ "$1" = 0 ]; }
NL='
'
# data_of RELEASE: the record says that the data is that one's alone. ontrial [GEN]: that it is the new release's, on trial in GEN, which
# is this very system where the gate plays both releases
data_of() { [ "$(cat $A/os/data-release)" = release=$1 ]; }
ontrial() { [ "$(cat $A/os/data-release)" = "release=$NEW${NL}from=$OLD${NL}gen=${1:-gen-1}" ]; }
# fill SIZE: as much in git/, a mode that the box itself never gives, and a row that only SQLite's log has. empty: all that goes again,
# and the data is this system's
fill() {
  g=$A/git/box-update.git; mkdir $g && head -c $1 /dev/urandom > $g/pack && ln -s pack $g/link && chown -Rh agentbox-git: $g && chmod 2750 $g && echo old > $A/control/box-update && chmod 0664 $A/control/box-update &&
    sql leave "pragma wal_autocheckpoint = 0" "create table box_update(x)" "insert into box_update values ('old')" && [ -s $A/rootd.db-wal ]
}
empty() { sql close "drop table if exists box_update" "drop table if exists of_the_new_release"; rm -rf $A/git/box-update.git $A/control/box-update $A/os/pending.json; data_is $NEW; root_is $NEW; }
# arm: what an update leaves for the trial, with this very system as the trial's
arm() { printf '{"gen":"gen-1","kernel":"%s","entry":"agentbox-gen-1-%s","plan":"gate","replaces":"gen-1","noReboot":true,"release":"%s"}\n' "$K" "$K" $NEW > $A/os/pending.json; }
# check: the shipped unit once more, and how long it took. Without that text it is as in a boot: after a failed check a good one
# starts the whole box. systemd starts a unit at most five times in 10 seconds, and on a fast machine this gate asks for more: so
# its count begins anew
check() {
  rm -f $ISSUE; systemctl reset-failed agentbox-release.service; systemctl restart agentbox-release.service; r=$?
  echo "ENV the check took $(( ($(systemctl show -P ExecMainExitTimestampMonotonic agentbox-release) - $(systemctl show -P ExecMainStartTimestampMonotonic agentbox-release)) / 1000 )) ms"
  journalctl -b -u agentbox-release.service -o cat | tail -n 20
  return $r
}
sql() { python3 -I -c 'import os, sqlite3, sys
c = sqlite3.connect("/var/lib/agentbox/rootd.db", isolation_level=None)
for s in sys.argv[2:]: print(*c.execute(s).fetchall(), flush=True)
c.close() if sys.argv[1] == "close" else os._exit(0)' "$@"; }
# The cuts. What they need to know lies on /bootpart, which is another file system: a sync of it leaves unwritten what the data's one
# hasn't written yet. play RELEASE: from now on the check runs in a system of that release. unplug N RELEASE: the power goes after
# the next check's Nth command, and then that release's system starts
P=/bootpart/agentbox
play() { echo $1 > $P/gate-root; }
unplug() { rm -f $P/gate-done; echo $2 > $P/gate-next; echo $1 > $P/gate-cut; sync -f $P; }
# cuttable: from the next boot on each start of the check counts its commands, and nothing uses the data. The committed system is
# another than this one then, as in a trial
cuttable() {
  mkdir -p $N/cut && cat > $N/start <<'CUT' && cat > $N/cut/btrfs <<'CUT' && chmod 0755 $N/start $N/cut/btrfs || return
#!/bin/sh
echo 0 > /run/gate-commands && cat /bootpart/agentbox/gate-root > /etc/agentbox-release
CUT
#!/bin/sh
# one of the programs that the check runs, under its name. After the one that gate-cut counts to there is no power any more
PATH=/usr/sbin:/usr/bin P=/bootpart/agentbox
"${0##*/}" "$@"; r=$?
n=$(($(cat /run/gate-commands) + 1)); echo $n > /run/gate-commands
if [ "$n" = "$(cat $P/gate-cut 2>/dev/null)" ]; then mv $P/gate-next $P/gate-root; mv $P/gate-cut $P/gate-done; sync -f $P; echo b > /proc/sysrq-trigger; sleep 60; fi
exit $r
CUT
  for c in cp mv rm mkdir sync install ln; do ln -sf btrfs $N/cut/$c; done
  (cd / && dropin agentbox-release.service '[Service]' "Environment=PATH=$N/cut:/usr/sbin:/usr/bin" "ExecStartPre=$N/start" && idler) && data_is $OLD && play $OLD && echo "agentbox-gen-9-$K" > $P/committed
}
# before: the data is the older release's, and an update is armed. trial: the new release has copied the data, and then changed it. Both
# leave all that on the disk: so what a cut can lose after them is the check's own work
before() { data_of $OLD || { play $OLD && check; } && arm && play $NEW && rm -f $N/after && sync; }
trial() {
  ontrial || { before && check; } || return
  ! files $A | cmp -s - $N/before || { sql close "create table of_the_new_release(x)" "update box_update set x = 'new'" && rm $A/git/box-update.git/pack && echo new > $A/git/box-update.git/new &&
    echo new > $A/keys/new && chmod 0600 $A/control/box-update && files $A > $N/after && sync; }
}
# stands N RELEASE: the power went after the Nth command, that release's system started, and the data is whole. The older release has its
# own, as it was. The new one goes on with the trial: the copies are as they were, and the data is its own or a copy's
stands() {
  [ "$(cat $P/gate-done)" = $1 ] && rm $P/gate-done || { echo "the power did not go after command $1"; return 1; }
  cat /etc/agentbox-release $A/os/data-release; [ "$(cat /etc/agentbox-release)" = $2 ] && [ "$(systemctl show -P Result agentbox-release)" = success ] && idle && counted && [ "$(parents $A/git)" = 2/0 ] && files $A > $N/now || return
  if [ $2 = $OLD ]; then data_of $OLD && [ ! -e $A/os/before ] && diff $N/before $N/now
  else ontrial && files $A/os/before | diff $N/before - && { cmp -s $N/now $N/before || diff $N/after $N/now; }; fi
}
# held STEP: the commit of the new release waits before that step, now or soon. once ENTRY: GRUB starts that entry next, and only once, as
# if somebody had picked it in the menu. off: the power goes
held() { within 300 sh -c "journalctl -b -u 'osbuild-apply@*' -o cat | grep 'osbuild apply holds before $1 ('"; }
once() { (cd /boot/grub && cp grubenv grubenv.new && grub-editenv grubenv.new set next_entry=$1 && sync grubenv.new && mv grubenv.new grubenv && sync .); }
off() { echo b > /proc/sysrq-trigger; }
LIB
. $N/lib.sh
$B agent list | grep -q box-update || $B agent add --name box-update
EOF
}

# rounds WHEN: an update's trial, which fails, and the way back
rounds() {
  vcheck "a trial's first start, $1: the data is copied before it is the new release's. Each copy has every file as it was, and can't be written" <<'EOF'
files $A > $N/before && sync && root_is $NEW && arm && check && ontrial && files $A/os/before | diff $N/before - && files $A | diff $N/before - && [ ! -e $ISSUE ] && [ "$(readlink $A/current)" = releases/$NEW ] &&
for s in state memory git; do [ "$(btrfs property get -ts $A/os/before/$s ro)" = ro=true ] || exit 1; done
EOF
  vcheck "  ... the copy of git/ is in quota group 2/0 as git/ is, and no quota count is lost" <<'EOF'
echo "$(parents $A/git), $(parents $A/os/before/git)"; [ "$(parents $A/git)" = 2/0 ] && [ "$(parents $A/os/before/git)" = 2/0 ] && counted
EOF
  vcheck "  ... the new release changes the databases, the repos, a key's folder and a mode" <<'EOF'
past 1; trap 'past 0' EXIT
sql close "create table of_the_new_release(x)" "update box_update set x = 'new'" && [ ! -e $A/rootd.db-wal ] && rm $A/git/box-update.git/pack && echo new > $A/git/box-update.git/new &&
  echo new > $A/keys/new && chmod 0600 $A/control/box-update && files $A > $N/after && ! cmp -s $N/before $N/after
EOF
  # as if the trial had been in gen-9, and the system that was kept starts again
  vcheck "the way back, $1: each file is as it was before the trial, and the copies are gone" <<'EOF'
root_is $OLD && sed -i 's/^gen=.*/gen=gen-9/' $A/os/data-release && check && data_of $OLD && files $A | diff $N/before - &&
  [ ! -e $A/os/before ] && [ "$(readlink $A/current)" = releases/$OLD ] && grep -qxF "The update to agentbox $NEW failed." $ISSUE
EOF
  vcheck "  ... git/ is in quota group 2/0, no quota count is lost, and SQLite finds the row that only its log had" <<'EOF'
parents $A/git; x=$(sql leave "pragma integrity_check" "select x from box_update"); echo "$x"; [ "$(parents $A/git)" = 2/0 ] && counted && [ "$x" = "('ok',)
('old',)" ]
EOF
}

# failing WAY BREAK: an update to $NEWER fails in that way, as BREAK, a function of the box half, spoils its new system. stdin: how that
# shows there. The older system starts nothing in its first boot after it, so that the data can be looked at
failing() {
  does=$(cat); way=$((way + 1))
  boots "holding; breaks '$2 && cd / && idler' > \$N/breaks.out 2>&1 &
\$B update \$N/new.tgz --yes > \$N/update.out 2>&1"
  { cat <<'EOF'; printf '%s\n' "$does"; } | vcheck "an update where $1: the new system starts, and has copied the data before that"
cat $N/breaks.out; tail -n 20 $N/update.out; m=$(gen); [ $m != gen-1 ] && ontrial $m && files $A/os/before > $N/before && [ -s $N/before ] || exit 1
EOF
  boots deadline
  vcheck "  ... the boot deadline brings the older release back, and each file of the data is as it was before the trial" <<'EOF'
cat $A/os/data-release; [ "$(gen)" = gen-1 ] && idle && data_of $OLD && files $A | diff $N/before - && [ ! -e $A/os/before ]
EOF
  vcheck "  ... the PC's screen and a login over SSH say so" <<'EOF'
shown "The update to agentbox $NEW failed." "agentbox $OLD runs again, with its data."
EOF
  again busy
  { echo "way=$way"; cat <<'EOF'; } | vcheck "  ... all of it runs again, with the same limits. The failed system goes, and status and the audit log name the update"
runs $OLD && [ "$(sql leave "select x from box_update")" = "('old',)" ] && limits | diff $N/limits - && within 300 unarmed && within 300 only gen-1 && $B status | grep "the update to agentbox $NEW failed at .*, and the release from before runs again, with its data" && within 60 audited update_failed $way
EOF
}

# powercuts NAME STATE COUNT: the check starts from STATE, and the power goes after its first command, in a further round after its
# second, and so on up to COUNT. Each cut comes twice: once the older release's system starts after it, and once the new one's
powercuts() {
  n=1
  while [ $n -le $3 ]; do
    for next in 0.0.0-gate 0.0.1-gate; do
      boots "$2 && unplug $n $next && check; systemctl reboot"
      echo "== $1: command $n of $3, then $next" >>"$LOG"; r=0
      { echo ". $N/lib.sh"; echo "stands $n $next"; } | root >"$VM/guest.out" 2>&1 || r=$?
      cat "$VM/guest.out" >>"$LOG"
      [ $r = 0 ] || { log "FAIL $1 (not in $next after command $n)"; return 0; }
    done
    n=$((n + 1))
  done
  log "PASS $1"
}

# keeps STEP WHEN: the power goes before that step of the commit, which WHEN says in words. If the step doesn't come, the check
# fails, or, where the older system is gone already, nothing restarts the box and wait_boot ends the gate
keeps() {
  name="the power goes $2: the new release"
  case $1 in previous|older-generations) # the older system is still there
    boots "held $1 && once agentbox-gen-1-\$K && off; systemctl reboot"
    vcheck "the power goes $2, and somebody picks the older system in GRUB's menu: no service that opens the data runs, and the screen says why" <<'EOF'
[ "$(gen)" = gen-1 ] && idle && never && shown 'agentbox did not start.' "The data is agentbox $NEW's, and this system is for $OLD." 'This PC restarts by itself within 15 minutes, into the system that it kept.'
EOF
    boots deadline; name="  ... the boot deadline ends that, and the new release" ;;
  *) boots "held $1 && off" ;;
  esac
  { echo "step=$1"; cat <<'EOF'; } | vcheck "$name runs, with its data, and the same step comes again"
[ "$(gen)" = "$(cat $N/m)" ] && runs $NEW && [ "$(sql leave "select x from box_update")" = "('new',)" ] && held $step && rm $N/hold/$step && sync # or the next cut brings that file back
EOF
}

for s; do case $s in
install)
  hack/gate.sh none "$BOOT" >>"$LOG" 2>&1 || die "hack/gate.sh none failed; see $VM/gate-$G.txt"
  log "PASS install: hack/gate.sh none (install, release pipeline, firstboot, no failed units)" ;;
refuse)
  setup 0.0.0-gate 0.0.1-gate
  again 'data_is $OLD'
  vcheck "the data is another release's: the check fails, and says whose it is" <<'EOF'
[ "$(systemctl show -P Result agentbox-release)" = exit-code ] && journalctl -b -u agentbox-release.service -o cat | grep -xF "agentbox-release: The data is agentbox $OLD's, and this system is for $NEW."
EOF
  vcheck "  ... SSH answers, the firewall is up, and no service that opens agentbox's data runs" <<'EOF'
systemctl is-active agentbox-firewall.service && nft list chain inet agentbox input | grep -q 'policy drop' && idle && never
EOF
  vcheck "  ... the PC's screen and a login over SSH say why, and what to do" <<'EOF'
cat $ISSUE; shown 'agentbox did not start.' "The data is agentbox $OLD's, and this system is for $NEW." '  sudo journalctl -b -u agentbox-release'
EOF
  vcheck "  ... a start of reconcile, of rootd or of the agent's user waits for another check, which fails too" <<'EOF'
a=$(refused); for u in agentbox-reconcile agentbox-rootd user@70001; do ! systemctl start $u.service || exit 1; done
b=$(refused); echo "$a checks, then $b"; [ "$b" -ge $((a + 3)) ] && idle && never
EOF
  vcheck "  ... two minutes later health has asked for the check again, and still nothing runs" <<'EOF'
a=$(refused); sleep 125; b=$(refused); echo "$a checks, then $b"; [ "$b" -ge $((a + 2)) ] && idle && never && files $A > $N/first
EOF
  again :
  vcheck "  ... a second such boot changes no file of the data" <<'EOF'
idle && never && files $A | diff $N/first -
EOF
  vcheck "once the record is right, the next run of health brings the whole box up, with no restart" <<'EOF'
data_is $NEW && systemctl start --no-block agentbox-health.service
for i in $(seq 60); do sleep 2; ! { well && [ -s /run/issue.d/agentbox.issue ]; } > $N/well 2>&1 || exit 0; done; cat $N/well; services; exit 1
EOF
  ;;
data)
  setup 0.0.0-gate 0.0.1-gate
  again 'data_is $OLD; systemctl disable agentbox-health.timer' # health would judge the box by the release that the gate plays
  vcheck "a box where nothing uses agentbox's data: 100 MB in git/, and a row that only SQLite's log has" <<'EOF'
idle && fill 100M
EOF
  rounds "on a box with room"
  vcheck "git/'s quota group is over its limit: root can't add a file to git/" <<'EOF'
btrfs qgroup limit 1M 2/0 $A && ! e=$(touch $A/git/box-update.git/more 2>&1); echo "$e" | grep 'quota exceeded'
EOF
  rounds "with git/'s quota group over its limit"
  again 'btrfs qgroup limit none 2/0 $A; empty; systemctl enable agentbox-health.timer'
  vcheck "with the right record all runs again" <<'EOF'
well
EOF
  ;;
update)
  setup 0.0.1-gate $NEWER
  give $NEWER
  vcheck "a box of release 0.0.1-gate, with a unit that $NEWER doesn't have, and a database with a row of its own" <<'EOF'
u=agentbox-gate-old.service; printf '%s\n' '[Service]' Type=oneshot RemainAfterExit=yes ExecStart=/usr/bin/true '[Install]' WantedBy=multi-user.target | tee $A/releases/$OLD/systemd/$u > /etc/systemd/system/$u &&
  systemctl daemon-reload && systemctl enable --now $u && well && [ "$($B version)" = $OLD ] && sql close "create table box_update(x)" "insert into box_update values ('old')"
EOF
  vcheck "agentbox update refuses a file that the signature isn't for. It says what comes, and a no at its question changes nothing" <<'EOF'
cp $N/new.tgz $N/bad.tgz && echo >> $N/bad.tgz && cp $N/new.tgz.minisig $N/bad.tgz.minisig || exit 1
! o=$($B update $N/bad.tgz --yes 2>&1) || exit 1
echo "$o" | grep 'no good signature' || exit 1
! o=$(echo no | $B update $N/new.tgz 2>&1) || exit 1
echo "$o"; echo "$o" | grep -q "from $OLD to $NEW" && echo "$o" | grep -q 'that was not yes, so nothing has changed' && ! ls -d /run/agentbox-update-* && only gen-1 && unarmed
EOF
  # the new release's system can't start agentbox-keys. The update waits before its arm until the gate has seen to that
  boots 'holding; breaks "ln -sf /dev/null etc/systemd/system/agentbox-keys.service" > $N/breaks.out 2>&1 &
$B update $N/new.tgz --yes > $N/update.out 2>&1'
  vcheck "an update: the command builds the new system and shows how, then the box restarts by itself" <<'EOF'
cat $N/breaks.out $N/update.out; gen > $N/m; gens; journalctl -b -1 -u update-agentbox.service -o cat | tail -n 40
[ "$(gen)" != gen-1 ] && grep -q '^Step 3 of 3: ' $N/update.out && grep -q "^os: clone gen-1 -> $(gen)\$" $N/update.out && grep -q "^agentbox: the system of agentbox $NEW is ready, and the box restarts now" $N/update.out && ! grep 'it stopped' $N/update.out
EOF
  vcheck "  ... the first boot runs the new release on the older one's data, which it has copied" <<'EOF'
m=$(cat $N/m); cat $A/os/data-release; readlink $A/current; [ "$(gen)" = $m ] && ontrial $m && [ "$(readlink $A/current)" = releases/$NEW ] && [ "$($B version)" = $NEW ] && [ "$(systemctl is-active agentbox-rootd agentboxd | sort -u)" = active ] && [ "$(sql leave "select x from box_update")" = "('old',)" ] &&
for s in state memory git; do [ "$(btrfs property get -ts $A/os/before/$s ro)" = ro=true ] || exit 1; done
EOF
  vcheck "  ... with the unit and the user that only it has, and without the unit that only the older release has" <<'EOF'
newest && ! newest old
EOF
  vcheck "  ... rootd takes nothing new, and says why and for how long" <<'EOF'
refuses() { o=$("$@" 2>&1 < /dev/null); r=$?; echo "$r $o"; [ $r = 1 ] && case $o in *"agentbox $NEW is on trial after the update, and takes nothing new until it is kept: try again in two minutes"*) ;; *) return 1 ;; esac; }
refuses $B agent add --name late && refuses $B agent remove --name box-update && refuses $B policy set --file /dev/null && refuses sh -c "echo hello | $B task new --agent box-update" && refuses $B os apply --install hello --no-reboot
EOF
  vcheck "  ... status, the login banner and the lists answer, and the nightly run does nothing and ends well" <<'EOF'
for o in "$($B status)" "$(/etc/update-motd.d/60-agentbox)"; do echo "$o" | grep "agentbox $NEW is on trial after the update, and takes nothing new until it is kept" || exit 1; done
$B agent list | grep box-update && $B task list && systemctl start agentbox-maint.service && journalctl -b -u agentbox-maint.service -o cat | grep '"lists":"none".*"os":"busy"'
EOF
  vcheck "  ... the new release changes the data, and health doesn't keep it" <<'EOF'
changes
EOF
  boots deadline
  vcheck "the boot deadline brings the older release back, with its unit, and its data from before the update" <<'EOF'
cat $A/os/data-release; x=$(sql leave "pragma integrity_check" "select x from box_update" "select count(*) from sqlite_master where name = 'of_the_new_release'"); echo "$x"
[ "$(gen)" = gen-1 ] && runs $OLD && newest old && data_of $OLD && [ "$x" = "('ok',)
('old',)
(0,)" ] && [ ! -e $A/keys/new ] && [ ! -e $A/os/before ]
EOF
  vcheck "  ... the PC's screen says so, the failed system goes, and rootd takes new things" <<'EOF'
within 60 shown "The update to agentbox $NEW failed." "agentbox $OLD runs again, with its data." && within 300 unarmed && within 300 only gen-1 && within 300 $B agent add --name later
EOF
  vcheck "  ... agentbox status and the audit log name the update that failed" <<'EOF'
$B status | grep "the update to agentbox $NEW failed at .*, and the release from before runs again, with its data" && within 60 audited update_failed 1
EOF
  # somebody has made a subvolume in the older system. The connection of whoever runs the command drops once the unit works
  boots 'btrfs subvolume create /root/mine && echo mine > /root/mine/file && echo yes > $N/yes
$B update $N/new.tgz < $N/yes > $N/update.out 2>&1 &
p=$!; within 600 systemctl is-active -q update-agentbox.service && kill -HUP $p'
  vcheck "a second update goes on without the command that began it: health finds the new release well, and it is kept" <<'EOF'
cat $N/update.out; m=$(gen | tee $N/m); gens; within 300 unarmed; journalctl -b -u "osbuild-apply@$m.service" -o cat | tail -n 30
grep -q '^Type yes to update: ' $N/update.out && ! grep 'the box restarts now' $N/update.out && unarmed && [ "$m" != gen-1 ] && [ "$(cat /bootpart/agentbox/committed)" = "agentbox-$m-$K" ] && newest && within 60 audited update_kept 1
EOF
  vcheck "  ... the older system can't start any more: GRUB doesn't list it. btrfs can't delete it with that subvolume in it, and the box says so" <<'EOF'
m=$(cat $N/m); [ "$(grep -o 'agentbox-gen-[0-9]*' /boot/grub/grub.cfg | sort -u)" = "agentbox-$m" ] && [ "$(ls /bootpart/agentbox/gens)" = "$m" ] && btrfs subvolume list / | grep -q 'path @gen-1$' &&
journalctl -b -u "osbuild-apply@$m.service" -o cat | grep "ALERT: gen-1 can't start any more, but it could not be deleted" && [ -e /run/agentbox-alerts/left-gen-1 ]
EOF
  vcheck "  ... its owner deletes both by hand" <<'EOF'
t=/run/box-update; mkdir -p $t && mount -o subvolid=5 "$(findmnt -n -v -o SOURCE /)" $t && [ "$(cat $t/@gen-1/root/mine/file)" = mine ] && btrfs subvolume delete $t/@gen-1/root/mine && btrfs subvolume delete $t/@gen-1 && umount $t
EOF
  vcheck "  ... nothing of the older release is left but the data: no system, no program, no copy" <<'EOF'
[ "$(gen)" = "$(cat $N/m)" ] && alone && [ "$(sql leave "select x from box_update")" = "('old',)" ]
EOF
  vcheck "  ... rootd takes new things again, and status names no failed update" <<'EOF'
within 300 $B agent add --name last && $B agent list | grep last && ! $B status | grep 'failed at'
EOF
  again :
  vcheck "the next boot is as any other" <<'EOF'
well && newest && [ "$(gen)" = "$(cat $N/m)" ] && within 300 counted
EOF
  ;;
fails)
  setup 0.0.1-gate $NEWER
  give $NEWER
  vcheck "a box of release 0.0.1-gate, with a database with a row of its own, and its quota limits" <<'EOF'
well && sql close "create table box_update(x)" "insert into box_update values ('old')" && limits | tee $N/limits && grep -q '^@var_lib_agentbox/git ' $N/limits
EOF
  way=0
  failing "the new release's program doesn't start" no_program <<'EOF'
[ "$(systemctl show -P ExecMainStatus agentbox-firewall)" = 203 ] && ! pgrep -x agentbox && files $A | diff $N/before -
EOF
  echo ". $N/lib.sh; rm -r \$A/releases/\$NEW" | root >>"$LOG" 2>&1 || die "the broken release stays (see $LOG)" # or the next update refuses it as another one
  failing "the new system can look up no name" no_names <<'EOF'
changes && journalctl -b -u agentbox-health.service -o cat | grep 'network: the base had a DNS answer, and this trial has none'
EOF
  failing "rootd is killed 8 seconds after each start" no_rootd <<'EOF'
changes && journalctl -b -u agentbox-health.service -o cat | grep 'agentbox-rootd.service does not stay up: systemd restarted it'
EOF
  echo ". $N/lib.sh; sql close 'drop table box_update'" | root >>"$LOG" 2>&1 || die "the table of this stage stays (see $LOG)" ;;
cuts)
  setup 0.0.0-gate 0.0.1-gate
  again cuttable
  vcheck "a box where nothing uses agentbox's data: the check copies it, and then brings it back, with no cut" <<'EOF'
idle && fill 1M && files $A > $N/before && before && check && a=$(cat /run/gate-commands) && trial && play $OLD && check && b=$(cat /run/gate-commands) && data_of $OLD && files $A | diff $N/before - &&
  echo "$a $b" > $N/commands && echo "ENV the check runs $a commands to copy the data, and $b to bring it back" && [ $a -ge 12 ] && [ $b -ge 20 ]
EOF
  c=$(echo "cat $N/commands" | root 2>>"$LOG") && [ "${c#* }" -ge 20 ] || die "the commands of the check were not counted"
  powercuts "the power goes after each command of an update's first start: then either system has its data, whole" before ${c% *}
  powercuts "the power goes after each command of the way back: then either system has its data, whole" 'trial && play $OLD' ${c#* }
  again 'data_of $OLD || { play $OLD && check; }
empty; rm -rf /etc/systemd/system/agentbox-release.service.d $P/gate-*; echo "agentbox-gen-1-$K" > $P/committed; busy'
  vcheck "with the right record all runs again" <<'EOF'
well
EOF
  ;;
kept)
  setup 0.0.1-gate $NEWER
  give $NEWER
  boots 'mkdir -p $N/hold && (cd $N/hold && touch previous older-generations data-release older-releases) && (cd / && dropin osbuild-apply@.service "[Service]" Environment=AGENTBOX_TEST_OS_HOLD=$N/hold) && systemctl daemon-reload &&
sql close "create table box_update(x)" && $B update $N/new.tgz --yes > $N/update.out 2>&1'
  vcheck "an update to $NEWER, which runs on trial and writes a row of its own" <<'EOF'
tail -n 20 $N/update.out; gen > $N/m; [ "$(gen)" != gen-1 ] && ontrial "$(gen)" && newest && sql close "insert into box_update values ('new')"
EOF
  keeps previous "when GRUB already starts the new system by default"
  keeps older-generations "before the older system goes"
  keeps data-release "before the record says that there is no way back"
  keeps older-releases "before the older release's programs and the copies go"
  vcheck "then the new release is kept, and nothing of the older one is left" <<'EOF'
within 300 unarmed; journalctl -b -u 'osbuild-apply@*' -o cat | tail -n 30; unarmed && alone && within 60 audited update_kept 1
EOF
  give 0.0.3-gate
  setup $NEWER 0.0.3-gate
  boots '$B update $N/new.tgz --yes > $N/update.out 2>&1'
  vcheck "an update from there to 0.0.3-gate is kept too" <<'EOF'
tail -n 20 $N/update.out; within 300 unarmed; unarmed && alone && newest && [ "$(sql leave "select x from box_update")" = "('new',)" ] && within 60 audited update_kept 2
EOF
  again :
  vcheck "the next boot is as any other" <<'EOF'
well && ! $B status | grep 'failed at' && within 300 counted
EOF
  ;;
from)
  t=$(mktemp -d "${TMPDIR:-/tmp}/agentbox-from.XXXXXX") # its gate works in this checkout's .vm
  { git clone -q --depth 1 --branch "$FROM" https://github.com/dbabi/agentbox "$t/tree" && ln -s "$VM" "$t/tree/.vm" && (cd "$t/tree" && hack/gate.sh none "$BOOT"); } >>"$LOG" 2>&1 ||
    die "hack/gate.sh none of $FROM failed; see $VM/gate-$G.txt"
  rm -rf "$t"
  log "PASS from: hack/gate.sh none of $FROM (install, release pipeline, firstboot, no failed units)"
  setup 0.0.1-gate $NEWER
  give $NEWER
  vcheck "a box of $FROM: its boot has no release check yet. A database has a row of its own" <<'EOF'
[ ! -e /etc/agentbox-release ] && [ ! -e $A/os/data-release ] && ! systemctl cat agentbox-release.service && sql close "create table box_update(x)" "insert into box_update values ('old')"
EOF
  boots 'holding; breaks "ln -sf /dev/null etc/systemd/system/agentbox-keys.service" > $N/breaks.out 2>&1 &
by_hand > $N/update.out 2>&1'
  vcheck "an update that the newer release's own program makes: the first boot runs that release, on a copy of $FROM's data" <<'EOF'
cat $N/breaks.out $N/update.out; m=$(gen); [ $m != gen-1 ] && ontrial $m && [ "$(readlink $A/current)" = releases/$NEW ] && newest && [ "$(sql leave "select x from box_update")" = "('old',)" ]
EOF
  vcheck "  ... the new release changes the data, and health doesn't keep it" <<'EOF'
changes
EOF
  boots deadline
  vcheck "the boot deadline brings $FROM back, with its data from before the update, and the PC's screen says so" <<'EOF'
cat $A/os/data-release; x=$(sql leave "select x from box_update" "select count(*) from sqlite_master where name = 'of_the_new_release'"); echo "$x"
[ "$(gen)" = gen-1 ] && runs $OLD && data_of $OLD && [ "$x" = "('old',)
(0,)" ] && [ ! -e $A/keys/new ] && [ ! -e $A/os/before ] && within 60 on_screen "The update to agentbox $NEW failed." "agentbox $OLD runs again, with its data." && within 300 unarmed
EOF
  boots 'by_hand > $N/update.out 2>&1'
  vcheck "a second update by hand: health finds the new release well, and it is kept. Nothing of $FROM is left but the data" <<'EOF'
cat $N/update.out; gen > $N/m; within 300 unarmed; journalctl -b -u "osbuild-apply@$(gen).service" -o cat | tail -n 30
unarmed && alone && newest && [ "$(sql leave "select x from box_update")" = "('old',)" ] && within 60 audited update_kept 1
EOF
  again :
  vcheck "the next boot is as any other" <<'EOF'
well && newest && [ "$(gen)" = "$(cat $N/m)" ] && within 300 counted
EOF
  ;;
*) die "unknown stage $s" ;;
esac; done
if grep -q -e ' FAIL ' -e ' ABORT ' "$OUT"; then log "box update gate: FAILED"; exit 1; fi
log "box update gate: passed"
