#!/bin/sh
# Box update gate (#1167; ARCHITECTURE.md §3.2, Whose data it is) on the local QEMU VM, none mode: agentbox update, and what each
# boot does for it, which finds out whose data is on the disk.
#   hack/box-update-gate.sh [uefi|bios] [install|refuse|data|update|fails|cuts ...]   default: install refuse data update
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
#          looked up in the new system, and rootd is killed 15 seconds after each start. Each time the older release is back by
#          itself, and the PC's screen says so. Before any service of it starts, each file of the data is as it was, and then
#          all runs again with the same limits. The second and the third show first that the new release had changed the data.
# cuts     the power goes, each time in a boot where nothing uses the data: after every single command of the check in a trial's
#          first start, and after every one on the way back. After each of these cuts either system starts once. The older one
#          has its data then, and the new one goes on with the trial. After that comes an update to 0.0.2-gate. The power goes
#          before each step of what keeps the new release, and it is kept all the same. The older system, started by hand in
#          between, lets nothing of its release run. Last, an update from there to 0.0.3-gate. So this stage goes last too.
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
NEWER=0.0.2-gate
NL='
'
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

# newer [RELEASE]: that one, or $NEWER, signed with the test key of the box's installation, on the box as new.tgz. It is this commit
# with one unit and one user more
newer() {
  v=${1:-$NEWER}; [ ! -s "$VM/release/agentbox-$v.tgz.minisig" ] || { give "$v"; return; }
  d=$(mktemp -d "$VM/newer.XXXXXX")
  { git archive HEAD | tar -x -C "$d" && printf '%s\n' '[Unit]' 'Description=what only the newer release has' '[Service]' Type=oneshot RemainAfterExit=yes \
    User=agentbox-gate-new ExecStart=/usr/bin/id '[Install]' WantedBy=multi-user.target > "$d/systemd/agentbox-gate-new.service" && echo 'u agentbox-gate-new - "box update gate"' >> "$d/sysusers.d/agentbox.conf" &&
    (cd "$d" && git init -q && git add -A -f && git -c user.name=gate -c user.email=gate@example.com commit -q -m gate && make -s release VERSION="$v" MINISIGN_KEY="$VM/keys/minisign.key" DIST="$VM/release"); } >>"$LOG" 2>&1 ||
    die "release $v was not built (see $LOG)"
  rm -rf "$d"
  give "$v"
}
give() {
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
# holding: the next update waits before its arm. breaks CMD: CMD runs in the root of its new system, and then it goes on
holding() { d=/run/systemd/system/update-agentbox.service.d; mkdir -p $d $N/hold && : > $N/hold/arm && printf "[Service]\nEnvironment=AGENTBOX_TEST_OS_HOLD=$N/hold\n" > $d/50-gate.conf && systemctl daemon-reload; }
breaks() {
  within 900 sh -c 'journalctl -b -u update-agentbox.service -o cat | grep "holds before arm"' && m=$(ls /bootpart/agentbox/gens | sort -V | tail -n 1) && t=/run/box-update && mkdir -p $t &&
    mount -o subvolid=5 "$(findmnt -n -v -o SOURCE /)" $t && (set -x; cd "$t/@$m" && eval "$1") && umount $t && rm $N/hold/arm
}
# dropin UNIT LINE...: that unit of the system whose root is the working directory has these lines of its own. idler: no service
# that uses the data starts there any more, as reconcile fails. Nothing that needs it starts, and health and the screen's text
# don't begin. busy: in this system they do again
dropin() { d=etc/systemd/system/$1.d; shift; mkdir -p $d && printf '%s\n' "$@" > $d/50-gate.conf; }
idler() { dropin agentbox-reconcile.service '[Service]' ExecStartPre=/usr/bin/false && rm -f etc/systemd/system/timers.target.wants/agentbox-health.timer etc/systemd/system/multi-user.target.wants/agentbox-screen.service; }
busy() { rm -rf /etc/systemd/system/agentbox-reconcile.service.d && systemctl daemon-reload && systemctl enable agentbox-health.timer agentbox-screen.service; }
# limits: each subvolume of the data, and what its quota group may hold
limits() { btrfs --format=json qgroup show -r -e $A | python3 -I -c 'import json, sys; print(*sorted("%s %s %s" % (q.get("path"), q["max_referenced"], q["max_exclusive"]) for q in json.load(sys.stdin)["qgroup-show"] if q.get("path") and "@gen-" not in q["path"] and "/os/before/" not in q["path"]), sep="\n")'; }
# newest [old]: this system has the newer release's unit and its user, and not the older one's unit. With old: the other way round
newest() {
  has=new no=old; [ $# = 0 ] || has=old no=new
  systemctl is-active agentbox-gate-$has && ! systemctl cat agentbox-gate-$no && ! ls /etc/systemd/system/agentbox-gate-$no.service /etc/systemd/system/*/agentbox-gate-$no.service || return
  if [ $# = 0 ]; then journalctl -b -u agentbox-gate-new -o cat | grep '(agentbox-gate-new)'; else ! getent passwd agentbox-gate-new; fi
}
# audited REASON: the audit log has one ALERT of it
audited() { [ "$(cat $A/audit/*.jsonl | grep '"type":"ALERT"' | grep -c "\"reason\":\"$1\"")" = 1 ]; }
# files DIR: each file of the data below DIR, with its kind, mode, owner, time and content. The tasks' seccomp profile is the
# running release's, and rootd.db-shm is made anew
files() {
  (cd "$1" && for p in state memory git keys control rootd.db rootd.db-wal; do [ ! -e $p ] ||
    { find $p ! -name 'seccomp-task.json*' -printf '%p %y %m %U:%G %T@ %l\n'; find $p -type f ! -name 'seccomp-task.json*' -print0 | xargs -0r sha256sum; }; done | LC_ALL=C sort)
}
# parents DIR: the quota groups that hold the group of that subvolume
parents() { btrfs --format=json qgroup show -p $A | python3 -I -c 'import json, sys; print(*[p for q in json.load(sys.stdin)["qgroup-show"] if q["qgroupid"] == sys.argv[1] for p in q["parents"]])' "0/$(btrfs inspect-internal rootid "$1")"; }
counted() { set -- "$(cat /sys/fs/btrfs/*-*/qgroups/inconsistent)"; echo "inconsistent $1"; [ "$1" = 0 ]; }
# arm: what an update leaves for the trial, with this very system as the trial's
arm() { printf '{"gen":"gen-1","kernel":"%s","entry":"agentbox-gen-1-%s","plan":"gate","replaces":"gen-1","noReboot":true,"release":"%s"}\n' "$K" "$K" $NEW > $A/os/pending.json; }
# check: the shipped unit once more, and how long it took. Without that text it is as in a boot: after a failed check a good one
# starts the whole box
check() {
  rm -f $ISSUE; systemctl restart agentbox-release.service; r=$?
  echo "ENV the check took $(( ($(systemctl show -P ExecMainExitTimestampMonotonic agentbox-release) - $(systemctl show -P ExecMainStartTimestampMonotonic agentbox-release)) / 1000 )) ms"
  journalctl -b -u agentbox-release.service -o cat | tail -n 20
  return $r
}
sql() { python3 -I -c 'import os, sqlite3, sys
c = sqlite3.connect("/var/lib/agentbox/rootd.db", isolation_level=None)
for s in sys.argv[2:]: print(*c.execute(s).fetchall(), flush=True)
c.close() if sys.argv[1] == "close" else os._exit(0)' "$@"; }
# The cuts. What they need to know lies on /bootpart, which is another file system: a sync of it leaves what the data's one
# hasn't written yet unwritten. play RELEASE: from now on the check runs in a system of that release. cut N RELEASE: the power goes
# after the next check's Nth command, and then that release's system starts
P=/bootpart/agentbox
play() { echo "$1" > $P/gate-root; }
cut() { echo "$1" > $P/gate-cut; echo "$2" > $P/gate-next; sync -f $P; }
# cuttable: each start of the check counts its commands. The committed system is another than this one, as in a trial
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
if [ -e $P/gate-cut ] && [ "$n" = "$(cat $P/gate-cut)" ]; then mv $P/gate-next $P/gate-root; rm $P/gate-cut; sync -f $P; echo b > /proc/sysrq-trigger; sleep 60; fi
exit $r
CUT
  for c in cp mv rm mkdir sync install ln; do ln -sf btrfs $N/cut/$c; done
  (cd / && dropin agentbox-release.service '[Service]' "Environment=PATH=$N/cut:/usr/sbin:/usr/bin" "ExecStartPre=$N/start" && idler) && play $OLD && echo "agentbox-gen-9-$K" > $P/committed
}
# ontrial: what the record says of the trial that this system plays
ontrial() { [ "$(cat $A/os/data-release)" = "release=$NEW${NL}from=$OLD${NL}gen=gen-1" ]; }
NL='
'
# before: the data is the older release's, and its update is armed. trial: the new release has copied it, and changed it
before() { { [ "$(cat $A/os/data-release)" = release=$OLD ] || { play $OLD && check; }; } && arm && play $NEW; }
trial() {
  ontrial || { before && check; } || return
  files $A | cmp - $N/before || return 0 # it has done that before
  past 1; sql close "create table of_the_new_release(x)" "update box_update set x = 'new'" && rm $A/git/box-update.git/pack && echo new > $A/git/box-update.git/new && echo new > $A/keys/new && chmod 0600 $A/control/box-update
  r=$?; past 0; files $A > $N/after && return $r
}
# stands RELEASE: after a cut and a start of that release's system the data is whole. The older release has its own, as it was. The new
# one goes on with the trial: its own data or the older one's, and the copies as they were
stands() {
  [ ! -e $P/gate-cut ] || { echo 'the power did not go'; return 1; }
  [ "$(cat /etc/agentbox-release)" = "$1" ] && [ "$(systemctl show -P Result agentbox-release)" = success ] && idle && counted && [ "$(parents $A/git)" = 2/0 ] && files $A > $N/now || return
  if [ "$1" = $OLD ]; then [ "$(cat $A/os/data-release)" = release=$OLD ] && [ ! -e $A/os/before ] && diff $N/before $N/now
  else ontrial && files $A/os/before | diff $N/before - && { cmp -s $N/now $N/before || diff $N/after $N/now; }; fi
}
LIB
. $N/lib.sh
$B agent list | grep -q box-update || $B agent add --name box-update
EOF
}

# rounds WHEN: an update's trial, which fails, and the way back
rounds() {
  vcheck "a trial's first start, $1: the data is copied before it is the new release's. Each copy has every file as it was, and can't be written" <<'EOF'
files $A > $N/before && sync && root_is $NEW && arm && check && [ "$(cat $A/os/data-release)" = "release=$NEW
from=$OLD
gen=gen-1" ] && files $A/os/before | diff $N/before - && files $A | diff $N/before - && [ ! -e $ISSUE ] && [ "$(readlink $A/current)" = releases/$NEW ] &&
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
root_is $OLD && sed -i 's/^gen=.*/gen=gen-9/' $A/os/data-release && check && [ "$(cat $A/os/data-release)" = release=$OLD ] && files $A | diff $N/before - &&
  [ ! -e $A/os/before ] && [ "$(readlink $A/current)" = releases/$OLD ] && grep -qxF "The update to agentbox $NEW failed." $ISSUE
EOF
  vcheck "  ... git/ is in quota group 2/0, no quota count is lost, and SQLite finds the row that only its log had" <<'EOF'
parents $A/git; x=$(sql leave "pragma integrity_check" "select x from box_update"); echo "$x"; [ "$(parents $A/git)" = 2/0 ] && counted && [ "$x" = "('ok',)
('old',)" ]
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
cat $ISSUE; tr -c ' -~' '?' < /dev/vcs1 | fold -w $(od -An -tu1 -j1 -N1 /dev/vcsa1) | sed 's/ *$//' | grep . > $N/screen; tail -n 12 $N/screen
for l in 'agentbox did not start.' "The data is agentbox $OLD's, and this system is for $NEW." '  sudo journalctl -b -u agentbox-release'; do
  grep -qxF "$l" $N/screen && /etc/update-motd.d/60-agentbox | grep -qxF "$l" || exit 1
done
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
idle && g=$A/git/box-update.git && mkdir $g && head -c 100M /dev/urandom > $g/pack && ln -s pack $g/link && chown -Rh agentbox-git: $g && chmod 2750 $g &&
  echo old > $A/control/box-update && chmod 0664 $A/control/box-update && sql leave "pragma wal_autocheckpoint = 0" "create table box_update(x)" "insert into box_update values ('old')" && [ -s $A/rootd.db-wal ]
EOF
  rounds "on a box with room"
  vcheck "git/'s quota group is over its limit: root can't add a file to git/" <<'EOF'
btrfs qgroup limit 1M 2/0 $A && ! e=$(touch $A/git/box-update.git/more 2>&1); echo "$e" | grep 'quota exceeded'
EOF
  rounds "with git/'s quota group over its limit"
  again 'btrfs qgroup limit none 2/0 $A; sql close "drop table box_update"; rm -rf $A/git/box-update.git $A/control/box-update $A/os/pending.json; systemctl enable agentbox-health.timer; data_is $NEW; root_is $NEW'
  vcheck "with the right record all runs again" <<'EOF'
well
EOF
  ;;
update)
  setup 0.0.1-gate $NEWER
  newer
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
m=$(cat $N/m); cat $A/os/data-release; readlink $A/current; [ "$(gen)" = "$m" ] && [ "$(cat $A/os/data-release)" = "release=$NEW
from=$OLD
gen=$m" ] && [ "$(readlink $A/current)" = releases/$NEW ] && [ "$($B version)" = $NEW ] && [ "$(systemctl is-active agentbox-rootd agentboxd | sort -u)" = active ] && [ "$(sql leave "select x from box_update")" = "('old',)" ] &&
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
sql close "create table of_the_new_release(x)" "update box_update set x = 'new'" && echo new > $A/keys/new && within 120 sh -c 'journalctl -b -u agentbox-health.service -o cat | grep "trial .* not committed yet"' && ! unarmed
EOF
  boots 'pkill -x -P "$(systemctl show -P MainPID agentbox-boot-deadline.service)" sleep' # the deadline's wait
  vcheck "the boot deadline brings the older release back, with its unit, and its data from before the update" <<'EOF'
cat $A/os/data-release; x=$(sql leave "pragma integrity_check" "select x from box_update" "select count(*) from sqlite_master where name = 'of_the_new_release'"); echo "$x"
[ "$(gen)" = gen-1 ] && runs $OLD && newest old && [ "$(cat $A/os/data-release)" = release=$OLD ] && [ "$x" = "('ok',)
('old',)
(0,)" ] && [ ! -e $A/keys/new ] && [ ! -e $A/os/before ]
EOF
  vcheck "  ... the PC's screen says so, the failed system goes, and rootd takes new things" <<'EOF'
cat $ISSUE; grep -qxF "The update to agentbox $NEW failed." $ISSUE && grep -qxF "agentbox $OLD runs again, with its data." $ISSUE && within 300 unarmed && within 300 only gen-1 && within 300 $B agent add --name later
EOF
  vcheck "  ... agentbox status and the audit log name the update that failed" <<'EOF'
$B status | grep "the update to agentbox $NEW failed at .*, and the release from before runs again, with its data" && within 60 audited update_failed
EOF
  # somebody has made a subvolume in the older system. The connection of whoever runs the command drops once the unit works
  boots 'btrfs subvolume create /root/mine && echo mine > /root/mine/file && echo yes > $N/yes
$B update $N/new.tgz < $N/yes > $N/update.out 2>&1 &
p=$!; within 600 systemctl is-active -q update-agentbox.service && kill -HUP $p'
  vcheck "a second update goes on without the command that began it: health finds the new release well, and it is kept" <<'EOF'
cat $N/update.out; m=$(gen | tee $N/m); gens; within 300 unarmed; journalctl -b -u "osbuild-apply@$m.service" -o cat | tail -n 30
grep -q '^Type yes to update: ' $N/update.out && ! grep 'the box restarts now' $N/update.out && unarmed && [ "$m" != gen-1 ] && [ "$(cat /bootpart/agentbox/committed)" = "agentbox-$m-$K" ] && newest && within 60 audited update_kept
EOF
  vcheck "  ... the older system can't start any more: GRUB doesn't list it. btrfs can't delete it with that subvolume in it, and the box says so" <<'EOF'
m=$(cat $N/m); [ "$(grep -o 'agentbox-gen-[0-9]*' /boot/grub/grub.cfg | sort -u)" = "agentbox-$m" ] && [ "$(ls /bootpart/agentbox/gens)" = "$m" ] && btrfs subvolume list / | grep -q 'path @gen-1$' &&
journalctl -b -u "osbuild-apply@$m.service" -o cat | grep "ALERT: gen-1 can't start any more, but it could not be deleted" && [ -e /run/agentbox-alerts/left-gen-1 ]
EOF
  vcheck "  ... its owner deletes both by hand" <<'EOF'
t=/run/box-update; mkdir -p $t && mount -o subvolid=5 "$(findmnt -n -v -o SOURCE /)" $t && [ "$(cat $t/@gen-1/root/mine/file)" = mine ] && btrfs subvolume delete $t/@gen-1/root/mine && btrfs subvolume delete $t/@gen-1 && umount $t
EOF
  vcheck "  ... nothing of the older release is left but the data: no system, no program, no copy" <<'EOF'
gens; ls $A/releases; cat $A/os/data-release; only "$(cat $N/m)" && [ "$(ls $A/releases)" = $NEW ] && [ ! -e $A/os/before ] && [ "$(cat $A/os/data-release)" = release=$NEW ] && [ "$(sql leave "select x from box_update")" = "('old',)" ]
EOF
  vcheck "  ... rootd takes new things again, and status names no failed update" <<'EOF'
within 300 $B agent add --name last && $B agent list | grep last && ! $B status | grep 'failed at'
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
