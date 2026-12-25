#!/bin/sh
# Update gate (#744, milestone 7; ARCHITECTURE.md §3.3 Updates, §15 row 11-12) on the local QEMU VM, UEFI with Secure
# Boot on, none mode, with internet: the Ubuntu archive and Tailscale's repository, which every plan needs. A package that no
# nightly may take comes from Ubuntu's next release, as a test box's own origin. Agent ua asks, boxadmin plans, and root
# applies and runs maint. Every approval is ssh-keygen -Y sign on the Mac over the row's H, by the VM key unless it says two.
#   hack/update-gate.sh [install|policy|agent|busy|nightly|floor|held|window ...]
#   default: all eight, in order (m7-update). nightly needs what busy leaves; window needs only install.
# install  hack/gate.sh none: the unattended install and the release pipeline.
# policy   the update policy starts off, with no file, and a night then plans nothing. delta waits for a signature, and then
#          the file is canonical and names the release, the signer and its own row. A P from before it ends
#          STALE{policy_changed}. off needs no signature: the file goes at once, with INTENT and RESULT.
# agent    an agent's os.update and update.policy.set are UNKNOWN_OP, and only uid 0 may run maint.
# busy     the fixture of nightly: openssh-server and the kernel's metapackages go back to the release's first versions, in
#          place, and root's os apply removes the newest kernel. A night starts nothing (busy) while that builds, nor while
#          its trial waits to commit.
# nightly  PLAN-2, PLAN-3, ARCH15-9: at 03:59 maint.run starts the update of both with no signature of its own. The box reboots
#          by itself between 04:00 and 06:00, and the trial commits. The INTENT, audit who and os status name the policy.
# floor    PLAN-2: an agent's os.pkg.install closure that would remove a protected package, downgrade what one needs or take
#          one from another origin gets FLOOR_NEVER{protected_package}, and nothing is built.
# held     PLAN-4, ARCH15-8: a higher hello from a test origin, and then an update that removes a package that is no kernel,
#          each make no row and no download, and one held alert. agentbox os update makes a P of the same closure, which
#          commits once signed.
# window   the policy set off in the wait, its signer removed in the drain, a rootd restart and a power cut in the wait, and a
#          build that ends after 06:00 each leave the committed generation booted and the lock free, and the next night
#          builds again. A drain refuses new tasks and stops the last one at 05:50. A nightly shim-signed upgrade leaves the
#          ESP and MBR as they were, with one alert. A committed os.rollback holds the next night. Two nightly trials that
#          fail health fall back, and the third night builds nothing and alerts.
# The VM's clock only goes forward, a day for each night, with NTP and maint's own timer off.
# PASS/FAIL/ENV lines go to .vm/update-gate.txt, command output to .vm/update-gate.log; exit 1 on any FAIL or ABORT, and 3
# before the install where packages can't reach Tailscale's repository (hack/preflight.sh). AGENTBOX_VM_ID and
# AGENTBOX_ISO_DIR pass through to vm.sh and gate.sh. DEADLINE is the boot deadline in seconds (default 240). Test VMs only
# (password "x").
set -eu
ROOT=$(cd "$(dirname "$0")/.." && pwd)
cd "$ROOT"
VM="$ROOT/.vm"
[ $# -gt 0 ] || set -- install policy agent busy nightly floor held window
DEADLINE=${DEADLINE:-240}
NEXT=stonking # shortcut: Ubuntu 26.10, which the archive serves until mid 2027; then name the release after it
OUT="$VM/update-gate.txt" LOG="$VM/update-gate.log"
A=/var/lib/agentbox/current/bin/agentbox
N=/var/lib/agentbox/update-gate # the box half's dir
mkdir -p "$VM"
: > "$OUT"
! command -v caffeinate >/dev/null || { caffeinate -i -w $$ & }
log() { printf '%s %s\n' "$(date +%H:%M:%S)" "$*" | tee -a "$OUT"; }
die() { log "ABORT $*"; journal; exit 1; }
root() { { echo x; cat; } | hack/vm.sh ssh 'sudo -S -p "" sh -s'; } # stdin: a script run as root on the VM
bootid() { hack/vm.sh ssh cat /proc/sys/kernel/random/boot_id 2>/dev/null || :; }
running() { q=$(cat "$VM/qemu.pid" 2>/dev/null) && kill -0 "$q" 2>/dev/null; } # QEMU deletes the file as it ends
# journal: what rootd, health and the build units said of OS changes in every boot, into the log
journal() {
  running || return 0
  echo "== journal: rootd's OS changes, health, osbuild-fetch@ and osbuild-apply@, every boot" >>"$LOG"
  echo 'journalctl --no-pager -o short-iso -u agentbox-health.service -u agentbox-boot-deadline.service -u "osbuild-apply@*" -u "osbuild-fetch@*" | grep -v -e "Starting agentbox-health" -e "Deactivated successfully" -e "Finished agentbox-health"; journalctl --no-pager -o short-iso -u agentbox-rootd.service | grep -e " os: " -e "ALERT " -e "alert " -e " pending pnd_" -e "maint.run" -e "os.update" -e "os.pkg"' | root >>"$LOG" 2>&1 || :
}
# wait_boot SECONDS [NAME]: until SSH answers from another boot than the last one it saw, b, and that boot has finished. It
# gives up early if NAME's row ends in the old one. Then it ends the tasks that ran before the boot: rootd starts them with
# no launch here, so it does not see that they are gone
b=none
wait_boot() {
  end=$(( $(date +%s) + $1 ))
  while :; do
    now=$(bootid); [ -n "$now" ] && [ "$now" != "$b" ] && break
    [ "$(date +%s)" -lt $end ] || return 1
    [ -z "${2:-}" ] || case $(box "row $2") in executed*|failed*|refused*) return 1 ;; esac
    sleep 3
  done
  b=$now
  echo 'timeout 300 systemctl is-system-running --wait; l=/var/lib/agentbox/update-gate/lib.sh; [ ! -e $l ] || { . $l; rest; }' | root >>"$LOG" 2>&1 || :
}
up() { running || { hack/vm.sh boot >>"$LOG" 2>&1 & }; b=none; wait_boot 900 || die "no SSH (see $VM/boot-*.log)"; setup; }
reboot_vm() { echo 'systemctl reboot' | root >/dev/null 2>&1 || :; }
# shellcheck source=hack/preflight.sh
. hack/preflight.sh
[ "$*" = install ] || tsrepo
# box CMD: CMD as root on the VM, after the box half's helpers; its stdout
box() { { echo ". $N/lib.sh"; printf '%s\n' "$1"; } | root 2>>"$LOG"; }
# vcheck NAME: stdin runs as root on the VM, after the helpers; PASS if it exits 0
vcheck() {
  echo "== $1" >>"$LOG"
  if { echo ". $N/lib.sh"; cat; } | root >>"$LOG" 2>&1; then log "PASS $1"; else log "FAIL $1"; fi
}
# approve NAME [KEY]: the row that the box noted as NAME, signed here with KEY and approved through pending approve's stdin
approve() {
  id=$(box "cat \$N/$1") && [ -n "$id" ] || die "no request to approve for $1"
  printf %s "$(box "sq 'select h from pending where id=?' $id")" | ssh-keygen -q -Y sign -n agentbox-approve-v1 -f "${2:-$VM/id_vm}" > "$VM/update-gate.sig"
  r=$(hack/vm.sh ssh "$A pending approve --id $id" < "$VM/update-gate.sig" 2>>"$LOG" || :)
  if [ "$r" = '{"ok":true,"state":"approved"}' ]; then log "PASS   ... $id is approved"; else log "FAIL   ... $id is approved: $r"; fi
}
# delta [KEY]: an approver, by KEY, turns the nightly update on
delta() {
  vcheck "the update policy delta waits for an approver's signature" <<'EOF'
plans delta os update-policy --policy delta
EOF
  approve delta "$@"
  vcheck "  ... signed, it is in force" <<'EOF'
ends delta 60 executed && $B os status | tee /dev/stderr | grep -x 'updates:     delta'
EOF
}

# setup: the drop-ins and the gate's unit are in /etc, which each build clones. What the blocks keep across a reboot is in N,
# which the generations share. rootd starts tasks with no launch, so the gate drives their sockets. rootd waits before a step
# of a row while N/hold has a file by that step's name, and health with a trial's commit while it has "commit". The gate's unit
# fails in a trial while N/bad stands.
setup() {
  { echo "DEADLINE=$DEADLINE NEXT=$NEXT"; cat <<'EOF'; } | root >>"$LOG" 2>&1 || die "setup failed (see $LOG)"
set -e
N=/var/lib/agentbox/update-gate
mkdir -p $N/hold && chmod 0700 $N
echo "$NEXT" > $N/next
timedatectl set-ntp false
drop() { mkdir -p /etc/systemd/system/$1.d; cat > /etc/systemd/system/$1.d/50-update-gate.conf; }
env_() { u=$1; shift; { echo '[Service]'; printf 'Environment=%s\n' "$@"; } | drop $u; }
env_ agentbox-rootd.service AGENTBOX_TEST_NO_LAUNCH=1 AGENTBOX_TEST_OS_PROTECTED=1 AGENTBOX_TEST_OS_HOLD=$N/hold
env_ agentboxd.service AGENTBOX_TEST_CLI=sh
env_ agentbox-health.service AGENTBOX_TEST_OS_HOLD=$N/hold
env_ agentbox-boot-deadline.service AGENTBOX_BOOT_DEADLINE_SEC=$DEADLINE
printf '%s\n' '[Timer]' OnCalendar= 'OnCalendar=2099-01-01' | drop agentbox-maint.timer # a clock that jumps over 03:00 starts it
cat > /usr/local/sbin/gate-health <<'H'
#!/bin/sh
[ ! -e /var/lib/agentbox/update-gate/bad ] || grep -q "^agentbox-$(findmnt -no FSROOT / | tr -d /@)-" /bootpart/agentbox/committed
H
chmod 0755 /usr/local/sbin/gate-health
printf '%s\n' '[Unit]' 'Description=update gate: fails in a trial while the gate says so' '[Service]' Type=oneshot RemainAfterExit=yes \
  ExecStart=/usr/local/sbin/gate-health '[Install]' WantedBy=multi-user.target > /etc/systemd/system/gate-health.service
cat > $N/lib.sh <<'LIB'
cd /
export DEBIAN_FRONTEND=noninteractive NEEDRESTART_SUSPEND=1
M=/var/lib/agentbox B=$M/current/bin/agentbox N=$M/update-gate
hold() { touch "/var/lib/agentbox/update-gate/hold/$1"; }
go() { rm "/var/lib/agentbox/update-gate/hold/$1"; }
nohold() { rm -f /var/lib/agentbox/update-gate/hold/* /var/lib/agentbox/update-gate/bad; }
sq() { python3 -c "import sqlite3,sys; r=sqlite3.connect(\"file:\"+sys.argv[1]+\"?mode=ro\",uri=True).execute(sys.argv[2],sys.argv[3:]).fetchone(); print(\"\" if r is None else r[0])" $M/rootd.db "$@"; }
row() { sq "select trim(state || ' ' || coalesce(reason, '')) from pending where id=?" "$(cat $N/$1)"; }
rows() { sq 'select count(*) from pending'; }
# within SECONDS CMD ARGS: until CMD succeeds, for at most SECONDS
within() { e=$(( $(cut -d. -f1 /proc/uptime) + $1 )); shift; until "$@"; do [ "$(cut -d. -f1 /proc/uptime)" -lt $e ] || return 1; sleep 1; done; }
is() { [ "$(row "$1")" = "$2" ]; }
# ends NAME SECONDS ROW: NAME's row ends as ROW within SECONDS
ends() { within $2 is "$1" "$3"; r=$?; echo "$1: $(row $1)"; return $r; }
lock() { sq "select op || ' ' || state from os_lock"; }
holds() { echo "lock: $(lock)"; [ "$(lock)" = "$(cat $N/$1) $2" ]; } # holds NAME STATE: NAME's row has the OS lock, that far
bid() { cat /proc/sys/kernel/random/boot_id; }
boots() { journalctl --no-pager --list-boots | wc -l; }
once() { echo "boots: $(cat $N/boots), and now $(boots)"; [ "$(boots)" = $(( $(cat $N/boots) + 1 )) ]; } # one boot since mark
running() { g=$(findmnt -no FSROOT /); echo "${g#/@}"; } # the booted generation
booted() { echo "agentbox-$(running)-$(uname -r)"; }
committed() { cat /bootpart/agentbox/committed; }
here() { echo "booted $(booted), committed $(committed)"; [ "$(booted)" = "$(committed)" ] && [ "$(running)" = "$1" ]; } # the box runs generation $1, the committed one
# gens: each generation on disk, by its boot dir or its subvolume
gens() { { ls /bootpart/agentbox/gens; btrfs subvolume list / | sed -n 's/.* path @\(gen-[0-9]*\)$/\1/p'; } | sort -uV | xargs; }
kept() { echo "generations: $(gens); before: $(cat $N/gens)"; [ "$(gens)" = "$(cat $N/gens)" ]; } # the same as at mark
prev() { head -n 1 $M/os/previous; } # the generation that the committed one replaced
jl() { journalctl --no-pager -o cat "$@"; }
unarmed() { ge=$(grub-editenv /bootpart/grub/grubenv list) && ! echo "$ge" | grep '^next_entry=.' && [ ! -e $M/os/pending.json ]; }
# idle: nothing of an OS change is left: the lock is free, and no unit builds, arms, commits or fetches
idle() { [ -z "$(lock)" ] && [ -z "$(systemctl list-units --no-legend --plain 'osbuild-apply@*' 'osbuild-fetch@*' 'gen-*.scope')" ]; }
nofence() { $B quota check | grep '"fenced":false'; }
healthy() { ! systemctl --failed --no-legend --plain | grep .; }
sound() { healthy && $B fwcheck && $B audit verify; }
ver() { dpkg-query -W -f '${Version}' "$1"; } # the installed version
cand() { apt-cache policy "$1" | sed -n 's/^ *Candidate: //p'; } # the version that the box's own apt would take
first() { apt-cache madison "$1" | awk -F'|' '{gsub(/ /, "", $2); print $2}' | sort -V | head -n 1; } # the oldest in the archive
abi() { uname -r | sed 's/-[a-z]*$//'; } # of the running kernel, as its packages' versions start
have() { dpkg-query -W -f '${db:Status-Abbrev} ${Package}\n' "$1" 2>/dev/null | awk '$1 == "ii" {print $2}'; } # the installed packages of a pattern
# older PKG: dpkg has an older version of PKG on record, so that the archive's is an upgrade
older() { case $(ver $1) in *~gate) ;; *) sed -i "/^Package: $1\$/,/^\$/s/^Version: .*/&~gate/" /var/lib/dpkg/status ;; esac; dpkg-query -W $1 | grep '~gate$'; }
# task NAME DEADLINE: a new task of ua's: its id in $N/NAME, and what rootd says in $N/task.out
task() {
  echo "an update gate task" | $B task new --agent ua --cli sh --asks 3 --deadline $2 > $N/task.out 2>&1; cat $N/task.out
  sed -n 's/.*"task":"\(task_[0-9A-Z]*\)".*/\1/p' $N/task.out > $N/$1; [ -s $N/$1 ]
}
rest() { while t=$(sq 'select task from task_registry where ended_at is null limit 1') && [ -n "$t" ]; do $B task stop --task $t || return 1; done; } # every task ends
# ask NAME METHOD PARAMS: a new task sends METHOD; the reply lands in $N/ask.out, and its pending id, if it has one, in $N/NAME
ask() {
  task asker 10m || return 1
  install -m 0644 $N/line.py /run/update-gate-line.py; : > $N/$1
  runuser -u ag-ua -- python3 /run/update-gate-line.py /run/agentbox-gate/t/$(cat $N/asker)/gate.sock "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"$2\",\"params\":$3}" > $N/ask.out
  echo "$2 $3: $(cat $N/ask.out)"
  grep -q '"code":"NEEDS_SIGNATURE"' $N/ask.out && grep -o '"id":"pnd_[0-9A-Z]*"' $N/ask.out | head -n 1 | cut -d'"' -f4 > $N/$1 && [ -s $N/$1 ]
}
# plans NAME ARGS: boxadmin's agentbox ARGS makes a P, NAME's row, which waits for a signature
plans() {
  n=$1; shift; runuser -u boxadmin -- $B "$@" > $N/plan.out 2>&1; cat $N/plan.out
  sed -n "s/^\(pnd_[0-9A-Z]*\) waits for an approver's signature: .*/\1/p" $N/plan.out > $N/$n; [ -s $N/$n ] && is $n pending
}
# apply NAME WORDS: root's os apply WORDS --no-reboot, in the background. NAME's row and its generation are in $N/NAME and $N/m
apply() {
  n=$1; shift; : > $N/$n.out
  systemd-run --quiet --collect sh -c "exec $B os apply $* --no-reboot > $N/$n.out 2>&1" && within 300 grep ' builds gen-' $N/$n.out || { cat $N/$n.out; return 1; }
  sed -n 's/^\(pnd_[0-9A-Z]*\) builds gen-.*/\1/p' $N/$n.out > $N/$n; sed -n 's/^pnd_.* builds \(gen-[0-9]*\)$/\1/p' $N/$n.out > $N/m
}
# clock HH:MM: the box's clock goes on to the next such time
clock() {
  t=$(python3 -c 'import datetime as d, sys
n = d.datetime.now(); t = n.replace(hour=int(sys.argv[1][:2]), minute=int(sys.argv[1][3:]), second=0)
print((t if t > n else t + d.timedelta(days=1)).isoformat(" ", "seconds"))' $1) && timedatectl set-time "$t" && date
}
alerts() { cat $M/audit/*.jsonl | grep '"type":"ALERT"' | grep "\"reason\":\"$1\"" || :; } # alerts REASON: its records in the audit chain
# mark: how the box is now, for once, kept, since, still, held and dropped
mark() {
  rows > $N/rows; gens > $N/gens; running > $N/from; boots > $N/boots; bid > $N/boot; alerts os_update_held | wc -l > $N/helds
  journalctl --no-pager -o cat -n 1 --show-cursor | sed -n 's/^-- cursor: //p' > $N/cursor
}
since() { jl --after-cursor "$(cat $N/cursor)" "$@"; }
# maint NAME: a mark, and then maint.run as uid 0. What it says is in $N/maint.out, and the row it starts, NAME's, and that
# row's generation are in $N/NAME and $N/m
maint() {
  mark; $B maint > $N/maint.out 2>&1; cat $N/maint.out
  sed -n 's/.*"op":"\(pnd_[0-9A-Z]*\)".*/\1/p' $N/maint.out > $N/$1; [ ! -s $N/$1 ] || trialed $1
}
night() { within 300 idle && within 300 nofence && clock ${2:-03:59} && maint $1; } # night NAME [HH:MM]: the next night's maint, at 03:59 or HH:MM
did() { grep -q "\"os\":\"$1\"" $N/maint.out; }
started() { did started && is $1 executing; }
# still: the last maint left no row, no generation, no lock and no download, and the box runs on
still() {
  echo "rows: $(rows), before: $(cat $N/rows)"
  [ "$(rows)" = "$(cat $N/rows)" ] && [ -z "$(lock)" ] && kept && [ "$(bid)" = "$(cat $N/boot)" ] && ! since -u 'osbuild-fetch@debs-*' -u 'osbuild-apply@*' | grep .
}
# held WHY NAME...: the last maint started nothing and holds the packages NAME..., each with a - if it would go, for WHY: with
# one ALERT in the audit chain and one alert to ntfy, which says what plans them
held() {
  w=$1; shift
  did held && still && within 60 alerted && alerts os_update_held | tail -n 1 | tee $N/held && grep -q "\"why\":\"$w\"" $N/held &&
    [ "$(sed -n 's/.*"held":\[\([^]]*\)\].*/\1/p' $N/held | tr -d '"' | tr , '\n' | sort | xargs)" = "$(printf '%s\n' "$@" | sort | xargs)" ] &&
    [ "$(since -u agentbox-rootd.service | grep -c "alert sent: the nightly update holds .*agentbox os update plans them for an approver to sign")" = 1 ] &&
    $B os status | tee /dev/stderr | grep -q "^held: .* ($w): agentbox os update plans them$"
}
alerted() { [ "$(alerts os_update_held | wc -l)" = $(( $(cat $N/helds) + 1 )) ] && since -u agentbox-rootd.service | grep "alert sent: the nightly update holds "; }
closure() { sed -n 's/.*"closureHash":"\([0-9a-f]*\)".*/\1/p' $N/held; } # the closure that the last held alert names
bound() { sq "select json_extract(bound, '\$.$2') from pending where id=?" $(cat $N/$1); } # bound NAME KEY: of what NAME's row binds
logged() { jl -b -u agentbox-rootd.service | grep "pending $(cat $N/$1): $2"; } # logged NAME PATTERN: rootd said so of NAME's row in this boot
# waits NAME PATTERN: NAME's generation is built and not armed, and rootd says PATTERN of its wait
waits() { within 1200 said_or_ended "$1" "$2" && logged "$1" "$2" && holds $1 built && unarmed; }
said_or_ended() { logged "$1" "$2" || ! is $1 executing; }
# dropped NAME ROW [SECONDS]: NAME's row ends as ROW, and nothing of it is left: no lock, no one-time boot, no generation. The
# box runs the committed one, as before
dropped() { ends $1 ${3:-120} "$2" && within 300 idle && unarmed && kept && here $(cat $N/from); }
# trialed NAME: the generation of NAME's row, whose trial runs or has committed, to $N/m
trialed() { { sq "select 'gen-' || gen from os_lock where op=?" $(cat $N/$1); sq "select 'gen-' || json_extract(result, '\$.gen') from pending where id=?" $(cat $N/$1); } | grep gen-. | head -n 1 > $N/m; grep -q . $N/m; }
entry() { echo "agentbox-$(cat $N/m)-$(uname -r)"; }
# trial NAME: the box runs the trial of NAME's row, once: it is armed, not committed, and the next boot is the committed one's
trial() { booted; [ "$(booted)" = "$(entry)" ] && [ "$(committed)" != "$(entry)" ] && holds $1 armed && ! grub-editenv /bootpart/grub/grubenv list | grep '^next_entry=.'; }
# commits NAME: the trial commits, and NAME's row ends executed with its generation
commits() {
  systemctl start --no-block agentbox-health.service
  ends $1 300 executed || { jl -b -u agentbox-health.service | tail -n 5; return 1; }
  [ "gen-$(sq "select json_extract(result, '\$.gen') from pending where id=?" $(cat $N/$1))" = "$(cat $N/m)" ] && [ "$(committed)" = "$(entry)" ] && within 300 idle && unarmed
}
# fellback NAME WHY: the last boot was the trial of NAME's row, which health refused for WHY and the boot deadline ended; the
# row ends failed, and failed/ names it
fellback() {
  jl -b -1 -u agentbox-health.service | tail -n 30 > $N/health; cat $N/health
  grep -q "$2" $N/health && jl -b -1 -u agentbox-boot-deadline.service | grep -F "$(entry) is not committed; rebooting into the committed generation" &&
    ends $1 300 "failed EFFECT_FAILED" && within 300 idle && unarmed && here $(cat $N/from) && grep "\"op\":\"$(cat $N/$1)\"" $M/os/failed/$(cat $N/m).json
}
hour() { date -d "@$(sed -n 's/^btime //p' /proc/stat)" +%H:%M | tee /dev/stderr | grep -qx '0[45]:..'; } # this boot began between 04:00 and 06:00
# origin PKG...: rootd takes PKG... from Ubuntu's next release too, as only a test box may; with none, it does not. The
# policy goes off, so that the maint that reads the lists again starts no update
origin() {
  c=/etc/systemd/system/agentbox-rootd.service.d/60-update-gate.conf
  rm -f $c
  if [ $# -gt 0 ]; then
    u=http://archive.ubuntu.com/ubuntu; [ "$(dpkg --print-architecture)" = amd64 ] || u=http://ports.ubuntu.com/ubuntu-ports
    printf '[{"uri": "%s", "suite": "%s", "keyFile": "%s", "packages": [%s]}]\n' $u "$(cat $N/next)" $M/current/apt/trusted.gpg.d/ubuntu-archive.gpg "$(printf '"%s",' "$@" | sed 's/,$//')" > /etc/agentbox/test-os-origins.json
    printf '%s\n' '[Service]' 'Environment=AGENTBOX_TEST_OS_ORIGINS=/etc/agentbox/test-os-origins.json' > $c
  fi
  systemctl daemon-reload && systemctl restart agentbox-rootd.service agentboxd.service && $B os update-policy --policy off && $B maint | tee /dev/stderr | grep -q '"lists":"refreshed"'
}
# loaders: the SHA-256 of what a boot-chain step may write: each file on the ESP, and the disk's first MiB, which has the MBR
loaders() {
  head -c 1048576 "/dev/$(lsblk -dno PKNAME "$(findmnt -n -o SOURCE /bootpart)")" | sha256sum
  (cd /boot/efi && find . -type f -exec sha256sum {} + | sort -k 2)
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
nohold
systemctl daemon-reload
systemctl enable --now gate-health.service
systemctl restart agentbox-maint.timer agentbox-rootd.service agentboxd.service
$B agent list | grep -q '"name":"ua"' || $B agent add --name ua >/dev/null
sync # a power cut must not lose the drop-ins
EOF
}

# starts NAME HH:MM WHAT: the next night, at HH:MM, starts an update by itself, and no approver signs it
starts() {
  { echo "n=$1 t=$2"; cat <<'EOF'; } | vcheck "$3"
night $n $t && started $n
EOF
}

for s; do case $s in
install)
  hack/gate.sh none >>"$LOG" 2>&1 || die "hack/gate.sh none failed; see $VM/gate-none.txt"
  log "PASS install: hack/gate.sh none (install, release pipeline, firstboot, reconcile, no failed units)" ;;
policy)
  up
  vcheck "policy: it starts off, with no file" <<'EOF'
[ ! -e $M/control/update-policy ] && $B os status | tee /dev/stderr | grep -x 'updates:     off: no approver has signed it'
EOF
  vcheck "  ... and a night then plans nothing" <<'EOF'
night none && did off && still && ! since -u 'osbuild-fetch@upgrade-*' -u 'osbuild-fetch@full-*' | grep .
EOF
  vcheck "boxadmin asks for delta twice: both wait for a signature, and no policy is there yet" <<'EOF'
plans first os update-policy --policy delta && plans second os update-policy --policy delta && [ ! -e $M/control/update-policy ]
EOF
  approve first
  vcheck "  ... the first, signed, writes the file: canonical JSON, which names the release, its signer and its own row" <<'EOF'
ends first 60 executed && cat $M/control/update-policy && [ "$(stat -c '%U %a' $M/control/update-policy)" = "root 600" ] && $B os status | grep -x 'updates:     delta' &&
  python3 - $M/control/update-policy "$(cat $N/first)" "$($B version)" "$(sq 'select signer from pending where id=?' "$(cat $N/first)")" <<'P'
import json, sys
b = open(sys.argv[1]).read()
d = json.loads(b)
assert b == json.dumps(d, sort_keys=True, separators=(",", ":"))
assert d == {"v": 1, "policy": "delta", "reboot": "04:00", "rules": sys.argv[3], "signer": sys.argv[4], "setAt": d["setAt"], "pending": sys.argv[2]}
P
EOF
  approve second
  vcheck "  ... the second is from before that policy, so it is refused: STALE{policy_changed}" <<'EOF'
ends second 60 "refused STALE:policy_changed" && grep "\"pending\":\"$(cat $N/first)\"" $M/control/update-policy
EOF
  vcheck "off needs no signature: the file goes at once, with INTENT and RESULT in the audit chain" <<'EOF'
runuser -u boxadmin -- $B os update-policy --policy off | tee /dev/stderr | grep '"policy":"off"' && [ ! -e $M/control/update-policy ] || exit 1
i=$(cat $M/audit/*.jsonl | grep '"type":"INTENT"' | grep '"name":"update.policy.set"' | grep '"origin":"admin"' | tail -n 1); echo "$i"
o=$(echo "$i" | sed -n 's/.*"opId":"\(op_[0-9A-Z]*\)".*/\1/p'); [ -n "$o" ] && cat $M/audit/*.jsonl | grep '"type":"RESULT"' | grep "\"opId\":\"$o\"" | grep '"status":"executed"' | grep '"changed":true'
EOF
  ;;
agent)
  up
  vcheck "agent: ua's os.update and update.policy.set are UNKNOWN_OP, and leave no row" <<'EOF'
mark; for r in 'os.update {}' 'update.policy.set {"policy":"delta"}' 'update.policy.set {"policy":"off"}'; do ask no ${r%% *} "${r#* }" && exit 1; grep -q '"code":"UNKNOWN_OP"' $N/ask.out || exit 1; done; still
EOF
  vcheck "  ... and boxadmin may not run maint" <<'EOF'
mark; o=$(runuser -u boxadmin -- $B maint 2>&1) && exit 1; echo "$o"; echo "$o" | grep bad_request && still
EOF
  ;;
busy)
  up
  delta
  vcheck "busy: in place, openssh-server and the kernel's metapackages go back to the release's first versions" <<'EOF'
apt-get -q update </dev/null
for p in openssh-server openssh-client openssh-sftp-server $(dpkg-query -W -f '${db:Status-Abbrev} ${source:Package} ${Package}\n' | awk '$1 == "ii" && $2 == "linux-meta" {print $3}'); do set -- "$@" "$p=$(first $p)"; done
echo "$@"; if apt-get -s install --no-install-recommends --allow-downgrades "$@" </dev/null | grep '^Remv'; then exit 1; fi # it must only swap versions
apt-get install -y --no-install-recommends --allow-downgrades -o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold "$@" </dev/null &&
  dpkg --compare-versions "$(ver openssh-server)" lt "$(cand openssh-server)"
EOF
  vcheck "  ... root's os apply takes away the newest kernel, and waits before its build" <<'EOF'
uname -r > $N/kernel; hold build; hold commit
for p in $(have "linux-*-$(abi)*"); do set -- "$@" --remove $p; done
clock 03:59 && apply less "$@" && within 60 holds less build
EOF
  vcheck "  ... a night then starts nothing: busy" <<'EOF'
maint none; did busy && [ "$(rows)" = "$(cat $N/rows)" ] && holds less build
EOF
  vcheck "  ... released, it is built and armed, for root's own reboot" <<'EOF'
go build; within 1200 holds less armed; r=$?; cat $N/less.out; exit $r
EOF
  reboot_vm
  wait_boot 900 || die "busy: no SSH after the reboot into the older kernel"
  vcheck "  ... its trial runs the older kernel, and waits to commit; a night starts nothing: busy" <<'EOF'
trial less && dpkg --compare-versions "$(uname -r)" lt "$(cat $N/kernel)" && maint none && did busy && [ "$(rows)" = "$(cat $N/rows)" ] && holds less armed
EOF
  vcheck "  ... released, it commits" <<'EOF'
go commit; commits less && here $(cat $N/m) && ! have "linux-image-$(cat $N/kernel)" | grep . && healthy
EOF
  ;;
nightly)
  up
  delta
  vcheck "nightly: the box runs an older kernel and openssh-server than the archive has" <<'EOF'
apt-get -q update </dev/null; uname -r > $N/kernel; ver openssh-server > $N/ssh; cat $N/kernel $N/ssh; cand linux-generic; cand openssh-server
dpkg --compare-versions "$(cat $N/ssh)" lt "$(cand openssh-server)" && dpkg --compare-versions "$(abi)" lt "$(cand linux-generic)" && hold commit
EOF
  starts night 03:59 "PLAN-3, ARCH15-9: at 03:59 maint.run, as uid 0, starts the update by itself"
  vcheck "  ... its closure upgrades openssh-server and brings a newer kernel" <<'EOF'
bound night entries | python3 -c 'import json, sys
for e in json.load(sys.stdin): print(e["op"], e["package"], e.get("old", ""), e.get("version", ""), e.get("suite", ""))' > $N/closure
cat $N/closure; grep '^Inst openssh-server ' $N/closure && grep '^Inst linux-image-[0-9]' $N/closure
EOF
  vcheck "  ... its INTENT names the policy's row and signer" <<'EOF'
cat $M/audit/*.jsonl | grep '"type":"INTENT"' | grep "\"opId\":\"$(cat $N/night)\"" | tee /dev/stderr | grep "\"policyId\":\"$(cat $N/delta)\"" | grep "\"signer\":\"$(sq 'select signer from pending where id=?' $(cat $N/delta))\""
EOF
  wait_boot 2400 night || die "nightly: the night's update rebooted nothing"
  vcheck "PLAN-3, ARCH15-9: the box rebooted by itself, once, between 04:00 and 06:00, and runs the trial with the newer kernel" <<'EOF'
trial night && once && hour && dpkg --compare-versions "$(uname -r)" gt "$(cat $N/kernel)"
EOF
  vcheck "PLAN-2, PLAN-3, ARCH15-9: released, it commits, with openssh-server and the kernel as the archive has them" <<'EOF'
go commit; commits night && once && here $(cat $N/m) && [ "$(prev)" = "$(cat $N/from)" ] && [ "$(ver openssh-server)" = "$(cand openssh-server)" ] && [ "$(ver linux-image-$(uname -r))" = "$(cand linux-image-$(uname -r))" ]
EOF
  vcheck "  ... os status says what the night did, and audit who under which policy" <<'EOF'
$B os status > $N/status.out; cat $N/status.out; grep "^last maint: .*: started: $(cat $N/night): .*(executed)$" $N/status.out && grep -x "kernel:      $(uname -r), no newer signed one seen" $N/status.out && $B audit who $(cat $N/night) | tee /dev/stderr | grep " policy=$(cat $N/delta) policy.inForce=yes "
EOF
  vcheck "  ... no unit failed, fwcheck passes, and the audit chain verifies" <<'EOF'
sound
EOF
  ;;
floor)
  up
  vcheck "floor: rootd takes git and git-man from $NEXT too" <<'EOF'
apt-get -q update </dev/null; origin git git-man && mark
EOF
  # no NAME REQUEST ENTRY: PLAN-2 for ua's os.pkg.install of REQUEST, a word that the box expands
  no() {
    { echo "p=\"$2\" w='$3'"; cat <<'EOF'; } | vcheck "PLAN-2: os.pkg.install $1: FLOOR_NEVER{protected_package}, for: $3"
ask never os.pkg.install "{\"packages\":[\"$p\"]}" && exit 1; grep '"code":"FLOOR_NEVER"' $N/ask.out | grep '"what":"protected_package"' || exit 1
deny() { cat $M/audit/*.jsonl | grep '"type":"DENY"' | grep "\"task\":\"$(cat $N/asker)\"" | grep "$w"; }
within 20 deny
EOF
  }
  no "initramfs-tools, which takes dracut away" initramfs-tools "Remv dracut .*: a protected package"
  # shellcheck disable=SC2016 # the box expands it
  no "of the release's first openssh-client, which openssh-server does not take" 'openssh-client=$(first openssh-client)' "Inst openssh-client .*: a downgrade"
  no "git-man from $NEXT, which takes git from there" git-man "Inst git .*: a protected package"
  vcheck "  ... none left a row, a lock, a download or a generation, and fwcheck passes" <<'EOF'
still && $B fwcheck
EOF
  vcheck "  ... and rootd takes nothing from there any more" <<'EOF'
origin
EOF
  ;;
held)
  up
  vcheck "held: hello is there, and rootd takes a higher one from $NEXT" <<'EOF'
[ -n "$(have hello)" ] || { apt-get -q update </dev/null; apt-get install -y hello </dev/null; }; origin hello
EOF
  delta
  vcheck "PLAN-4, ARCH15-8: that hello is outside the delta: the night makes no row and no download, and sends one held alert" <<'EOF'
night none; held outside_delta hello
EOF
  vcheck "  ... agentbox os update makes a P of the same closure, which waits for a signature" <<'EOF'
ver hello > $N/hello.old; boots > $N/boots; plans hello os update && [ -n "$(closure)" ] && [ "$(bound hello closureHash)" = "$(closure)" ] && [ -z "$(lock)" ] && kept
EOF
  approve hello
  wait_boot 2400 hello || die "held: the approved update rebooted nothing"
  vcheck "PLAN-4, ARCH15-8: signed, it rebooted at once and commits, with the higher hello" <<'EOF'
trialed hello && commits hello && once && here $(cat $N/m) && dpkg --compare-versions "$(ver hello)" gt "$(cat $N/hello.old)" && sound
EOF
  vcheck "held: rootd takes nothing from there any more, and gate-old, which nothing asked for, breaks the archive's nano" <<'EOF'
origin && d=$(mktemp -d) && chmod 0755 $d && mkdir $d/DEBIAN && printf '%s\n' 'Package: gate-old' 'Version: 1' 'Architecture: all' 'Maintainer: the update gate <none@localhost>' "Breaks: nano (>= $(ver nano))" 'Description: a package that the next nano breaks' > $d/DEBIAN/control &&
  dpkg-deb -b $d $N/gate-old.deb && older nano && dpkg -i $N/gate-old.deb && apt-mark auto gate-old
EOF
  delta
  vcheck "PLAN-4, ARCH15-8: only a removal of gate-old, no kernel, lets nano upgrade: no row, no download, and one held alert" <<'EOF'
night none; held outside_delta gate-old- nano
EOF
  vcheck "  ... agentbox os update makes a P of the same closure, which waits for a signature" <<'EOF'
boots > $N/boots; plans gone os update && [ -n "$(closure)" ] && [ "$(bound gone closureHash)" = "$(closure)" ] && [ -z "$(lock)" ] && kept
EOF
  approve gone
  wait_boot 2400 gone || die "held: the approved removal rebooted nothing"
  vcheck "PLAN-4, ARCH15-8: signed, it rebooted at once and commits, with the archive's nano and no gate-old" <<'EOF'
trialed gone && commits gone && once && here $(cat $N/m) && [ -z "$(have gate-old)" ] && ! ver nano | grep '~gate$' && sound
EOF
  ;;
window)
  up
  delta
  vcheck "window: dpkg has an older nano on record, and a night takes all that the archive has newer" <<'EOF'
older nano && night all && started all
EOF
  wait_boot 2400 all || die "window: the first night's update rebooted nothing"
  vcheck "  ... it commits" <<'EOF'
trialed all && commits all && once && here $(cat $N/m) && ! ver nano | grep '~gate$' && older nano
EOF
  starts off 03:00 "off in the wait: at 03:00 a night starts an update"
  vcheck "  ... it is built, and its reboot waits for 04:00, with nothing armed" <<'EOF'
waits off 'it is built, and its reboot waits for 04:00'
EOF
  vcheck "  ... the policy set off: the build is discarded at once, STALE{policy_changed}, with no reboot" <<'EOF'
runuser -u boxadmin -- $B os update-policy --policy off && dropped off "failed STALE:policy_changed" && [ "$(bid)" = "$(cat $N/boot)" ]
EOF
  [ -f "$VM/id_two" ] || ssh-keygen -q -t ed25519 -N '' -C two -f "$VM/id_two"
  { echo "k='$(cat "$VM/id_two.pub")'"; cat <<'EOF'; } | vcheck "the signer removed in the drain: root adds the approver two"
$B approver add --name two --pub "$k"
EOF
  delta "$VM/id_two"
  starts drain 03:59 "  ... the next night builds again"
  vcheck "  ... a task of ua's runs, so the reboot waits for it" <<'EOF'
task live 2h && waits drain 'no new task or session starts: the reboot waits for [1-9][0-9]* tasks and 0 sessions until 05:50'
EOF
  vcheck "  ... no new task starts: os_reboot_pending" <<'EOF'
task new 10m && exit 1; grep '"reason":"os_reboot_pending"' $N/task.out && holds drain built
EOF
  vcheck "  ... two removed: the build is discarded, STALE{policy_changed}, with no reboot, the task runs on and a new one starts" <<'EOF'
$B approver remove --name two && dropped drain "failed STALE:policy_changed" && [ "$(bid)" = "$(cat $N/boot)" ] && $B os status | grep '^updates:     off: two:ssh, which signed it, is no longer an approver$' &&
  [ -S /run/agentbox-gate/t/$(cat $N/live)/gate.sock ] && task new 10m
EOF
  delta
  starts restart 03:00 "a rootd restart in the wait: the next night builds again"
  vcheck "  ... rootd restarted while the reboot waits: the build is discarded, with no reboot" <<'EOF'
waits restart 'it is built, and its reboot waits for 04:00' && systemctl restart agentbox-rootd.service agentboxd.service && dropped restart "failed EFFECT_FAILED" 300 && [ "$(bid)" = "$(cat $N/boot)" ]
EOF
  starts cut 03:00 "a power cut in the wait: the next night builds again"
  vcheck "  ... it is built, and its reboot waits for 04:00, with nothing armed" <<'EOF'
waits cut 'it is built, and its reboot waits for 04:00' && sync
EOF
  hack/vm.sh cut
  wait_boot 900 || die "window: no SSH after the power cut"
  vcheck "  ... after the cut the committed generation runs, and the build is discarded" <<'EOF'
dropped cut "failed EFFECT_FAILED" 300 && healthy
EOF
  vcheck "a build that ends after 06:00: the next night, at 05:40, starts an update, which waits before its build" <<'EOF'
hold build; night late 05:40 && started late && within 60 holds late build
EOF
  vcheck "  ... it builds after 06:00, and is discarded with no reboot and one alert" <<'EOF'
clock 06:01; go build; dropped late "failed EFFECT_FAILED" 1200 && [ "$(bid)" = "$(cat $N/boot)" ] && logged late "unit .* builds " &&
  [ "$(since -u agentbox-rootd.service | grep -c 'ALERT the nightly update failed: no reboot came by 06:00: the next night builds again')" = 1 ]
EOF
  vcheck "a nightly with shim-signed: the loader on the ESP is the same programs in other bytes, and dpkg has an older shim-signed" <<'EOF'
older nano && older shim-signed && for f in /boot/efi/EFI/ubuntu/shim*.efi /boot/efi/EFI/ubuntu/grub*.efi; do python3 - $f <<'P' || exit 1
import struct, sys
b = bytearray(open(sys.argv[1], "rb").read())
i = struct.unpack_from("<I", b, 60)[0] + 88  # the PE header's checksum, which no signature covers
b[i] = (b[i] + 1) % 256
open(sys.argv[1], "wb").write(b)
P
done; sync; loaders > $N/loaders; cat $N/loaders; alerts bootchain_deferred | wc -l > $N/deferred
EOF
  starts shim 03:59 "  ... the next night builds again"
  vcheck "  ... a task of ua's runs, and the reboot waits for it" <<'EOF'
task live 2h && waits shim 'no new task or session starts: the reboot waits for [1-9][0-9]* tasks and 0 sessions until 05:50'
EOF
  vcheck "  ... at 05:50 rootd stops the task" <<'EOF'
clock 05:50; within 60 logged shim "stops task $(cat $N/live) for the reboot"
EOF
  wait_boot 900 shim || die "window: the drained update rebooted nothing"
  vcheck "  ... the box rebooted before 06:00, and the trial commits" <<'EOF'
hour && trialed shim && commits shim && once && here $(cat $N/m) && ! ver nano | grep '~gate$' && ! ver shim-signed | grep '~gate$'
EOF
  vcheck "  ... agentbox task result says that the reboot ended the task" <<'EOF'
o=$($B task result --task $(cat $N/live) 2>&1) && exit 1; echo "$o"; echo "$o" | grep -xF "$(cat $N/live): no result (failed, reboot)"
EOF
  vcheck "  ... the ESP and the MBR are as they were, with one alert that the loader's write waits for a signed change" <<'EOF'
one() { [ "$(alerts bootchain_deferred | wc -l)" = $(( $(cat $N/deferred) + 1 )) ]; }
loaders | diff $N/loaders - && within 60 one && cat $M/os/bootchain.json && [ "$(jl -b -u osbuild-apply@$(cat $N/m).service | grep -c '^agentbox: alert sent: an OS change that nobody signed has a boot loader update')" = 1 ]
EOF
  vcheck "a committed rollback: ua asks for the generation before" <<'EOF'
boots > $N/boots; prev > $N/g; ask back os.rollback "{\"gen\":$(sed s/gen-// $N/g)}"
EOF
  approve back
  wait_boot 900 back || die "window: the approved rollback rebooted nothing"
  vcheck "  ... signed, it commits, and the update policy ends with it" <<'EOF'
trialed back && commits back && once && here $(cat $N/g) && $B os status | tee /dev/stderr | grep -x 'updates:     off: an OS rollback committed after an approver signed it'
EOF
  vcheck "  ... so the next night builds nothing, holds what it undid, and sends one held alert" <<'EOF'
night none; held rollback nano shim-signed && since -u agentbox-rootd.service | grep "alert sent: .*Nightly updates stay off until an approver runs agentbox os update-policy --policy delta"
EOF
  delta
  for i in 1 2; do
    { echo "n=fall$i"; cat <<'EOF'; } | vcheck "health failures: night $i starts the update, with a unit that fails in its trial"
touch $N/bad; night $n && started $n
EOF
    wait_boot 2400 "fall$i" || die "window: failing night $i rebooted nothing"
    { echo "n=fall$i"; cat <<'EOF'; } | vcheck "  ... its trial runs, with that unit failed"
trialed $n && trial $n && systemctl is-failed gate-health.service
EOF
    wait_boot $((DEADLINE + 900)) || die "window: the boot deadline never rebooted the trial of night $i"
    { echo "n=fall$i"; cat <<'EOF'; } | vcheck "  ... health refused it, and the boot deadline fell back: failed EFFECT_FAILED, with nothing left"
fellback $n "system is degraded, not running" && kept && healthy
EOF
  done
  vcheck "  ... night 3 builds nothing, and sends one held alert" <<'EOF'
night none; held fallback nano shim-signed
EOF
  vcheck "  ... no unit failed, fwcheck passes, the audit chain verifies, and the ESP and the MBR are still as they were" <<'EOF'
rm $N/bad; loaders | diff $N/loaders - && sound
EOF
  ;;
*) die "unknown scenario $s (install, policy, agent, busy, nightly, floor, held or window)" ;;
esac; done
journal
echo 'systemctl poweroff' | root >/dev/null 2>&1 || :
while running; do sleep 2; done # a gate run next on this disk must not find the box still shutting down
grep -q '^[0-9:]* FAIL' "$OUT" && { echo "update gate: FAIL; see $OUT"; exit 1; }
grep -q 'ABORT' "$OUT" && exit 1
echo "update gate: all checks passed"
