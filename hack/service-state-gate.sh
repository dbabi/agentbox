#!/bin/sh
# Service-state gate (#573, milestone 7; ARCHITECTURE.md §3.2, §3.3 steps 5 to 7, §15 row 11-12) on the local QEMU VM,
# UEFI, none mode, with internet: the Ubuntu archive, Tailscale's repository, which every plan needs, and GitHub for
# upstream's ntfy 2.14.0, which hack/SHA256SUMS pins.
#   hack/service-state-gate.sh none [uefi|bios] [install|fallback|cuts|commit|phone|update ...]
#   default: the first five, in order (m7-service-state). m7-service-update runs install update.
# Each change is root's own os apply of the ntfy package over itself, so its plan has ntfy. Once its generation is built,
# the gate puts into it what an update would bring: ntfy 2.14.0, which moves user.db from schema 5 to 6, and the next
# release of the stand-in for Tailscale's daemon, which moves its own state too. A trial that must not commit also gets a
# unit that fails.
# install   hack/gate.sh none: the unattended install and the release pipeline.
# fallback  rootd killed once it stopped both services, and a snapshot that fails, each end the row failed with both
#           services running again, no reboot, and no generation, snapshot or note left. PLAN-10: the change reboots by
#           itself, its trial migrates both states and fails health, and the boot after the deadline has both back: schema 5
#           with the users from before the trial, schema 6 in the failed copy, every agentbox unit active, the 256 MiB limit,
#           and consistent qgroups. A --no-reboot change stops nothing: its trial takes both snapshots in its own boot. When
#           Tailscale's fails there, its daemon stays down and the trial falls back with both states as before. And a user.db
#           that the committed ntfy can't open keeps ntfy alone down.
# cuts      the power cut before each step of a restore, and after the exchange with the disk synced: the next boot reaches
#           no emergency mode, and ends with both states from before the trial live and the trial's in the failed copies.
# commit    a --no-reboot change whose trial commits while no snapshot can be deleted: it stays committed, with one alert.
#           Two reboots later user.db and tailscaled.state are byte-identical. The next build deletes both snapshots, and all
#           failed copies but the newest of each service.
# phone     hack/phone-gate.sh serve on the ntfy 2.14.0 that commit left, --rotate-token included.
# update    the same change as fallback's, by a nightly os.update that no approver signs (#744): rootd stops and snapshots
#           both services after 04:00, and the boot after the failed trial has both states back. It needs only install.
# PASS/FAIL/ENV lines go to .vm/service-state-gate.txt, command output to .vm/service-state-gate.log; exit 1 on any FAIL or
# ABORT, and 3 before the install where Tailscale's repository doesn't answer (hack/preflight.sh). AGENTBOX_VM_ID and
# AGENTBOX_ISO_DIR pass through to vm.sh and gate.sh. DEADLINE is the boot deadline in seconds (default 240). Test VMs only
# (password "x").
set -eu
ROOT=$(cd "$(dirname "$0")/.." && pwd)
cd "$ROOT"
VM="$ROOT/.vm"
[ "${1:-}" = none ] || { echo "usage: hack/service-state-gate.sh none [uefi|bios] [install|fallback|cuts|commit|phone|update ...]" >&2; exit 2; }
shift
BOOT=uefi; case ${1:-} in uefi|bios) BOOT=$1; shift ;; esac
G=none; [ "$BOOT" = uefi ] || G=none-bios
[ $# -gt 0 ] || set -- install fallback cuts commit phone
DEADLINE=${DEADLINE:-240}
OUT="$VM/service-state-gate.txt" LOG="$VM/service-state-gate.log"
N=/var/lib/agentbox/service-gate  # the box half's dir
T=/run/agentbox-service-state/top # a restore's own mount of the btrfs top level (gens.restoreTop)
mkdir -p "$VM"
: > "$OUT"
! command -v caffeinate >/dev/null || { caffeinate -i -w $$ & }
log() { printf '%s %s\n' "$(date +%H:%M:%S)" "$*" | tee -a "$OUT"; }
die() { log "ABORT $*"; exit 1; }
root() { { echo x; cat; } | hack/vm.sh ssh 'sudo -S -p "" sh -s'; } # stdin: a script run as root on the VM
bootid() { hack/vm.sh ssh cat /proc/sys/kernel/random/boot_id 2>/dev/null || :; }
running() { q=$(cat "$VM/qemu.pid" 2>/dev/null) && kill -0 "$q" 2>/dev/null; } # QEMU deletes the file as it ends
start() { hack/vm.sh boot >>"$LOG" 2>&1 & }
off() { ! running || kill "$q"; while running; do sleep 1; done; } # for the guest, a power cut
# wait_ssh SECONDS: until SSH answers from another boot than the last one it saw, b. wait_boot also waits for that boot to
# finish, which one that a hold keeps in reconcile does not.
b=none
wait_ssh() {
  end=$(( $(date +%s) + $1 ))
  while :; do now=$(bootid); [ -n "$now" ] && [ "$now" != "$b" ] && break; [ "$(date +%s)" -lt $end ] || return 1; sleep 3; done
  b=$now
}
wait_boot() { wait_ssh "$1" && { echo 'timeout 300 systemctl is-system-running --wait' | root >>"$LOG" 2>&1 || :; }; }
reboot_vm() { echo 'systemctl reboot' | root >/dev/null 2>&1 || :; }
# shellcheck source=hack/preflight.sh
. hack/preflight.sh
[ "$*" = install ] || tsrepo # each other scenario's setup refreshes the lists
# box CMD: CMD as root on the VM, after the box half's helpers; its stdout
box() { { echo ". $N/lib.sh"; printf '%s\n' "$1"; } | root 2>>"$LOG"; }
# vcheck NAME: stdin runs as root on the VM, after the helpers; PASS if it exits 0
vcheck() {
  echo "== $1" >>"$LOG"
  if { echo ". $N/lib.sh"; cat; } | root >>"$LOG" 2>&1; then log "PASS $1"; else log "FAIL $1"; fi
}

# approve NAME: the row that the box noted as NAME, signed here by the VM key and approved through pending approve's stdin
approve() {
  id=$(box "cat \$N/$1") && [ -n "$id" ] || die "no request to approve for $1"
  printf %s "$(box "sq 'select h from pending where id=?' $id")" | ssh-keygen -q -Y sign -n agentbox-approve-v1 -f "$VM/id_vm" > "$VM/service-state.sig"
  r=$(hack/vm.sh ssh "/var/lib/agentbox/current/bin/agentbox pending approve --id $id" < "$VM/service-state.sig" 2>>"$LOG" || :)
  if [ "$r" = '{"ok":true,"state":"approved"}' ]; then log "PASS   ... $id is approved"; else log "FAIL   ... $id is approved: $r"; fi
}

# upstream: $NTFY, upstream's ntfy 2.14.0 for the VM's arch, from its release tarball, which must match hack/SHA256SUMS
upstream() {
  f=ntfy_2.14.0_linux_$(cat "$VM/arch") d="$VM/ntfy"
  mkdir -p "$d"
  pinned() { [ -f "$d/$f.tar.gz" ] && [ "$(sha256sum < "$d/$f.tar.gz" | cut -d' ' -f1)" = "$(awk -v f="$f.tar.gz" '$2 == f {print $1}' hack/SHA256SUMS)" ]; }
  pinned || curl -fsSL --retry 3 -m 600 -o "$d/$f.tar.gz" "https://github.com/binwiederhier/ntfy/releases/download/v2.14.0/$f.tar.gz" || die "could not download $f.tar.gz"
  pinned || die "$f.tar.gz does not match hack/SHA256SUMS"
  tar -xzf "$d/$f.tar.gz" -C "$d" "$f/ntfy"
  NTFY="$d/$f/ntfy"
}

# setup: the hooks, the stand-in for tailscaled and the helpers. The drop-ins and the stand-in are in /etc and /usr/local,
# which each build clones. What the scenarios keep across a reboot is in N, which the generations share. rootd waits before
# a step of a row while N/hold has a file by that step's name, and health with a trial's commit while it has "commit". A
# restore's holds are in /run, where a power cut takes them away: reconcile's drop-in puts those of N/next there first.
setup() {
  upstream
  hack/vm.sh ssh 'cat > /tmp/ntfy-2.14.0' < "$NTFY" || die "setup: could not copy ntfy 2.14.0 to the box"
  { echo "DEADLINE=$DEADLINE"; cat <<'EOF'; } | root >>"$LOG" 2>&1 || die "setup failed (see $LOG)"
set -e
N=/var/lib/agentbox/service-gate
mkdir -p $N/hold $N/next && chmod 0700 $N
install -m 0755 /tmp/ntfy-2.14.0 $N/ntfy-2.14.0
rm /tmp/ntfy-2.14.0
env_() { u=$1; shift; mkdir -p /etc/systemd/system/$u.d; { echo '[Service]'; printf 'Environment=%s\n' "$@"; } > /etc/systemd/system/$u.d/50-service-gate.conf; }
env_ agentbox-rootd.service AGENTBOX_TEST_OS_PROTECTED=1 AGENTBOX_TEST_OS_HOLD=$N/hold
env_ agentbox-health.service AGENTBOX_TEST_OS_HOLD=$N/hold
env_ agentbox-boot-deadline.service AGENTBOX_BOOT_DEADLINE_SEC=$DEADLINE
env_ agentbox-reconcile.service AGENTBOX_TEST_OS_HOLD=/run/service-gate
echo "ExecStartPre=/bin/sh -c 'mkdir -p /run/service-gate; cp $N/next/* /run/service-gate/ 2>/dev/null || :'" >> /etc/systemd/system/agentbox-reconcile.service.d/50-service-gate.conf
# one line of state, in the format v=V. A release moves v=1 to its own, and can't read a later one than its own
if [ ! -e /usr/local/sbin/gate-tailscaled ]; then # after commit, the committed one is V=2
  cat > /usr/local/sbin/gate-tailscaled <<'D'
#!/bin/sh
set -e
V=1
f=/var/lib/tailscale/tailscaled.state
[ -e $f ] || echo "v=$V key=$(cat /proc/sys/kernel/random/uuid)" > $f
read -r v key < $f
case $v in
v=$V) ;;
v=1) echo "v=$V $key" > $f.new; mv $f.new $f ;;
*) echo "gate-tailscaled: this release writes v=$V, and can't read $v" >&2; exit 1 ;;
esac
exec sleep infinity
D
  chmod 0755 /usr/local/sbin/gate-tailscaled
fi
cat > /etc/systemd/system/tailscaled.service <<'U'
[Unit]
Description=Tailscale node agent (the gate's stand-in)
Wants=network-pre.target
After=network-pre.target NetworkManager.service systemd-resolved.service

[Service]
ExecStart=/usr/local/sbin/gate-tailscaled
Restart=on-failure
StateDirectory=tailscale
StateDirectoryMode=0700

[Install]
WantedBy=multi-user.target
U
cat > $N/users.py <<'P'
# users.py DIR: the schema of ntfy's user.db in DIR, then its users, grants and tokens, with no topic or token in clear
import hashlib, sqlite3, sys

d = sqlite3.connect("file:" + sys.argv[1] + "/user.db?mode=ro&immutable=1", uri=True)
h = lambda s: hashlib.sha256(s.encode()).hexdigest()[:16]
print("schema", d.execute("SELECT version FROM schemaVersion WHERE id = 1").fetchone()[0])
for r in d.execute("SELECT user, role FROM user ORDER BY user"):
    print("user", *r)
for u, topic, read, write in d.execute("SELECT u.user, a.topic, a.read, a.write FROM user_access a JOIN user u ON u.id = a.user_id ORDER BY 1, 2"):
    print("grant", u, h(topic), read, write)
for u, token in d.execute("SELECT u.user, t.token FROM user_token t JOIN user u ON u.id = t.user_id ORDER BY 1, 2"):
    print("token", u, h(token))
P
cat > $N/lib.sh <<'LIB'
cd /
M=/var/lib/agentbox B=$M/current/bin/agentbox N=$M/service-gate S=/.snapshots T=/run/agentbox-service-state/top
hold() { touch "/var/lib/agentbox/service-gate/hold/$1"; }
go() { rm "/var/lib/agentbox/service-gate/hold/$1"; }
nohold() { rm -f /var/lib/agentbox/service-gate/hold/* /var/lib/agentbox/service-gate/next/*; }
sq() { python3 -c "import sqlite3,sys; r=sqlite3.connect(\"file:\"+sys.argv[1]+\"?mode=ro\",uri=True).execute(sys.argv[2],sys.argv[3:]).fetchone(); print(\"\" if r is None else r[0])" $M/rootd.db "$@"; }
row() { sq "select state || ' ' || coalesce(reason, '') || ' ' || coalesce(result, '') from pending where id=?" "$(cat $N/$1)"; }
# within SECONDS CMD ARGS: until CMD succeeds, for at most SECONDS
within() { e=$(( $(date +%s) + $1 )); shift; until "$@"; do [ "$(date +%s)" -lt $e ] || return 1; sleep 1; done; }
is() { [ "$(row "$1")" = "$2" ]; }
# ends NAME SECONDS ROW: NAME's row ends as ROW within SECONDS
ends() { within $2 is "$1" "$3"; r=$?; echo "$1: $(row $1)"; return $r; }
lock() { sq "select op || ' ' || state from os_lock"; }
holds() { [ "$(lock)" = "$(cat $N/$1) $2" ]; } # holds NAME STATE: NAME's row has the OS lock, that far
bid() { cat /proc/sys/kernel/random/boot_id; }
running() { g=$(findmnt -no FSROOT /); echo "${g#/@}"; } # the booted generation
booted() { echo "agentbox-$(running)-$(uname -r)"; }
committed() { cat /bootpart/agentbox/committed; }
trial() { echo "agentbox-$(cat $N/m)-$(uname -r)"; } # the entry of the last change's trial
# gens: each generation on disk, by its boot dir or its subvolume
gens() { { ls /bootpart/agentbox/gens; btrfs subvolume list / | sed -n 's/.* path @\(gen-[0-9]*\)$/\1/p'; } | sort -u | xargs; }
jl() { journalctl --no-pager -o cat "$@"; }
# logged NAME TEXT: rootd said TEXT of NAME's row in this boot
logged() { jl -b -u agentbox-rootd.service | grep -qF "pending $(cat $N/$1): $2 ("; }
unarmed() { ge=$(grub-editenv /bootpart/grub/grubenv list) && ! echo "$ge" | grep '^next_entry=.' && [ ! -e $M/os/pending.json ]; }
# idle: nothing of an OS change is left: the lock is free, no unit builds or fetches, and no container of a build runs
idle() { [ -z "$(lock)" ] && [ -z "$(systemctl list-units --no-legend --plain 'osbuild-apply@*' 'osbuild-fetch@*' 'gen-*.scope')" ]; }
nofence() { $B quota check | grep '"fenced":false' && ! grep -v '^0$' /sys/fs/btrfs/*/qgroups/inconsistent; }
# change NAME [FLAG]: root's os apply of ntfy over itself, in the background, once the box takes one. NAME's row and its
# generation, m, are in $N
change() {
  within 300 idle && within 300 nofence || return 1
  gens > $N/gens; bid > $N/boot; : > $N/$1.out
  systemd-run --quiet --collect sh -c "exec $B os apply --reinstall --install ntfy ${2:-} > $N/$1.out 2>&1" && within 300 grep ' builds gen-' $N/$1.out || { cat $N/$1.out; return 1; }
  sed -n 's/^\(pnd_[0-9A-Z]*\) builds gen-.*/\1/p' $N/$1.out > $N/$1; sed -n 's/^pnd_.* builds \(gen-[0-9]*\)$/\1/p' $N/$1.out > $N/m
}
# nightly NAME: maint.run at 03:59 starts an os.update of ntfy, of which dpkg has an older version on record, and of all that
# the archive has newer. NTP and maint's own timer, which the new time would start, are off. NAME's row and m are in $N
nightly() {
  within 300 idle && within 300 nofence || return 1
  gens > $N/gens; bid > $N/boot
  mkdir -p /etc/systemd/system/agentbox-maint.timer.d && printf '%s\n' '[Timer]' OnCalendar= 'OnCalendar=2099-01-01' > /etc/systemd/system/agentbox-maint.timer.d/50-service-gate.conf &&
    systemctl daemon-reload && systemctl restart agentbox-maint.timer && timedatectl set-ntp false && timedatectl set-time "$(date -d "@$(( $(date +%s) + 86400 ))" +%F) 03:59:00" &&
    sed -i '/^Package: ntfy$/,/^$/s/^Version: .*/&~gate/' /var/lib/dpkg/status && $B maint > $N/$1.out || return 1
  cat $N/$1.out; sed -n 's/.*"op":"\(pnd_[0-9A-Z]*\)".*/\1/p' $N/$1.out > $N/$1; sq "select 'gen-' || gen from os_lock" > $N/m; [ -s $N/$1 ] && grep -q . $N/m
}
# plant [bad]: the built generation gets ntfy 2.14.0 and the stand-in's next release, and with bad a unit that fails
plant() {
  t=/run/service-gate-top; mkdir -p $t && mount -o subvolid=5 "$(findmnt -n -v -o SOURCE /)" $t || return 1
  g=$t/@$(cat $N/m)
  install -m 0755 $N/ntfy-2.14.0 $g/usr/bin/ntfy && sed -i 's/^V=1$/V=2/' $g/usr/local/sbin/gate-tailscaled && grep -x V=2 $g/usr/local/sbin/gate-tailscaled &&
    if [ "${1:-}" = bad ]; then
      printf '%s\n' '[Unit]' 'Description=gate: an update that is not healthy' '[Service]' 'Type=oneshot' 'ExecStart=/bin/false' > $g/etc/systemd/system/service-gate-bad.service &&
        ln -s ../service-gate-bad.service $g/etc/systemd/system/multi-user.target.wants/
    fi
  r=$?; sync; umount $t; return $r
}
users() { python3 $N/users.py "$1"; }
schema() { users "$1" | sed -n 's/^schema //p'; }
adduser() { NTFY_PASSWORD=service-gate runuser -u _ntfy -- ntfy user add --role=user "$1"; }
ro() { btrfs property get -ts "$1" ro | grep -x ro=true; }
uuid() { btrfs subvolume show "$1" | sed -n 's/^[[:space:]]*UUID:[[:space:]]*//p'; }
snaps() { ls -d $S/*-pre-gen-* 2>/dev/null; } # snapshots from before a trial, any
both() { systemctl is-active ntfy.service tailscaled.service | xargs; }
up2() { [ "$(both)" = "active active" ]; }
since() { systemctl show -P ActiveEnterTimestampMonotonic ntfy.service tailscaled.service | xargs; }
older() { [ "$(schema /var/lib/ntfy)" = 5 ] && grep '^v=1 ' /var/lib/tailscale/tailscaled.state && ! cmp -s $N/ntfy-2.14.0 /usr/bin/ntfy; } # the releases from before any change
# keep: ntfy's users, grants and tokens, and Tailscale's state, as a fallback must bring them back; same: they are so
keep() { users /var/lib/ntfy > $N/users && cp /var/lib/tailscale/tailscaled.state $N/state && cat $N/users $N/state; }
same() { users /var/lib/ntfy | diff $N/users - && cmp $N/state /var/lib/tailscale/tailscaled.state; }
# over NAME: NAME's row failed and nothing of it is left but its snapshots; the committed generation runs
over() { ends $1 300 "failed EFFECT_FAILED " && within 300 idle && unarmed && echo "$(gens)" && [ "$(gens)" = "$(cat $N/gens)" ] && [ "$(booted)" = "$(committed)" ]; }
# restored: both states from before the last trial are live, and what it left is in its failed copies
restored() {
  g=$(cat $N/m); ls $S
  same && users $S/ntfy-failed-$g > $N/failed && grep -x 'schema 6' $N/failed && grep '^user gate-trial ' $N/failed && grep '^v=2 ' $S/tailscale-failed-$g/tailscaled.state && ! ls -d $S/*.restore 2>/dev/null
}
# fellback WHY: the last boot was the trial, which health refused for WHY and the boot deadline ended
fellback() {
  jl -b -1 -u agentbox-health.service > $N/health; tail -n 30 $N/health
  grep -q "^agentbox: health: .*$1" $N/health && grep -qF "trial $(trial) not committed yet" $N/health &&
    jl -b -1 -u agentbox-boot-deadline.service | grep -F "$(trial) is not committed; rebooting into the committed generation"
}
# units [BUT]: every release unit with [Install] runs, and ntfy and tailscaled, unless its condition kept it out of this
# boot; BUT is not asked. No unit failed, and no job was dropped for an ordering cycle
units() {
  for u in $(grep -l '^\[Install\]' $M/current/systemd/* | sed 's|.*/||') ntfy.service tailscaled.service; do
    [ "$u" != "${1:-}" ] && ! systemctl is-active -q $u || continue
    [ "$(systemctl show -P ConditionResult $u)" = no ] && [ "$(systemctl show -P ConditionTimestampMonotonic $u)" != 0 ] && continue
    echo "$u is $(systemctl is-active $u)"; return 1
  done
  ! systemctl --failed --no-legend --plain | grep . && ! jl -b | grep -i 'ordering cycle'
}
# limit: the live subvolume of ntfy has its 256 MiB limit; limits: and it holds, and the qgroups are consistent
limit() {
  btrfs filesystem sync $M; q=0/$(btrfs inspect-internal rootid /var/lib/ntfy)
  l=$(btrfs --format=json qgroup show -p -r -e $M | python3 -c "import json,sys; print([q[\"max_exclusive\"] for q in json.load(sys.stdin)[\"qgroup-show\"] if q[\"qgroupid\"]==sys.argv[1]])" $q)
  echo "qgroup $q: max exclusive $l"; [ "$l" = "[$((256 << 20))]" ]
}
limits() {
  limit || return 1
  o=$(runuser -u _ntfy -- dd if=/dev/urandom of=/var/lib/ntfy/gate-fill bs=1M count=300 conv=fsync 2>&1); rm -f /var/lib/ntfy/gate-fill; echo "$o"
  echo "$o" | grep -q "Disk quota exceeded" && within 300 nofence
}
# waits: a health run now finds the trial healthy, and holds its commit
waits() { systemctl start agentbox-health.service; jl -b -u agentbox-health.service | tail -n 3 | grep -F "trial $(trial) is healthy and held"; }
# held STEP: reconcile waits before STEP of a restore
held() { jl -b -u agentbox-reconcile.service | grep -F "reconcile holds before $1 ("; }
LIB
. $N/lib.sh
systemctl daemon-reload
systemctl enable --now tailscaled.service
systemctl restart agentbox-rootd.service agentboxd.service
$B maint | tee /dev/stderr | grep -q '"lists":"refreshed"'
sync # a power cut must not lose the drop-ins
EOF
}
up() { running || start; b=none; wait_boot 900 || die "no SSH (see $VM/boot-*.log)"; setup; }

# fall CHANGE [STEP]: a change named fall, by the helper CHANGE, that brings the update and a unit that fails. The box reboots
# into its trial by itself, and falls back at the boot deadline. With STEP, reconcile in the boot after waits before that
# step of the restore.
fall() {
  { echo "how=$1"; cat <<'EOF'; } | vcheck "  ... the change is built; nothing is stopped yet, and nothing is armed"
hold stop; $how fall && within 1200 logged fall "holds before stop" && up2 && unarmed && ! snaps
EOF
  shift
  vcheck "  ... the built generation gets ntfy 2.14.0, the stand-in's next release and a unit that fails" <<'EOF'
plant bad && go stop
EOF
  wait_boot 900 || die "the change's reboot step rebooted nothing"
  vcheck "  ... the box rebooted into the trial by itself, where user.db moved to schema 6 and Tailscale's state too; both services run, and only the gate's unit failed" <<'EOF'
booted; [ "$(booted)" = "$(trial)" ] && [ "$(schema /var/lib/ntfy)" = 6 ] && grep '^v=2 ' /var/lib/tailscale/tailscaled.state && within 60 up2 &&
  systemctl --failed --no-legend --plain | tee /dev/stderr | awk '{u = u $1} END {exit u != "service-gate-bad.service"}'
EOF
  vcheck "  ... both snapshots are read-only and have the states from before the trial" <<'EOF'
g=$(cat $N/m); ls $S; ro $S/ntfy-pre-$g && ro $S/tailscale-pre-$g && users $S/ntfy-pre-$g | diff $N/users - && cmp $N/state $S/tailscale-pre-$g/tailscaled.state
EOF
  vcheck "  ... rootd stopped both services before their snapshots, and had both snapshots before the arm" <<'EOF'
jl -b -1 | awk '/: holds before stop \(/ {s = t = d = 0} /^Stopped (ntfy|tailscaled)\.service/ {s++; print} /^os: snapshot (ntfy|tailscale)-pre-gen-/ {t += s == 2 ? 1 : -9; print} /^os: boot once: / {d = t == 2; print} END {exit !d}'
EOF
  vcheck "  ... a user is added in the trial" <<EOF
adduser gate-trial && users /var/lib/ntfy | grep '^user gate-trial ' && { [ -z "${1:-}" ] || touch $N/next/${1:-}; } && sync
EOF
  if [ -n "${1:-}" ]; then wait_ssh $((DEADLINE + 900)); else wait_boot $((DEADLINE + 900)); fi || die "the boot deadline never rebooted the trial"
}

# cut_at STEP[+synced] NAME: from the disk in the snapshot cuts, the restore goes on until STEP, and the power is cut there,
# with +synced once the disk has all that came before it. The next boot must end the restore.
cut_at() {
  p=${1%+synced} s=${1#"${1%+synced}"}
  off
  qemu-img snapshot -a cuts "$VM/disk.qcow2" || die "cuts: could not go back to the disk from before the restore"
  start
  b=none; wait_ssh 900 || die "cut at $1: no SSH"
  { echo "p=$p s=$s"; cat <<'EOF'; } | vcheck "cut before $1 ($2): the restore waits there"
within 300 held ntfy-record && rm $N/next/ntfy-record && sync && touch /run/service-gate/$p || exit 1
[ $p = ntfy-record ] || rm /run/service-gate/ntfy-record
within 120 held $p && { [ -z "$s" ] || btrfs filesystem sync $T; }
EOF
  want= # once the exchange is on disk, no later run may swap again
  case $1 in *-move+synced|*-mount) want=$(box "uuid $T/@var_lib_${p%-*}") || :; [ -n "$want" ] || log "FAIL   ... the exchange was made" ;; esac
  c=$(find "$VM" -maxdepth 1 -name 'boot-*.log' | sort | tail -n 1); at=$(( $(wc -c <"$c") + 1 )) # one console log for each vm.sh boot
  hack/vm.sh cut
  wait_boot 900 || die "cut at $1: no SSH after the cut"
  tail -c "+$at" "$c" | LC_ALL=C tr -d '\r\000' > "$VM/cut.console"
  if [ "$(LC_ALL=C grep -ac '\] Linux version ' "$VM/cut.console")" = 1 ] && ! LC_ALL=C grep -aE 'emergency\.(service|target)' "$VM/cut.console" >>"$LOG"; then
    log "PASS   ... the next boot is the first after the cut, and reaches no emergency mode"
  else log "FAIL   ... the next boot is the first after the cut, and reaches no emergency mode"; fi
  { echo "want=$want d=/var/lib/${p%-*}"; cat <<'EOF'; } | vcheck "  ... both states from before the trial are live, the trial's are in the failed copies${want:+, and nothing was swapped twice}"
restored && uuid $d && { [ -z "$want" ] || [ "$(uuid $d)" = "$want" ]; }
EOF
  vcheck "  ... the row ends failed, every agentbox unit runs, and ntfy's subvolume has its limit" <<'EOF'
over fall && within 60 units && limit
EOF
}

for s; do case $s in
install)
  hack/gate.sh none "$BOOT" >>"$LOG" 2>&1 || die "hack/gate.sh none failed; see $VM/gate-$G.txt"
  log "PASS install: hack/gate.sh none (install, release pipeline, firstboot, reconcile, no failed units)" ;;
fallback)
  up
  vcheck "fallback: ntfy 2.11 with user.db at schema 5 and a user of the gate's, and the older stand-in, run" <<'EOF'
nohold; within 60 up2 && older && { users /var/lib/ntfy | grep '^user gate-before ' || adduser gate-before; } && keep
EOF
  vcheck "rootd killed after the stop: the change is built, and both services still run" <<'EOF'
hold stop; hold snapshots; change killed && within 900 logged killed "holds before stop" && up2 && [ ! -e $M/os/stopped.json ]
EOF
  vcheck "  ... rootd stops both, and its note names them; no snapshot is there yet" <<'EOF'
go stop; within 120 logged killed "holds before snapshots"; r=$?; both; cat $M/os/stopped.json; [ $r = 0 ] && [ "$(both)" = "inactive inactive" ] && ! snaps &&
  grep -F "{\"bootId\":\"$(bid)\",\"units\":[\"ntfy.service\",\"tailscaled.service\"]}" $M/os/stopped.json
EOF
  vcheck "  ... rootd killed: its next start starts both, and the row ends failed EFFECT_FAILED" <<'EOF'
systemctl kill -s KILL agentbox-rootd.service; within 120 up2; up=$?; both; go snapshots; over killed && exit $up; exit 1
EOF
  vcheck "  ... with no reboot, no snapshot and no note left, both states as before, and every agentbox unit active" <<'EOF'
[ "$(bid)" = "$(cat $N/boot)" ] && ! snaps && [ ! -e $M/os/stopped.json ] && same && within 60 units
EOF
  vcheck "a snapshot that fails: Tailscale's name is taken, and the row ends failed EFFECT_FAILED" <<'EOF'
hold stop; change nosnap && within 900 logged nosnap "holds before stop" && echo gate > $S/tailscale-pre-$(cat $N/m) && go stop && over nosnap
EOF
  vcheck "  ... ntfy's snapshot was taken and deleted, and both services run again, with no reboot" <<'EOF'
g=$(cat $N/m); rm $S/tailscale-pre-$g; jl -b -u osbuild-apply@$g.service > $N/unit; grep -x "os: snapshot ntfy-pre-$g" $N/unit && grep -x "os: delete ntfy-pre-$g" $N/unit &&
  ! snaps && within 60 up2 && same && [ ! -e $M/os/stopped.json ] && [ "$(bid)" = "$(cat $N/boot)" ]
EOF
  log "PLAN-10: the change that moves ntfy's schema and fails health"
  fall change
  vcheck "PLAN-10: health refused the trial for its failed unit, and the boot deadline fell back" <<'EOF'
fellback "system is degraded, not running"
EOF
  vcheck "PLAN-10: user.db is at schema 5 with the users from before the trial, and the failed copy at 6 with the trial's; Tailscale's state the same way" <<'EOF'
older && restored
EOF
  vcheck "PLAN-10: the row ends failed EFFECT_FAILED, and every agentbox unit is active, ntfy and tailscaled too" <<'EOF'
over fall && within 60 units
EOF
  vcheck "PLAN-10: the 256 MiB limit holds on the restored subvolume, and the qgroups are consistent" <<'EOF'
limits
EOF
  vcheck "a trial-boot snapshot that fails: the --no-reboot change is armed, with no service stopped and no snapshot" <<'EOF'
since > $N/since; change noreboot --no-reboot && within 900 holds noreboot armed && [ "$(since)" = "$(cat $N/since)" ] && ! snaps && plant && echo gate > $S/tailscale-pre-$(cat $N/m) && sync
EOF
  reboot_vm
  wait_boot 900 || die "the --no-reboot change: no SSH after the reboot"
  vcheck "  ... the trial took ntfy's in its own boot, before ntfy migrated user.db" <<'EOF'
g=$(cat $N/m); [ "$(booted)" = "$(trial)" ] && ro $S/ntfy-pre-$g && users $S/ntfy-pre-$g | diff $N/users - && [ "$(schema /var/lib/ntfy)" = 6 ]
EOF
  vcheck "  ... tailscaled stays down for the one it still owes, and its state is as before" <<'EOF'
systemctl is-active tailscaled.service && exit 1
jl -b -u agentbox-reconcile.service | grep "ALERT: the state of a packaged service is not what this boot needs, so it stays down: tailscale: " &&
  jl -b -u tailscaled.service | grep -m 1 "tailscaled.service stays down: it owes a snapshot of its state from before the trial, $(trial)" && cmp $N/state /var/lib/tailscale/tailscaled.state
EOF
  wait_boot $((DEADLINE + 900)) || die "the --no-reboot change: the boot deadline never rebooted the trial"
  vcheck "  ... health refused the trial for it, and the boot deadline fell back, with both states as before" <<'EOF'
g=$(cat $N/m); rm $S/tailscale-pre-$g; fellback "tailscaled.service stays down" && older && same && [ "$(schema $S/ntfy-failed-$g)" = 6 ] && [ ! -e $S/tailscale-failed-$g ] && over noreboot && within 60 units
EOF
  vcheck "a user.db that ntfy can't open: the committed ntfy 2.11 gets the failed trial's, at schema 6" <<'EOF'
systemctl stop ntfy.service && cp -p /var/lib/ntfy/user.db $N/user.db && cat $S/ntfy-failed-$(cat $N/m)/user.db > /var/lib/ntfy/user.db && [ "$(schema /var/lib/ntfy)" = 6 ]
EOF
  reboot_vm
  wait_boot 900 || die "the user.db that ntfy can't open: no SSH after the reboot"
  vcheck "  ... after a reboot ntfy alone stays down, and says why; reconcile and every other unit are active" <<'EOF'
both; jl -b -u agentbox-reconcile.service | grep "ALERT: ntfy stays down: " && within 60 units ntfy.service && [ "$(both)" = "activating active" ] &&
  jl -b -u ntfy.service | grep -m 1 "ntfy.service stays down: its setup did not end well in this boot"
EOF
  vcheck "  ... with its own user.db back, the next reconcile brings ntfy up" <<'EOF'
cat $N/user.db > /var/lib/ntfy/user.db && $B reconcile && within 60 units && same
EOF
  ;;
cuts)
  up
  vcheck "cuts: ntfy 2.11 with user.db at schema 5 and a user of the gate's, and the older stand-in, run" <<'EOF'
nohold; within 60 up2 && older && { users /var/lib/ntfy | grep '^user gate-before ' || adduser gate-before; } && keep
EOF
  fall change ntfy-record
  vcheck "  ... the boot after the deadline is the committed generation's, and waits before the restore's first step" <<'EOF'
within 300 held ntfy-record && [ "$(booted)" = "$(committed)" ] && [ "$(schema /var/lib/ntfy)" = 6 ] && [ -e $M/os/pending.json ]
EOF
  vcheck "  ... only root reaches the restore's own mount of the btrfs top level" <<'EOF'
[ -d $T/@snapshots ] && runuser -u nobody -- test -d ${T%/*} && ! runuser -u nobody -- test -d $T/@snapshots
EOF
  off
  qemu-img snapshot -d cuts "$VM/disk.qcow2" 2>/dev/null || : # an earlier run's
  qemu-img snapshot -c cuts "$VM/disk.qcow2" || die "cuts: could not snapshot the disk"
  cut_at ntfy-record "nothing is done"
  cut_at ntfy-unmount "the UUIDs are recorded"
  cut_at ntfy-copy "the state dir is unmounted"
  cut_at ntfy-exchange "the writable copy is made: just before the exchange"
  cut_at ntfy-move "just after the exchange"
  cut_at ntfy-move+synced "after the exchange, which is on disk"
  cut_at ntfy-mount "the failed copy has its name"
  cut_at tailscale-exchange "ntfy's restore is done: just before Tailscale's exchange"
  cut_at tailscale-move+synced "after Tailscale's exchange, which is on disk"
  cut_at tailscale-mount "Tailscale's failed copy has its name"
  off
  qemu-img snapshot -d cuts "$VM/disk.qcow2" || die "cuts: could not delete the snapshot of the disk" ;;
commit)
  up
  vcheck "commit: the older releases run, and health's commit is held; the --no-reboot change is armed" <<'EOF'
nohold; hold commit; within 60 up2 && older && change kept --no-reboot && within 900 holds kept armed && plant
EOF
  reboot_vm
  wait_boot 900 || die "commit: no SSH after the reboot"
  vcheck "  ... the trial took both snapshots in its own boot, before either service started" <<'EOF'
g=$(cat $N/m); [ "$(booted)" = "$(trial)" ] && [ "$(schema $S/ntfy-pre-$g)" = 5 ] && [ "$(schema /var/lib/ntfy)" = 6 ] && grep '^v=1 ' $S/tailscale-pre-$g/tailscaled.state && grep '^v=2 ' /var/lib/tailscale/tailscaled.state && within 60 up2 &&
  jl -b | awk '/^os: snapshot (ntfy|tailscale)-pre-gen-/ {t++; print} /^Start(ing|ed) (ntfy|tailscaled)\.service/ {if (t != 2) bad = 1; n++; print} END {exit bad || n < 2}'
EOF
  vcheck "  ... health finds it healthy; from now on the commit can delete no snapshot" <<'EOF'
mkdir -p /run/service-gate-bin /run/systemd/system/osbuild-apply@.service.d
cat > /run/service-gate-bin/btrfs <<'P'
#!/bin/sh
case "$*" in "subvolume delete "*-pre-gen-*) echo "the gate deletes no snapshot" >&2; exit 1 ;; esac
exec /usr/bin/btrfs "$@"
P
chmod 0755 /run/service-gate-bin/btrfs
printf '%s\n' '[Service]' 'Environment=PATH=/run/service-gate-bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin' > /run/systemd/system/osbuild-apply@.service.d/60-service-gate.conf
systemctl daemon-reload; within 120 waits
EOF
  vcheck "  ... released, the trial commits, and the row ends executed, with both snapshots still there" <<'EOF'
g=$(cat $N/m); go commit; systemctl start agentbox-health.service; ends kept 240 "executed  {\"gen\":${g#gen-}}" && [ "$(committed)" = "$(trial)" ] && within 300 idle && unarmed; r=$?
jl -b -u osbuild-apply@$g.service | tail -n 30; ls $S; [ $r = 0 ] && [ -d $S/ntfy-pre-$g ] && [ -d $S/tailscale-pre-$g ]
EOF
  vcheck "  ... with one ALERT and one alert to ntfy that they are left" <<'EOF'
jl -b -u osbuild-apply@$(cat $N/m).service | grep -F "not all of" > $N/alerts; cat $N/alerts
[ "$(grep -cF "agentbox: ALERT: $(trial) is committed, but not all of its service snapshots went: " $N/alerts)" = 1 ] && [ "$(grep -c "^agentbox: alert sent: the new generation is committed" $N/alerts)" = 1 ]
EOF
  vcheck "  ... both services are stopped, and the SHA-256 of user.db and tailscaled.state is taken" <<'EOF'
systemctl stop ntfy.service tailscaled.service && sha256sum /var/lib/ntfy/user.db /var/lib/tailscale/tailscaled.state | tee $N/sums && [ "$(wc -l < $N/sums)" = 2 ]
EOF
  for k in first second; do
    reboot_vm
    wait_boot 900 || die "commit: no SSH after the $k reboot"
    vcheck "  ... after the $k reboot, with both snapshots still there, both files are byte-identical, and every agentbox unit is active" <<'EOF'
[ "$(booted)" = "$(committed)" ] && within 60 units && sha256sum -c $N/sums && snaps
EOF
  done
  vcheck "the next build deletes both, and all failed copies but the newest of each service; a name it does not know stays" <<'EOF'
for n in ntfy-failed-gen-1 ntfy-failed-gen-2 tailscale-failed-gen-1 ntfy-pre-gen-01; do [ -e $S/$n ] || btrfs subvolume create $S/$n || exit 1; done
for s in ntfy tailscale; do ls -d $S/$s-failed-gen-* | sort -V | tail -n 1; done > $N/newest
hold stop; change later && within 900 logged later "holds before stop"; r=$?; ls $S; [ $r = 0 ] && ls -d $S/*-failed-gen-* | sort | diff $N/newest - && ! ls -d $S/*-pre-gen-[1-9]* && [ -d $S/ntfy-pre-gen-01 ]
EOF
  vcheck "  ... rootd restarted, that change ends failed, and every agentbox unit is active" <<'EOF'
systemctl restart agentbox-rootd.service agentboxd.service; go stop; btrfs subvolume delete $S/ntfy-pre-gen-01; over later && within 60 units
EOF
  ;;
phone)
  up
  vcheck "phone: the committed ntfy is 2.14.0, with user.db at schema 6" <<'EOF'
nohold; cmp $N/ntfy-2.14.0 /usr/bin/ntfy && [ "$(schema /var/lib/ntfy)" = 6 ] && [ "$(booted)" = "$(committed)" ] && within 60 up2
EOF
  if hack/phone-gate.sh serve >>"$LOG" 2>&1; then r=PASS; else r=FAIL; fi
  cat "$VM/phone-gate.txt" >>"$OUT"
  log "$r phone: hack/phone-gate.sh serve, --rotate-token included" ;;
update)
  up
  vcheck "update: ntfy 2.11 with user.db at schema 5 and a user of the gate's, and the older stand-in, run" <<'EOF'
nohold; within 60 up2 && older && { users /var/lib/ntfy | grep '^user gate-before ' || adduser gate-before; } && keep
EOF
  vcheck "  ... boxadmin's update policy delta waits for an approver's signature" <<'EOF'
runuser -u boxadmin -- $B os update-policy --policy delta > $N/policy.out 2>&1; cat $N/policy.out
sed -n "s/^\(pnd_[0-9A-Z]*\) waits for an approver's signature: .*/\1/p" $N/policy.out > $N/policy; [ -s $N/policy ]
EOF
  approve policy
  log "a nightly os.update, which nobody signs, moves ntfy's schema and fails health"
  fall nightly
  vcheck "  ... health refused the trial for its failed unit, and the boot deadline fell back" <<'EOF'
fellback "system is degraded, not running"
EOF
  vcheck "  ... user.db is at schema 5 with the users from before the trial, and the failed copy at 6 with the trial's; Tailscale's state the same way" <<'EOF'
older && restored
EOF
  vcheck "  ... the row ends failed EFFECT_FAILED, every agentbox unit is active, ntfy and tailscaled too, and the 256 MiB limit holds" <<'EOF'
over fall && within 60 units && limits
EOF
  ;;
*) die "unknown scenario $s (install, fallback, cuts, commit, phone or update)" ;;
esac; done
echo 'systemctl poweroff' | root >/dev/null 2>&1 || :
while running; do sleep 2; done # a gate run next on this disk must not find the box still shutting down
grep -q '^[0-9:]* FAIL' "$OUT" && { echo "service-state gate: FAIL; see $OUT"; exit 1; }
grep -q 'ABORT' "$OUT" && exit 1
echo "service-state gate: all checks passed"
