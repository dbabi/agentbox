#!/bin/sh
# run.sh CACHE PLAN: boots the installed VM with its disk in QEMU's cache mode CACHE and does PLAN's runs.
# A line of PLAN: NAME gate|loop|hog|direct|none|speed SECONDS INTERVAL trace|- MB/s [tuning, run on the VM as root before the run]
# MB/s: the VM's disk writes no faster than that, 0: as fast as it can. speed: speed.sh on the box's disk, and on a
# second one that is in the runner's RAM. FAST=1 attaches that one.
set -eu
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
cd "$ROOT"
export D878_CACHE=$1
PLAN=$2 VM="$ROOT/.vm" S=hack/diag878 O=${OUT:-d878-out}
mkdir -p "$O"
root() { { echo x; cat; } | hack/vm.sh ssh 'sudo -S -p "" sh -s'; }
put() { hack/vm.sh ssh "cat > /tmp/$2" < "$1"; }
get() { echo "cat $1" | root > "$2"; }
# HOSTCACHE=MIB: the runner takes at most MIB of the VM's writes ahead of its disk and starts to write them at once, as a
# disk with a volatile cache of that size does
[ -z "${HOSTCACHE:-}" ] || sudo sysctl -w vm.dirty_background_bytes=4194304 vm.dirty_bytes=$((HOSTCACHE << 20)) vm.dirty_writeback_centisecs=20
[ -z "${FAST:-}" ] || { truncate -s 6G /dev/shm/fast.raw; export D878_FAST=/dev/shm/fast.raw; }
hack/vm.sh boot > "$O/boot.log" 2>&1 &
i=0; until hack/vm.sh ssh true 2>/dev/null; do i=$((i+1)); [ $i -lt 100 ] || { echo "no SSH"; exit 1; }; sleep 3; done
sed -n '/^clearrec() {/,/^}/p' hack/pending-gate/lib.sh > "$O/clearrec.sh"
put "$O/clearrec.sh" clearrec.sh
for f in load.py trace.bt analyze.py tune.sh pace.py speed.sh probe.py; do put $S/$f $f; done
# bpftrace and fio with the runner's own libraries: it runs the same Ubuntu release, and the box installs nothing
rm -rf bt && mkdir -p bt/lib
for b in bpftrace fio; do p=$(command -v $b); cp "$p" bt/; ldd "$p" | awk '$3 ~ /^\// {print $3}' | while read -r l; do cp -L "$l" bt/lib/; done; done
tar -czf bt.tgz bt && put bt.tgz bt.tgz && rm -rf bt bt.tgz
echo 'mkdir -p /run/d878 && mount -t tmpfs -o size=500m d878 /run/d878 && tar -xzf /tmp/bt.tgz -C /opt && rm /tmp/bt.tgz && uname -r && cat /sys/kernel/security/lockdown
. /tmp/tune.sh; show; ls /sys/kernel/debug/block/$D/rqos/wbt 2>&1 | tr "\n" " "; cat /proc/sys/vm/dirty_ratio; findmnt -no SOURCE,OPTIONS /var/lib/agentbox; lsblk -o NAME,TYPE,FSTYPE,ROTA,SCHED,RQ-SIZE,MODEL; free -m | sed -n 2p' | root
[ -z "${FAST:-}" ] || echo 'd=$(lsblk -dno NAME,SERIAL | awk "/FAST0/ {print \$1}"); mkfs.btrfs -q -f /dev/$d && mkdir -p /mnt/fast && mount -o compress=zstd:1,noatime /dev/$d /mnt/fast && chmod 1777 /mnt/fast && lsblk -o NAME,SIZE,MOUNTPOINTS' | root
echo "== the runner's disk under .vm"; lsblk -o NAME,TYPE,ROTA,SCHED,RQ-SIZE,MODEL | grep -v loop; df -h .vm | tail -1
# 2/0's room, as stage fill has it
FILL='M=/var/lib/agentbox F=$M/git/d878/filler
qg() { btrfs --format=json qgroup show -p -r -e $M | python3 -c "import json,sys; r=[q for q in json.load(sys.stdin)[\"qgroup-show\"] if q[\"qgroupid\"]==sys.argv[1]]; print(r[0][sys.argv[2]])" "$1" "$2"; }
room() { btrfs filesystem sync $M >/dev/null && echo $(( $(qg 2/0 max_referenced) - $(qg 2/0 referenced) )); }
asgit() { runuser -u agentbox-git -- "$@"; }'
grep -v '^#' "$PLAN" | while read -r name mode secs every trace mbs tuning; do
  [ -n "$name" ] || continue
  hack/vm.sh slow $((mbs * 1000000)) < /dev/null
  echo "::group::$name"
  { printf '%s\n' "$FILL"; echo "MODE=$mode NAME=$name SECS=$secs EVERY=$every TRACE=$trace OPTS="; echo 'tuning() { :'; printf '%s\n' "$tuning"; echo '}'; cat <<'X'; } > "$O/run.guest"
. /tmp/tune.sh; . /tmp/speed.sh; reset; tuning; show
if [ $MODE = oom ]; then oom $NAME; reset; exit 0; fi
if [ $MODE = speed ]; then speed $NAME; [ ! -d /mnt/fast ] || WHERE=/mnt/fast speed $NAME-fast; reset; exit 0; fi
if [ $MODE = gate ]; then
  asgit mkdir -p -m 0700 $M/git/d878; n=$(( $(room) - (1 << 30) )); [ $n -le 0 ] || asgit fallocate -l $n $F; echo "room $(room)"
else rm -f $F; fi
rm -rf /var/tmp/d878; sync; sleep 3
P=
if [ $TRACE = trace ]; then
  LD_LIBRARY_PATH=/opt/bt/lib /opt/bt/bpftrace -B line -o /run/d878/$NAME.trace /tmp/trace.bt $(systemctl show -P MainPID agentbox-auditd.service) > /run/d878/bt.log 2>&1 &
  P=$!; i=0; until grep -q '^T0' /run/d878/$NAME.trace 2>/dev/null; do i=$((i+1)); [ $i -lt 60 ] || { cat /run/d878/bt.log; break; }; sleep 0.5; done
fi
D878_PROBE=1 python3 /tmp/load.py $NAME $SECS $EVERY $MODE -- $OPTS
[ -z "$P" ] || { kill -INT $P; wait $P; }
rm -f $F; rm -rf $M/git/d878/fill.git/objects/??; reset
chmod 0644 /run/d878/$NAME.*; ls -la /run/d878 | tail -n +2 | awk '{print $5, $9}' | tr '\n' ' '
X
  python3 $S/host.py "$O/$name.host.json" & HP=$!
  root < "$O/run.guest" 2>&1 | grep -v 'delete(@\|~~~\|WARNING: Return' | tee -a "$O/out.log"
  kill $HP; wait $HP || :
  case $mode in speed|oom) echo "::endgroup::"; grep -h "SPEED\|OOM" "$O/out.log" | tail -12; continue ;; esac
  get "/run/d878/$name.json" "$O/$name.json"
  t=-; if [ "$trace" = trace ]; then get "/run/d878/$name.trace" "$O/$name.trace"; t=$O/$name.trace; fi
  echo "rm -f /run/d878/$name.*" | root
  echo "::endgroup::"
  python3 $S/analyze.py "$O/$name.json" $t 0.25 "$O/$name.host.json" > "$O/$name.txt" 2>&1 || :
  sed -n '/^ALL/,$p' "$O/$name.txt"
done
echo 'systemctl poweroff' | root || :
sleep 5
