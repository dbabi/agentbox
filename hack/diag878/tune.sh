# tune.sh: sourced on the VM as root. reset: the settings the box has today. The other functions are candidates.
D=$(lsblk -snlo NAME,TYPE "$(findmnt -no SOURCE /var/lib/agentbox | sed 's/\[.*//')" | awk '$2 == "disk" {print $1}') # below dm-crypt too
export D878_DISK=$D
Q=/sys/block/$D/queue DEV=$(cat /sys/block/$D/dev) CG=/sys/fs/cgroup A=agentbox-auditd.service OPTS=
[ -f /run/d878/defaults ] || { mkdir -p /run/d878; for f in scheduler nr_requests max_sectors_kb wbt_lat_usec; do
  v=$(cat $Q/$f); [ $f != scheduler ] || v=$(echo "$v" | sed 's/.*\[\(.*\)\].*/\1/'); echo "$f $v"; done > /run/d878/defaults; }
vm() { echo "$2" > /proc/sys/vm/$1; }
prio() { for t in /proc/$(systemctl show -P MainPID $A)/task/*; do ionice -c "$1" -p "${t##*/}" 2>/dev/null || :; done; }
bg() { "$@" >> /run/d878/bg.log 2>&1 & echo $! >> /run/d878/bg.pids; }
reset() {
  if [ -f /run/d878/bg.pids ]; then for p in $(cat /run/d878/bg.pids); do kill $p 2>/dev/null || :; done; rm -f /run/d878/bg.pids; tail -3 /run/d878/bg.log; rm -f /run/d878/bg.log; fi
  [ ! -f $CG/io.cost.qos ] || echo "$DEV enable=0" > $CG/io.cost.qos 2>/dev/null || :
  while read -r f v; do echo "$v" > $Q/$f || echo "reset $f $v failed"; done < /run/d878/defaults
  vm dirty_background_bytes 0; vm dirty_bytes 0; vm dirty_background_ratio 10; vm dirty_ratio 20
  prio 0
}
show() { grep -s . $Q/scheduler $Q/nr_requests $Q/max_sectors_kb $Q/wbt_lat_usec $Q/write_cache $Q/fua $Q/rotational /proc/sys/vm/dirty_bytes /proc/sys/vm/dirty_background_bytes | sed 's#/sys/block/##; s#/proc/sys/##' | tr '\n' ' '; echo; }
# dirty MIB: at most MIB of unwritten data on the box, writeback from half of it on
dirty() { vm dirty_background_bytes $(($1 << 19)); vm dirty_bytes $(($1 << 20)); }
nr() { echo "$1" > $Q/nr_requests; }
# rt: mq-deadline, and auditd in the realtime I/O class
rt() { echo mq-deadline > $Q/scheduler; prio 1; }
bfq() { modprobe bfq && echo bfq > $Q/scheduler; }
# iocost MS: io.cost with a latency target of MS for reads and writes
iocost() { echo "+io" > $CG/cgroup.subtree_control; echo "$DEV enable=1 ctrl=user rpct=90.00 rlat=$(($1 * 1000)) wpct=90.00 wlat=$(($1 * 1000)) min=1.00 max=10000.00" > $CG/io.cost.qos; cat $CG/io.cost.qos $CG/io.cost.model; }
# canary MS EVERY: the writeback throttle's target is MS, and a small read every EVERY s shows it the disk's latency
canary() { echo $(($1 * 1000)) > $Q/wbt_lat_usec; bg python3 /tmp/pace.py canary /dev/$D "$2"; }
# pace MS FLOOR: the limit on unwritten data follows the disk's speed: MS of it, FLOOR MiB at least
pace() { bg python3 /tmp/pace.py pace "$1" "$2"; }
# flusher MIB: the disk's cache is flushed after every MIB written
flusher() { bg python3 /tmp/pace.py flush /dev/$D "$1"; }
