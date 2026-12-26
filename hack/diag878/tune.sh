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
  for b in /sys/class/bdi/btrfs-*; do echo 0 > $b/strict_limit; echo 100 > $b/max_ratio; done
  if [ -f /run/d878/gap.pid ]; then g=$(cat /run/d878/gap.pid); kill -INT $g || :; i=0; while [ -d /proc/$g ] && [ $i -lt 20 ]; do sleep 0.5; i=$((i+1)); done; cat /run/d878/gap.txt; rm -f /run/d878/gap.*; fi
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
# strict MIB [BG]: at most MIB of unwritten data of the box's filesystem, by its own limit: the kernel counts that one exactly,
# also for a memory cgroup, whose part of vm.dirty_bytes it compares with counters up to 2 s old. BG: vm.dirty_background_ratio
strict() { [ -z "${2:-}" ] || vm dirty_background_ratio $2; for b in /sys/class/bdi/btrfs-*; do echo $(($1 << 20)) > $b/max_bytes; echo 1 > $b/strict_limit; echo "$b $(cat $b/max_bytes) $(cat $b/max_ratio_fine)"; done; }
# statflush: the memory cgroups' counters are brought up to date 20 times a second
statflush() { bg sh -c 'while :; do cat /sys/fs/cgroup/memory.stat > /dev/null; sleep 0.05; done'; }
# gaps: what the writer (fio) sleeps in for 50 ms or more, and what the kernel compared when it made it pause that long
gaps() {
  cat > /run/d878/gap.bt <<'B'
tracepoint:sched:sched_switch /comm == "fio" && args.prev_state/ { @o[tid] = nsecs; @k[tid] = kstack(9); }
tracepoint:sched:sched_switch /@o[args.next_pid]/ {
  $d = nsecs - @o[args.next_pid];
  if ($d > 50000000) { @slept_ms[@k[args.next_pid]] = sum($d / 1000000); @times[@k[args.next_pid]] = count(); }
  delete(@o, args.next_pid); delete(@k, args.next_pid); }
tracepoint:writeback:balance_dirty_pages /comm == "fio" && args.pause >= 50/ {
  @pauses = count();
  if (@n < 60) { @n++; printf("PAUSE %llu ms: limit %lu dirty %lu wb_dirty %lu (KiB) rate %lu task %lu KB/s paused %lu pause %ld ms\n", nsecs / 1000000, args.limit * 4, args.dirty * 4, args.wb_dirty * 4, args.dirty_ratelimit, args.task_ratelimit, args.paused, args.pause); } }
END { clear(@o); clear(@k); clear(@n); }
B
  LD_LIBRARY_PATH=/opt/bt/lib /opt/bt/bpftrace -o /run/d878/gap.txt /run/d878/gap.bt > /dev/null 2>&1 & echo $! > /run/d878/gap.pid; sleep 6
}
