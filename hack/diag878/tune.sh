# tune.sh: sourced on the VM as root. reset: the settings the box has today. tune NAME: one candidate.
D=${D878_DISK:-$(ls /sys/block | grep -E '^(nvme|sd|vd)' | head -1)} Q=/sys/block/${D878_DISK:-$(ls /sys/block | grep -E '^(nvme|sd|vd)' | head -1)}/queue
[ -f /run/d878/defaults ] || { mkdir -p /run/d878; for f in scheduler nr_requests max_sectors_kb wbt_lat_usec; do
  v=$(cat $Q/$f); [ $f != scheduler ] || v=$(echo "$v" | sed 's/.*\[\(.*\)\].*/\1/'); echo "$f $v"; done > /run/d878/defaults; }
A=agentbox-auditd.service
reset() {
  while read -r f v; do echo "$v" > $Q/$f || echo "reset $f $v failed"; done < /run/d878/defaults
  echo 0 > /proc/sys/vm/dirty_background_bytes; echo 0 > /proc/sys/vm/dirty_bytes; echo 10 > /proc/sys/vm/dirty_background_ratio; echo 20 > /proc/sys/vm/dirty_ratio
  ionice -c 0 -p $(systemctl show -P MainPID $A) 2>/dev/null || :
}
show() { grep -s . $Q/scheduler $Q/nr_requests $Q/max_sectors_kb $Q/wbt_lat_usec $Q/write_cache $Q/fua $Q/rotational $Q/nr_hw_queues /proc/sys/vm/dirty_bytes /proc/sys/vm/dirty_background_bytes | sed 's#/sys/block/##; s#/proc/sys/##' | tr '\n' ' '; echo; }
