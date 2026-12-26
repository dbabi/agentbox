# speed.sh LABEL [slice]: how fast one writer is alone on the box. Sourced after tune.sh; root on the VM. Prints SPEED lines.
speed() {
  L=$1 S=${2:-d878.slice} W=${WHERE:-/var/tmp}/d878s; rm -rf $W; mkdir -p $W; chmod 1777 $W; sync; sleep 2
  run() { systemd-run --quiet --collect --pipe --wait --slice=$S -p MemoryMax=700M -p MemorySwapMax=0 "$@"; } # an agent's part of 4 GB beside three others
  now() { cut -d' ' -f1 /proc/uptime; }
  took() { python3 -c "print('SPEED %-12s %-10s %8.1f %s' % ('$L', '$1', ($2)/max(1e-9,$4-$3) if $2 else $4-$3, '$5'))"; }
  # a big file through the page cache, with its fsync; random bytes, so compression does nothing
  a=$(now); run sh -c "head -c 2147483648 /dev/urandom > $W/r; sync $W/r"; b=$(now); took urandom 2147.5 $a $b MB/s
  a=$(now); run env LD_LIBRARY_PATH=/opt/bt/lib /opt/bt/fio --name=w --filename=$W/f --rw=write --bs=1M --size=3G --ioengine=psync --refill_buffers --buffer_compress_percentage=0 --end_fsync=1 --output-format=terse > /run/d878/fio.out; b=$(now); took big-file 3221.2 $a $b MB/s
  rm -f $W/f $W/r; sync; sleep 2
  find /usr/share /usr/lib/python3* -type f -exec cat {} + > /dev/null
  # many small files, as a clone or an npm install makes: until the last file is there, and until all is on the disk
  a=$(now); run cp -r /usr/share /usr/lib/python3* $W/; b=$(now); sync -f $W; c=$(now); took files 0 $a $b s; took files+sync 0 $a $c s
  # the same files made and deleted at once: work that never has to reach the disk
  a=$(now); run sh -c "cp -r $W/share $W/share2; rm -rf $W/share2"; b=$(now); took files+rm 0 $a $b s
  rm -rf $W; sync
}
# oom LABEL: how often the kernel ends a process of a slice with an eighth of a small box's memory whose one writer writes
# twice that (#985), six times. Prints an OOM line.
oom() {
  W=/var/tmp/d878o; mkdir -p $W; systemctl start d878o.slice; systemctl set-property --runtime d878o.slice MemoryMax=291M MemorySwapMax=0
  E=/sys/fs/cgroup/d878o.slice/memory.events n=0 a=$(awk '/^oom_kill / {print $2}' $E)
  for i in 1 2 3 4 5 6; do
    b=$(awk '/^oom_kill / {print $2}' $E); systemd-run --quiet --collect --wait --slice=d878o.slice sh -c "head -c 629145600 /dev/urandom > $W/x" || :
    [ "$(awk '/^oom_kill / {print $2}' $E)" = "$b" ] || n=$((n + 1)); rm -f $W/x; sync
  done
  echo "OOM $1: $n of 6 runs, $(( $(awk '/^oom_kill / {print $2}' $E) - a )) processes ended"; systemctl stop d878o.slice
}
