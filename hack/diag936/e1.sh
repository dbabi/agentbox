#!/bin/bash
# runs as root on a kernel with btrfs: e1.sh OUT
set -u
O=$1; D=$(mktemp -d); IMG=${IMG:-/var/tmp/sb.img}; M=/mnt/sb; mkdir -p $M $O
exec > >(tee -a $O/e1.txt) 2>&1
uname -a; free -m; grep -E 'CONFIG_(LRU_GEN|LRU_GEN_ENABLED|TRANSPARENT_HUGEPAGE_ALWAYS|TRANSPARENT_HUGEPAGE_MADVISE|MEMCG|BTRFS_FS|HZ|PREEMPT.*)=' /boot/config-$(uname -r); cat /sys/kernel/mm/lru_gen/enabled; swapon --show
for p in sbhog sbdrop sbhold; do gcc -O1 -o $D/$p $p.c || exit 1; done
modprobe brd rd_nr=1 rd_size=2097152 || exit 1 # a RAM disk: a loop device's worker charges its own pages to the process that syncs
L=/dev/ram0; blockdev --getsize64 $L
fresh() { umount $M 2>/dev/null; mkfs.btrfs -q -f $L; mount $L $M; }
cached() { python3 - "$1" "$2" <<'P'
import ctypes,os,sys,struct
f=os.open(sys.argv[1],os.O_RDONLY); r=struct.pack('QQ',int(sys.argv[2]),4096); s=ctypes.create_string_buffer(40)
assert ctypes.CDLL(None).syscall(451,f,r,s,0)==0; print(struct.unpack('5Q',s.raw)[0])
P
}
rw() { touch $M/.w 2>/dev/null && sync -f $M/.w 2>/dev/null; }
# trial NAME MODE LIMIT DROP HOLD PRE: one run
trial() { local n=$1 mode=$2 lim=$3 drop=$4 hold=$5 pre=$6 dp= hp=
  fresh; dmesg -C
  [ $hold = 0 ] || { for o in $hold; do $D/sbhold $L $o >/dev/null & hp="$hp $!"; done; sleep .3; }
  case $pre in dropall) sync; echo 1 >/proc/sys/vm/drop_caches ;; esac
  [ "$drop" = 0 ] || { for o in $drop; do $D/sbdrop $L $o > $D/drop.$o & dp="$dp $!"; done; sleep .2; }
  systemd-run --quiet --wait --collect -p MemoryMax=$lim -p MemorySwapMax=0 -p RuntimeMaxSec=20 -p StandardError=file:$D/hog.err $D/sbhog $M/f $mode; r=$?
  [ -z "$dp" ] || { kill $dp; wait $dp; }
  g0=$(btrfs inspect-internal dump-super -s 0 $L | awk '$1=="generation"{print $2}') g1=$(btrfs inspect-internal dump-super -s 1 $L | awk '$1=="generation"{print $2}')
  if rw; then s=writable; else s=READONLY; fi
  echo "$n mode=$mode lim=$lim drop=$drop hold=$hold pre=$pre: exit=$r $s kills=$(dmesg | grep -c 'Killed process') sbpage=$(dmesg | grep -c "couldn't get super block page") gen0=$g0 gen1=$g1 cached=$(cached $L 65536) $(cat $D/drop.* 2>/dev/null | tr '\n' ' ') $(tr '\n' ' ' < $D/hog.err)"
  dmesg | grep -E 'invoked oom|BTRFS|Killed|no killable' | sed 's/^/    /' | cut -c1-200 | head -${LINES_:-8}
  [ -z "$hp" ] || { kill $hp; wait $hp 2>/dev/null; }; rm -f $D/drop.*
}
for i in 1 2 3 4 5 6 7 8 9 10; do trial A$i fsync 100M 65536 0 none; done
LINES_=3
for i in 1 2 3 4 5; do trial B$i-never-dropped fsync 100M 0 0 none; done
for i in 1 2 3 4 5; do trial C$i-dropped-once fsync 100M 0 0 dropall; done
for i in 1 2 3 4 5 6 7 8 9 10; do trial H$i-held fsync 100M 65536 65536 none; done
for i in 1 2 3; do trial HC$i-held-dropped-once fsync 100M 0 65536 dropall; done
LINES_=8
for i in 1 2 3; do trial S$i-syncfs-drop-first syncfs 100M 65536 0 none; done
for i in 1 2 3; do trial T$i-syncfs-drop-second syncfs 100M 67108864 0 none; done
for i in 1 2 3; do trial U$i-syncfs-drop-both syncfs 100M "65536 67108864" 0 none; done
for i in 1 2 3; do trial V$i-syncfs-drop-both-hold-first syncfs 100M "65536 67108864" 65536 none; done
umount $M
