#!/bin/bash
# try.sh: how often a write that a full quota refused leaves a change time that a snapshot of then doesn't have. Root, on a
# machine that is thrown away.
set -u
uname -r; grep -h "^CONFIG_HZ=" /boot/config-"$(uname -r)"
Q=/mnt/q; mkdir -p $Q
truncate -s 8G /mnt/q.img && mkfs.btrfs -q -f /mnt/q.img && mount -o loop,compress=zstd:1,noatime /mnt/q.img $Q || exit 1
btrfs quota enable $Q && btrfs quota rescan -W $Q
useradd -u 70001 -M agq
OV=$(echo /sys/fs/btrfs/*/quota_override); ls -la $OV
btrfs qgroup create 1/1 $Q && btrfs qgroup limit -e $((64 << 20)) 1/1 $Q
mkdir -p $Q/ws $Q/snaps
W=$Q/ws/kq
over() { echo 1 > $OV; "$@"; r=$?; echo 0 > $OV; return $r; }
tree() { (cd "$1" && l=$(find . -mindepth 1 -printf '%y %s %i %U:%G %m %C@ %P\n') && printf '%s\n' "$l" | sort -k 7); }
# look NAME: the live tree beside a snapshot of now
look() {
  over btrfs subvolume snapshot -r -i 1/1 $W $Q/snaps/s > /dev/null || echo "no snapshot"
  tree $W > /tmp/live; tree $Q/snaps/s > /tmp/snap
  diff /tmp/live /tmp/snap > /tmp/diff; r=$?
  awk '{ $6 = "" } 1' /tmp/live > /tmp/l2; awk '{ $6 = "" } 1' /tmp/snap > /tmp/s2; cmp -s /tmp/l2 /tmp/s2 && same=same || same=OTHER
  printf '%s=%s/%s(%s) ' "$1" "$r" "$same" "$(sed -n 's/^< .* //p' /tmp/diff | tr '\n' ',')"
  over btrfs subvolume delete $Q/snaps/s > /dev/null
}
crowd() {
  cd $W || return 1
  runuser -u agq -- sh -c 'mkdir d && seq -f d/one-of-many-files-with-a-long-name-%g 8000 | xargs touch; dd if=/dev/urandom of=fill bs=64k' > /tmp/fill.out 2>&1
  btrfs subvolume snapshot -r -i 1/1 . $Q/snaps/gate > /dev/null && sync && runuser -u agq -- sh -c 'ls d | awk "NR % 7 == 0" | sed s,^,d/, | xargs rm' && sync
  cd /
}
old() { LC_ALL=C runuser -u agq -- dd if=/dev/urandom of=$W/more bs=64k count=16 conv=fsync 2>&1 | head -n 1 | cut -c1-90; }
new() { LC_ALL=C runuser -u agq -- dd if=/dev/urandom of=$W/fill bs=64k count=1 oflag=append conv=notrunc 2>&1 | head -n 1 | cut -c1-90; }
for i in $(seq 1 14); do
  btrfs subvolume create -i 1/1 $W > /dev/null && chown agq $W
  crowd; printf '%s: ' $i; look crowd
  a=$(old); look old; b=$(new); look new
  echo 2 > /proc/sys/vm/drop_caches; look dropped
  c=$(new); exec 9< $W/fill; echo 2 > /proc/sys/vm/drop_caches; look held; exec 9<&-
  echo; echo "   old: $a | new: $b | $c | $(ls $W | tr '\n' ' ')"
  over btrfs subvolume delete $W $Q/snaps/gate > /dev/null; btrfs subvolume sync $Q > /dev/null 2>&1
done
