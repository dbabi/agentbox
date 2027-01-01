#!/bin/sh
# Power-cut fidelity for the local QEMU VM (PLAN.md week 2 Harness; LEDGER C-dev-env-qemu-05). `vm.sh cut` keeps every
# write QEMU already handed to the Mac, so it models a disk with no volatile write cache only. Here QEMU's blklogwrites
# driver logs every guest disk write and flush in dm-log-writes format, and xfstests replay-log rebuilds the disk as it
# was after any log entry. The disk at a flush is what a power cut leaves on a disk whose write cache loses everything
# the guest has not flushed yet.
# Not modeled: subsets or reorderings of the writes since the last flush (a replay is a prefix, in the order QEMU took
# the writes), torn sectors, disks that ignore flushes, discards (-drive drops them before the log), and UEFI vars and
# TPM state (they keep their end-of-run contents). QEMU 11.1's NVMe controller drops the FUA bit, so a FUA write counts
# as durable only at the next flush; on DISKBUS=virtio the guest kernel flushes after each FUA write instead. `check`
# reads plain btrfs only (encryption none); ext4, the ESP, the btrfs log tree and data checksums are left to `boot`.
# Seen once: QEMU 11.1.3 left a 15.7 MiB hole in a 9.9 GB install log (virtio); marks, check and boot stop there.
#   hack/powercut.sh log <vm.sh command> [args]  run hack/vm.sh <command> (boot or install) with the log on; the disk as
#                                                it was before the run is the replay base
#   hack/powercut.sh room                        exit 1 unless the base and log's directory (below) has the free space
#                                                that log needs: the gates' cuts checks before its first cut
#   hack/powercut.sh writes [rounds]             in the running VM: fsynced atomic replaces and appends on btrfs and
#                                                ext4, then the grubenv replace of ARCHITECTURE §3.3 step 8, by the box's
#                                                own code: hack/powercut/grubenv, built here for the VM (needs go; default
#                                                50 rounds; once per disk)
#   hack/powercut.sh marks                       the log's entry count, then the entry number and log sector of every
#                                                flush
#   hack/powercut.sh at                          during log: the log sector the next entry goes to (512-byte sectors,
#                                                QEMU's default), to mark a window of the run
#   hack/powercut.sh window <from> <to> [n]      n flushes (default 4) spread evenly over those logged in sectors
#                                                from..to: the last flush of each nth of them, each once
#   hack/powercut.sh check [from [to [every]]]   btrfs check --readonly at every flush (or the first and every
#                                                <every>-th after it) in log entries from..to; default the whole log.
#                                                Several ranges can run at once.
#   hack/powercut.sh boot <entry>...             boot the disk as replayed to each entry: it must boot the entry GRUB
#                                                picks on that disk, clean, with the writes files consistent and GRUB
#                                                reading the old or the new grubenv of writes, and once a trial the
#                                                cut left is committed or marked failed, run the committed entry,
#                                                which saved_entry names, with no next_entry. rootd.db must pass
#                                                integrity_check, and once rootd has started, its workspace_snapshots
#                                                rows and the agents' snapshot subvolumes must name each other.
#                                                AGENTBOX_POWERCUT_CHECKS names a script of the caller's: it runs on
#                                                the booted box after these checks, as root and with the log entry in
#                                                $entry. Each FAIL line that it prints counts, and it must reach its end
#   hack/powercut.sh grub [from [to]]            after every log entry that writes /bootpart, read it as GRUB does
#                                                (ext4 with no journal replay): the entry GRUB boots must be in
#                                                grub.cfg, with its kernel and initrd. Catches a grub.cfg or grubenv
#                                                replace that only Linux, which replays the journal, sees as atomic.
#                                                Then lists the splits: entries next to a change of the next_entry or
#                                                saved_entry GRUB reads where Linux reads others. Boot them.
# Replays run on Linux: hack/powercut/replay.sh, as root in the agentbox-powercut container (built once; after editing
# hack/powercut/Containerfile, run `$PODMAN rmi agentbox-powercut`). PODMAN is the podman machine's root connection on a
# Mac, `sudo podman` on Linux, or what you set. The base and the log live in $TMPDIR/agentbox-powercut-ID, which the
# machine mounts; on Linux the caller owns it again after each replay. `log` needs 25 GiB free there, and more for a disk
# above 7 GB, as with the box's own task image on it (room).
# AGENTBOX_VM_ID and AGENTBOX_ISO_DIR pass through to vm.sh. Test seeds only: sudo uses the password "x".
set -eu
die() { echo "powercut.sh: $*" >&2; exit 1; }
ROOT=$(cd "$(dirname "$0")/.." && pwd)
VM="$ROOT/.vm"
ID=${AGENTBOX_VM_ID:-0}
case $ID in [0-9]) ;; *) die "AGENTBOX_VM_ID must be 0-9" ;; esac
PC="${TMPDIR:-/tmp}/agentbox-powercut-$ID" # podman machine mounts the Mac's /var/folders and /private, not /Volumes
# loop devices need root: in the podman machine on a Mac, on the host on Linux
case $(uname -s) in Darwin) p="podman --connection podman-machine-default-root" ;; *) p="sudo podman" ;; esac
PODMAN=${PODMAN:-$p}
running() { [ -f "$VM/qemu.pid" ] && kill -0 "$(cat "$VM/qemu.pid")" 2>/dev/null; }
# boot sets the VM disk aside as disk.qcow2.powercut; a killed run leaves it there, and a later mv would overwrite it
aside() { [ ! -e "$VM/disk.qcow2.powercut" ] || die "$VM/disk.qcow2.powercut is the disk a killed 'boot' set aside; move it back"; }
num() { for a; do case $a in ''|*[!0-9]*) die "not a number: $a" ;; esac; done; }
# No ssh-agent: with AddKeysToAgent, every checkout's .vm/id_vm piles up in it, and sshd hangs up after 6 wrong offers.
vmssh() { SSH_AUTH_SOCK='' "$ROOT/hack/vm.sh" ssh "$@"; }
root_sh() { { echo x; cat; } | vmssh 'sudo -S -p "" sh -s'; } # stdin: a script for root in the VM
# room: $PC has space for a logged run and its replays. The base is a copy of the disk, and each replay writes the whole disk
# twice, to a raw file in its container and to an image. With the log, which grows with every write, that is three times the
# disk and 5 GiB, and never under 25.
room() {
  mkdir -p "$PC"
  disk=$(du -k "$VM/disk.qcow2" 2>/dev/null | awk '{ print $1 }') # none before an install
  need=$((${disk:-0} * 3 / 1048576 + 5))
  [ "$need" -ge 25 ] || need=25
  free=$(df -Pk "$PC" | awk 'NR == 2 { print $4 }')
  [ "$free" -ge $((need << 20)) ] || die "$PC has $((free >> 20)) GiB free; a logged run and its replays need $need"
}

# replay <replay.sh args>: replay.sh in the podman machine, with $PC as its /w
replay() {
  [ -f "$PC/log.bin" ] || die "no log in $PC; run 'powercut.sh log boot' first"
  [ -f "$PC/base.qcow2" ] || qemu-img info "$VM/disk.qcow2" | sed -n 's/^virtual size: .*(\([0-9]*\) bytes)$/\1/p' > "$PC/base.size"
  $PODMAN image exists agentbox-powercut || $PODMAN build -q -t agentbox-powercut "$ROOT/hack/powercut" >/dev/null
  r=0
  $PODMAN run --rm -i --privileged -v /dev:/dev -v "$PC:/w" agentbox-powercut \
    sh -c 'cat > /tmp/replay.sh && exec sh /tmp/replay.sh "$@"' sh "$@" < "$ROOT/hack/powercut/replay.sh" || r=$?
  # on Linux the container's root owns what it wrote, and QEMU opens image.qcow2 read-write as the caller
  [ "$(uname -s)" = Darwin ] || sudo chown -R "$(id -u):$(id -g)" "$PC"
  return $r
}

cmd=${1:-}; [ $# -gt 0 ] && shift
case "$cmd" in
log)
  [ $# -gt 0 ] || die "usage: powercut.sh log <vm.sh command> [args]"
  running && die "a VM is running"
  aside
  room
  rm -f "$PC/base.qcow2" "$PC/base.size" "$PC/image.qcow2" "$PC/image.expect" "$PC/boot.txt"
  [ ! -f "$VM/disk.qcow2" ] || cp "$VM/disk.qcow2" "$PC/base.qcow2" # none before an install: the base is an empty disk
  : > "$PC/log.bin" # QEMU's file driver opens the log, it never creates it
  export AGENTBOX_BLKLOG="$PC/log.bin"
  exec "$ROOT/hack/vm.sh" "$@"
  ;;
room) room ;;
writes)
  rounds=${1:-50}; num "$rounds"
  m=$(vmssh uname -m)
  case $m in x86_64) a=amd64 ;; aarch64) a=arm64 ;; *) die "writes: no Go build for the VM's $m" ;; esac
  mkdir -p "$PC"
  (cd "$ROOT" && CGO_ENABLED=0 GOOS=linux GOARCH=$a go build -o "$PC/grubenv" ./hack/powercut/grubenv)
  # in /run, a tmpfs: the copy is no write to the logged disk
  { echo x; cat "$PC/grubenv"; } | vmssh 'sudo -S -p "" sh -c "cat > /run/agentbox-grubenv && chmod 0700 /run/agentbox-grubenv"'
  # Each step is durable before the next starts, so at any flush: g <= kE <= kB <= g+1, where kB and kE count the
  # records in $B/log and $E/log and g is grubenv's agentbox_powercut; each state file holds k or k+1.
  # uutils `sync FILE` (Ubuntu 26.04's sync) calls sync(2), not fsync: gnusync fsyncs, so btrfs uses its log tree.
  { echo "R=$rounds"; cat <<'EOF'; } | root_sh
set -eu
B=/var/lib/agentbox/powercut E=/bootpart/agentbox/powercut
[ ! -e $B ] && [ ! -e $E ] || { echo "writes: already ran on this disk" >&2; exit 1; }
command -v gnusync >/dev/null || { echo "writes: needs gnusync (gnu-coreutils)" >&2; exit 1; }
mkdir $B $E
i=0
while [ $i -lt $R ]; do i=$((i + 1))
  for d in $B $E; do
    printf 'gen %06d\n' $i > $d/state.new; gnusync $d/state.new; mv $d/state.new $d/state; gnusync $d
    printf 'rec %06d\n' $i >> $d/log; gnusync $d/log
  done
  /run/agentbox-grubenv agentbox_powercut $i # gens.SetGrubEnv, as rootd's osbuild-apply@ units run it
done
echo "writes: $i rounds"
EOF
  ;;
marks) replay marks ;;
at) [ -f "$PC/log.bin" ] || die "no log in $PC"; echo $(($(wc -c < "$PC/log.bin") / 512)) ;;
window)
  [ $# -ge 2 ] || die "usage: powercut.sh window <from> <to> [n]"
  num "$@"; [ "${3:-4}" -gt 0 ] || die "n must be 1 or more"
  m=$(replay marks) || die "the log's flushes could not be read to its end"
  printf '%s\n' "$m" | awk -v a="$1" -v b="$2" -v n="${3:-4}" '$1 == "flush" && $3 >= a && $3 < b { f[++m] = $2 }
    END { if (!m) { print "powercut.sh: no flush in log sectors " a ".." b > "/dev/stderr"; exit 1 }
      for (k = 1; k <= n; k++) { i = int((k * m + n - 1) / n); if (i != j) printf "%s%s", (j ? " " : ""), f[i]; j = i }
      print "" }'
  ;;
grub) num "$@"; replay grub "$@" ;;
check)
  num "$@"; [ "${3:-1}" -gt 0 ] || die "every must be 1 or more"
  replay check "$@"
  ;;
boot)
  [ $# -gt 0 ] || die "usage: powercut.sh boot <entry>..."
  num "$@"
  X=${AGENTBOX_POWERCUT_CHECKS:-}
  [ -z "$X" ] || { [ -f "$X" ] && [ -r "$X" ]; } || die "AGENTBOX_POWERCUT_CHECKS: can't read $X"
  running && die "a VM is running"
  aside
  [ -f "$VM/disk.qcow2" ] && [ ! -L "$VM/disk.qcow2" ] || die "no VM disk to set aside"
  mv "$VM/disk.qcow2" "$VM/disk.qcow2.powercut" # the disk the logged run left, back in place on exit
  trap 'kill ${q:-} 2>/dev/null || :; rm -f "$VM/disk.qcow2" "$PC/image.qcow2"; mv "$VM/disk.qcow2.powercut" "$VM/disk.qcow2"' EXIT
  trap 'exit 1' INT TERM
  failed=0
  for e in "$@"; do
    replay image "$e"
    read -r want from gg < "$PC/image.expect"
    case $want in *[!0-9A-Za-z.+~_-]*|-) echo "entry $e: FAIL the replayed disk names no valid entry to boot ($want)"
      failed=$((failed + 1)); continue ;; esac
    case $gg in ''|*[!0-9]*) gg=- ;; esac # GRUB's agentbox_powercut; - where GRUB reads no grubenv
    ln -s "$PC/image.qcow2" "$VM/disk.qcow2"
    "$ROOT/hack/vm.sh" boot & q=$!
    end=$(( $(date +%s) + 720 ))
    until vmssh true 2>/dev/null; do
      kill -0 $q 2>/dev/null && [ "$(date +%s)" -lt "$end" ] || break
      sleep 5
    done
    { echo "want=$want from=$from gg=$gg"; cat <<'EOF'; } | root_sh > "$PC/boot.txt" 2>&1 || :
fails=0
check() { if (eval "$2") >/dev/null 2>&1; then echo "PASS $1"; else echo "FAIL $1"; fails=$((fails + 1)); fi; }
# see `writes`: g <= kE <= kB <= g+1, and each state file holds k or k+1 (all 0 before writes ran). GRUB reads
# /bootpart with no journal replay, and the replace keeps it the old or the new grubenv: gg is g or g-1.
writes() {
  env=$(grub-editenv /boot/grub/grubenv list) || return 1
  g=$(printf '%s\n' "$env" | sed -n 's/^agentbox_powercut=//p'); g=${g:-0}
  set --
  for d in /var/lib/agentbox/powercut /bootpart/agentbox/powercut; do k=0 n=0
    [ ! -f $d/log ] || k=$(awk '$0 != sprintf("rec %06d", NR) { bad = 1 } END { if (bad) exit 1; print NR }' $d/log) || return 1
    [ ! -f $d/state ] || { n=$(sed -n 's/^gen 0*\([0-9][0-9]*\)$/\1/p' $d/state); [ -n "$n" ]; } || return 1
    [ $k -le $n ] && [ $n -le $((k + 1)) ] || return 1
    set -- "$@" $k
  done
  echo "g=$g grub=$gg kB=$1 kE=$2"
  [ $g -le $2 ] && [ $2 -le $1 ] && [ $1 -le $((g + 1)) ] && { [ "$gg" = $g ] || [ "$gg" = $((g - 1)) ]; }
}
g=$(findmnt -n -o FSROOT /); g=${g#/@}
echo "booted agentbox-$g-$(uname -r); GRUB's $from on the replayed disk: $want; writes: $(writes || :)"
journalctl -k -b -o cat | grep -E "recovery complete|tree-log replay" | sed 's/^/recovered: /' # a journal the cut left
check "boots the $from entry" '[ "agentbox-$g-$(uname -r)" = "$want" ]'
check "/boot is $g's boot dir" '[ "$(findmnt -n -o FSROOT /boot)" = "/agentbox/gens/$g" ]'
check "no btrfs or ext4 errors in the kernel log" '! journalctl -k -b -o cat | grep -qE "BTRFS (error|critical)|EXT4-fs error"'
check "top level holds only @* (firstboot cleanup)" 'mkdir -p /run/chk && mount -o subvolid=5 "$(findmnt -n -v -o SOURCE /)" /run/chk || exit 1; i=0; while ls -A /run/chk | grep -qv "^@"; do i=$((i+1)); [ $i -lt 36 ] || { umount /run/chk; exit 1; }; sleep 5; done; umount /run/chk'
# rootd has a trial the cut left settled: committed if it booted and health passes it, else marked failed. The grubenv
# Linux reads then is the one GRUB reads next: systemd-fsck replayed /bootpart's journal home before the mount, and
# grubenv replaces checkpoint.
settled() {
  i=0; while [ -e /var/lib/agentbox/os/pending.json ]; do i=$((i + 1)); [ $i -lt 60 ] || return 1; sleep 5; done
  c=$(cat /bootpart/agentbox/committed) env=$(grub-editenv /boot/grub/grubenv list) || return 1
  [ "agentbox-$g-$(uname -r)" = "$c" ] && printf '%s\n' "$env" | grep -qx "saved_entry=$c" && ! printf '%s\n' "$env" | grep -q '^next_entry=.'
}
check "settles: runs the committed entry, saved_entry names it, no next_entry, no trial pending" settled
echo "settled: committed $(cat /bootpart/agentbox/committed); $(grub-editenv /boot/grub/grubenv list | grep -e ^saved_entry= -e ^next_entry= | tr '\n' ' ')os/: $(ls /var/lib/agentbox/os 2>/dev/null | tr '\n' ' ')"
# the end of each failed unit's journal, so that a failure here says why
for u in $(systemctl --failed --no-legend --plain | cut -d' ' -f1); do
  journalctl -b -o short-precise --no-hostname -n 20 -u "$u" | sed "s/^/failed $u: /"
done
check "no failed units" '[ -z "$(systemctl --failed --no-legend --plain)" ]'
check "writes files consistent" writes
# rootd.db came through whole. Once rootd's start has swept the snapshot subvolumes no row names (#224), every
# snapshots/<id> has a row, and every row names a subvolume, but for one prune was deleting, by the rule of its own query
# (internal/rootd/snapshots.go). Prune deletes the subvolume before the row, so a cut between leaves it (#222).
# Those of a removed agent are in its archive, and its name can come back with another number. The one that an admin accepted in an
# attach has no row: attach_baseline names it, and it is the live agent's (#453)
named() {
  python3 - <<'P'
import os, sqlite3, sys
data = "/var/lib/agentbox/data/"
db = sqlite3.connect("file:/var/lib/agentbox/rootd.db?mode=ro", uri=True)
ok = db.execute("PRAGMA integrity_check").fetchone()[0]
rows = set(db.execute("SELECT agent, workspace, id FROM workspace_snapshots"))
past = {i for i, in db.execute("""SELECT id FROM (SELECT id, kind, row_number() OVER (PARTITION BY workspace, kind, kind='task-start' AND
    EXISTS(SELECT 1 FROM task_registry t WHERE t.task=s.task AND t.parent IS NOT NULL) ORDER BY rowid DESC) n FROM workspace_snapshots s) s
    WHERE n > CASE kind WHEN 'task-start' THEN 5 WHEN 'agent' THEN 10 END AND NOT EXISTS(SELECT 1 FROM pending p WHERE p.state IN
    ('pending','approved','executing') AND json_extract(p.op, '$.name')='workspace.restore' AND json_extract(p.op, '$.args.id')=s.id)""")}
def ls(d):  # the names in data/d. One that can't be read isn't an empty one
    try:
        return os.listdir(data + d)
    except FileNotFoundError:
        return []
names = dict(db.execute("SELECT n, name FROM ids WHERE kind='agent' ORDER BY state='active', n"))
last = {a: n for n, a in names.items()}  # agents/<name> is the active agent of that name, or the newest one until its removal is done
def key(n, i):  # snapshot i of agent n, as its row names it
    return names.get(n), "workspace:%s#%s" % (names.get(n), n), i
dirs = {int(d[6:]): "archive/" + d + "/agent" for d in ls("archive") if d.startswith("agent-")}
dirs.update((last.get(a, a), "agents/" + a) for a in ls("agents"))
subs = {key(n, i): data + d + "/snapshots/" + i for n, d in dirs.items() for i in ls(d + "/snapshots") if i.startswith("snap_")}
kept = {key(last.get(a), i) for a, i in db.execute("SELECT agent, snapshot FROM attach_baseline WHERE snapshot != ''")}
named = rows | kept
pruning = [r for r in rows - subs.keys() - kept if r[2] in past]
lost = named - subs.keys() - set(pruning)
bad = [subs[r] for r in named & subs.keys() if os.stat(subs[r]).st_ino != 256]
print("integrity_check %s; %d rows, %d subvolumes; rows with none: %s, of them for prune: %s; subvolumes with none: %s; not subvolumes: %s"
      % (ok, len(rows), len(subs), list(lost), pruning, [subs[r] for r in subs.keys() - named], bad))
sys.exit(ok != "ok" or bool(lost) or bool(subs.keys() - named) or bool(bad))
P
}
# rootd still settles what the cut stopped, such as a clear: it accepts one snapshot and then deletes the one of before. So what is wrong
# has 30 s to become right
snaps() {
  i=0; until systemctl is-active -q agentbox-rootd.service; do i=$((i + 1)); [ $i -lt 60 ] || return 1; sleep 5; done
  i=0; until s=$(named 2>&1); do i=$((i + 1)); [ $i -lt 7 ] || return 1; sleep 5; done
}
s='' && snaps && r=0 || r=1
echo "rootd.db: $s" | tr '\n' ' '; echo
journalctl -b -o cat -u agentbox-rootd.service | grep "snapshot sweep" | sed 's/^/swept: /'
check "rootd.db intact; its snapshot rows and the snapshot subvolumes name each other" '[ $r = 0 ]'
echo "fails=$fails"
EOF
    if [ -n "$X" ] && grep -q '^fails=' "$PC/boot.txt"; then
      { echo "entry=$e"; cat "$X" && printf '\necho checks=done\n'; } | root_sh >> "$PC/boot.txt" 2>&1 || :
      grep -qx checks=done "$PC/boot.txt" || echo "FAIL the caller's checks stopped before their end" >> "$PC/boot.txt"
    fi
    sed "s/^/entry $e: /" "$PC/boot.txt"
    v=$(grep -E '^(fails=|FAIL)' "$PC/boot.txt") && [ "$v" = fails=0 ] || { failed=$((failed + 1)); grep -q '^fails=' "$PC/boot.txt" || echo "entry $e: FAIL no SSH"; }
    echo 'systemctl poweroff' | root_sh >/dev/null 2>&1 || :
    end=$(( $(date +%s) + 120 ))
    while kill -0 $q 2>/dev/null && [ "$(date +%s)" -lt "$end" ]; do sleep 2; done
    kill $q 2>/dev/null || :; wait $q 2>/dev/null || :; q=
    rm "$VM/disk.qcow2"
  done
  echo "boot: $# entries, $failed failed"
  [ $failed -eq 0 ]
  ;;
*) die "usage: powercut.sh log <vm.sh command> [args] | room | writes [rounds] | marks | at | window <from> <to> [n] | check [from [to [every]]] | boot <entry>... | grub [from [to]]" ;;
esac
