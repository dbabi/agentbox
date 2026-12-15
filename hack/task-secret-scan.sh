#!/bin/sh
# No credential of any kind inside a task (PLAN.md row 7-8), checked from inside one. Copy it into the workspace and run
# it in a task, as the task's own uid:
#   sh /workspace/task-secret-scan.sh [NEEDLES]
# Mounts: /proc/self/mountinfo must hold exactly the mounts in MOUNTS below, each once, with its file system type, its
#   source (the root of the mount within that file system) and ro or rw. MOUNTS is task.Argv's fixed list
#   (internal/task/task.go; TestTaskSecretScanMounts holds the two together) and the mounts podman adds itself. Any other
#   mount is a way in for a host file, a credential included, so it is a finding, and so is a missing one.
# NEEDLES: an absolute path to a root-written file of secrets, one per line, each 16 bytes or more. grep reads every file
#   the task's uid can read for each one: the whole root and the mounts on it (the workspace, HOME, /tmp, /dev/shm, /run
#   and the socket dirs included) and every process's environ and cmdline, but not the rest of /proc and /sys. It looks
#   for each needle raw, in lower and upper case hex, and in standard and URL-safe base64 at each of the 3 offsets a
#   needle can have inside longer base64 text. The scan skips NEEDLES itself. The needles never reach a command line, so
#   no process's cmdline shows them: they reach grep, base64 and od on pipes.
# A file the task's uid can't read is skipped: no process in the task can read it either (all run as that uid, with no
# capabilities). Each finding is one line; the last line is "clean: ..." or "FAIL: N findings". Exit status 0 if clean,
# 1 on a finding, 2 if the scan could not run. TSS_ROOT, for TestTaskSecretScan only, is a tree to check instead of /.
set -u
export LC_ALL=C
R=${TSS_ROOT:-}
fail=0
finding() { echo "$*"; fail=$((fail + 1)); }
die() { echo "task-secret-scan: $*"; exit 2; }

# MOUNTS: mount point, file system type, root (a glob), ro or rw, and who adds it: argv (task.Argv; argv?, the host /usr
# dirs, only in the stub image: task.HostUsr) or podman (podman?, the masks and read-only binds podman puts over /proc
# and /sys paths, only where the kernel has the path)
MOUNTS='
/ overlay / ro argv
/tmp tmpfs / rw argv
/home/agent tmpfs / rw argv
/workspace btrfs */workspaces/* rw argv
/run/agentbox/gate tmpfs /agentbox-gate/t/task_* ro argv
/run/agentbox/egress tmpfs /agentbox-proxy/t/task_* ro argv
/run/agentbox/llm tmpfs /agentbox-keys/t/task_* ro argv
/run/agentbox/git tmpfs /agentbox-git/t/task_* ro argv
/run/agentbox/witness tmpfs /agentbox-witness/t/task_* ro argv
/opt/agentbox/exports btrfs */control/exports/* ro argv
/usr/local/bin/agentbox btrfs */releases/*/bin/agentbox ro argv
/usr/bin btrfs */usr/bin ro argv?
/usr/sbin btrfs */usr/sbin ro argv?
/usr/lib btrfs */usr/lib ro argv?
/usr/lib64 btrfs */usr/lib64 ro argv?
/usr/libexec btrfs */usr/libexec ro argv?
/usr/share btrfs */usr/share ro argv?
/etc/alternatives btrfs */etc/alternatives ro argv?
/etc/ld.so.cache btrfs */etc/ld.so.cache ro argv?
/etc/ssl/certs btrfs */etc/ssl/certs ro argv?
/proc proc / rw podman
/dev tmpfs / rw podman
/dev/pts devpts / rw podman
/dev/mqueue mqueue / rw podman
/dev/shm tmpfs / rw podman
/sys sysfs / ro podman
/sys/fs/cgroup cgroup2 / ro podman
/run tmpfs / rw podman
/var/tmp tmpfs / rw podman
/etc/hosts tmpfs /containers/overlay-containers/*/userdata/hosts ro podman
/etc/hostname tmpfs /containers/overlay-containers/*/userdata/hostname ro podman
/run/.containerenv tmpfs /containers/overlay-containers/*/userdata/.containerenv ro podman
/etc/passwd btrfs */storage/overlay-containers/*/userdata/passwd ro podman
/etc/group btrfs */storage/overlay-containers/*/userdata/group ro podman
/dev/null devtmpfs /null rw podman
/dev/zero devtmpfs /zero rw podman
/dev/full devtmpfs /full rw podman
/dev/tty devtmpfs /tty rw podman
/dev/random devtmpfs /random rw podman
/dev/urandom devtmpfs /urandom rw podman
/proc/acpi tmpfs / ro podman?
/proc/kcore devtmpfs /null ro podman?
/proc/keys devtmpfs /null ro podman?
/proc/latency_stats devtmpfs /null ro podman?
/proc/timer_list devtmpfs /null ro podman?
/proc/timer_stats devtmpfs /null ro podman?
/proc/sched_debug devtmpfs /null ro podman?
/proc/interrupts devtmpfs /null ro podman?
/proc/scsi tmpfs / ro podman?
/sys/firmware tmpfs / ro podman?
/sys/fs/selinux tmpfs / ro podman?
/sys/dev/block tmpfs / ro podman?
/sys/devices/virtual/powercap tmpfs / ro podman?
/proc/asound proc /asound ro podman?
/proc/bus proc /bus ro podman?
/proc/fs proc /fs ro podman?
/proc/irq proc /irq ro podman?
/proc/sys proc /sys ro podman?
/proc/sysrq-trigger proc /sysrq-trigger ro podman?
'

# --- the mounts ---
mi=$R/proc/self/mountinfo
[ -r "$mi" ] || die "can't read $mi"
seen=' ' walk=''
while read -r _ _ _ root point opts rest; do
  t=${rest#*- } # the optional fields end at " - ", then the type, the source and the super block options
  t=${t%% *}
  case $seen in *" $point "*) finding "mount $point $t $root: a second mount at this mount point"; continue ;; esac
  seen="$seen$point "
  ok=''
  while read -r p ty rt m _; do
    [ "$p" = "$point" ] || continue
    # shellcheck disable=SC2254 # ty and rt are globs
    case $t in $ty) ;; *) continue ;; esac
    # shellcheck disable=SC2254
    case $root in $rt) ;; *) continue ;; esac
    case $opts in "$m" | "$m",*) ok=1 ;; esac
  done <<EOF
$MOUNTS
EOF
  [ -n "$ok" ] || finding "mount $point $t $root $opts: not one of the task's mounts"
  # the masks podman puts over /proc and /sys paths are files the walk below must read too
  case $point:$t in /proc/*:proc | /proc/*:sysfs | /sys/*:proc | /sys/*:sysfs | /sys/*:cgroup2) ;; /proc/* | /sys/*) walk="$walk$point
" ;; esac
done <"$mi"
while read -r p _ _ _ from; do
  case $from in argv | podman) case $seen in *" $p "*) ;; *) finding "mount $p: missing" ;; esac ;; esac
done <<EOF
$MOUNTS
EOF
nm=$(($(echo "$seen" | wc -w)))

# --- the needles ---
if [ $# -eq 0 ]; then
  [ "$fail" = 0 ] || { echo "FAIL: $fail findings"; exit 1; }
  echo "clean: $nm mounts, each one the task's own"
  exit 0
fi
[ $# -eq 1 ] || die "usage: sh task-secret-scan.sh [NEEDLES]"
case $1 in /*) ;; *) die "NEEDLES must be an absolute path" ;; esac
N=$R$1
[ -f "$N" ] && [ -r "$N" ] || die "can't read the needles file $1"
# forms: every form of the needle in x, one per line. A needle at byte offset k (mod 3) in longer base64 text shares
# its first group with the bytes before it and its last with the bytes after: what is left is the same whatever they are.
forms() {
  printf '%s\n' "$x"
  h=$(printf '%s' "$x" | od -An -v -tx1 | tr -d ' \n')
  printf '%s\n' "$h" | tr a-f A-F
  printf '%s\n' "$h"
  for k in 0 1 2; do
    case $k in 0) p='' s=1 ;; 1) p=. s=5 ;; 2) p=.. s=5 ;; esac
    b=$(printf '%s%s' "$p" "$x" | base64 | tr -d '\n' | cut -c"$s-$(((${#x} + k) / 3 * 4))")
    printf '%s\n' "$b" | tr '+/' '-_'
    printf '%s\n' "$b"
  done
}
pats='' nn=0
while IFS= read -r x || [ -n "$x" ]; do
  [ ${#x} -ge 16 ] || die "needle $((nn + 1)) in $1 is shorter than 16 bytes"
  pats=$pats$(forms)'
'
  nn=$((nn + 1))
done <"$N"
[ "$nn" -gt 0 ] || die "$1 holds no needle"
set --
for p in "$R"/* "$R"/.[!.]* "$R"/..?*; do
  [ -e "$p" ] && [ ! -h "$p" ] || continue # grep -r follows a link it is given, and every target is in the tree too
  case ${p#"$R"} in /proc | /sys) ;; *) set -- "$@" "$p" ;; esac
done
while IFS= read -r p; do [ -z "$p" ] || set -- "$@" "$R$p"; done <<EOF
$walk
EOF
for p in "$R"/proc/[0-9]*/environ "$R"/proc/[0-9]*/cmdline; do [ -e "$p" ] && set -- "$@" "$p"; done
# one grep for every form of every needle: the files it names, then its status; its errors go to a file
e=$(mktemp) || die "mktemp failed"
trap 'rm -f "$e"' EXIT
out=$(printf '%s' "$pats" | grep -rlF -D skip -f - -- "$@" 2>"$e"; echo "grep exit $?")
case ${out##*grep exit } in 0 | 1 | 2) ;; *) die "grep stopped before the end: exit ${out##*grep exit }" ;; esac
while IFS= read -r l; do
  case $l in '' | "grep exit "*) ;; *) [ "$l" -ef "$N" ] || finding "hit $l" ;; esac
done <<EOF
$out
EOF
nu=0
while IFS= read -r l; do
  m=${l#*: } # past the program name
  case $m in
  "$R/proc/"[0-9]*": No such file or directory") ;; # a process that ended during the scan
  "$R/proc/"[0-9]*) finding "error $m" ;;          # a process's environ or cmdline the task can't read
  *": Permission denied") nu=$((nu + 1)) ;;
  *) f=${m%: *} && { [ -c "$f" ] || [ -b "$f" ]; } || finding "error $m" ;; # grep opens a device before -D skip skips it
  esac
done <"$e"
[ "$fail" = 0 ] || { echo "FAIL: $fail findings"; exit 1; }
echo "clean: $nm mounts, each one the task's own; $nn needle(s) in 9 forms each, in no file the task can read but the needles file and in no process's environ or cmdline; $nu unreadable paths skipped"
