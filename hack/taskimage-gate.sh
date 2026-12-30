#!/bin/sh
# Task image gate (#757; ARCHITECTURE.md §2, §4.2, §13) on the local QEMU VM, UEFI, none mode, through the real
# rootd, agentboxd and auditd: the box builds its own task image, and its tasks and attach sessions run it. It needs the
# internet and takes about an hour.
#   hack/taskimage-gate.sh [uefi|bios] [install|build|checks|fetch|clis ...]   default: all five, in order
# uefi (default) and bios are hack/gate.sh's boot modes; only install uses them.
# install  hack/gate.sh none: the unattended install and the release pipeline. Its rootd runs with
#          AGENTBOX_TEST_NO_IMAGE_BUILD=1, so the box has built nothing yet.
# build    rootd without that hook. First, one byte of the release's image/task/Containerfile is changed: agentbox
#          status says failed, with IMAGE_RELEASE_SHA256 and the next try, no unit ran, and data/images/task and
#          task_images are empty. A second start of rootd makes no second ALERT task_image_failed{release} and no second
#          ntfy alert. agentbox task new is refused task_image_pending, and attach says why. Then, with the release's own
#          bytes, the box fetches the inputs. A restart of rootd cuts that off, and the next attempt keeps the .debs that
#          came, builds the image and records it. A RUN step of that build runs as a host uid from 0x7E000000 up, with a
#          seccomp filter, no_new_privs and no network device but lo. A unit with the build's properties has /usr, less
#          /usr/local, and podman's policy of the host and nothing else: no file more in /etc, no state, no socket, no
#          terminal and no other process, and io_uring answers ENOSYS there. podman ran under one seccomp filter more
#          than those give, which takes btrfs's ioctls away. The record has the archive's SHA-256 and config digest, and
#          no input is left.
# checks   A task's container runs the recorded digest, with --pull=never and no mount of the host's /usr or /etc, and so
#          does an attach session's. While it runs, podman refuses to remove the image without -f, which rootd counts on.
#          #1097: in such a session git shows a log in its pager, and opens the editor for a commit's message.
#          hack/taskimage-tools.sh runs each tool in a task. #522: the CA bundle is root's, and
#          the task can't write it. One byte appended to the archive refuses a new agent's load, IMAGE_RECORD_SHA256,
#          and its podman holds no image; with that byte gone, the agent gets the image, by a load whose page cache is
#          bounded (#218), and an older image that the box recorded, as after an upgrade, leaves an agent's podman. So does
#          a container of it that filled the agent's disk: podman couldn't remove that one, and keeps its image (#1001). A load
#          killed half-way leaves nothing of podman's in the agent's store, and its next start loads again. The power goes
#          right after a load: podman may take that image for whole, but rootd loads it again. A task runs after that boot.
#          A removed agent's archive holds no copy of the image.
# fetch    #336 C.2: a task's curl fetches https://registry.npmjs.org/left-pad and https://pypi.org/simple/pip/ through
#          the egress proxy, with both on common.list.
# clis     hack/cli-gate.sh checks on this box, whose tasks run the image it built (its lines are in .vm/cli-gate.txt).
# PASS/FAIL lines go to .vm/taskimage-gate.txt, command output to .vm/taskimage-gate.log; exit 1 on any FAIL.
# AGENTBOX_VM_ID and AGENTBOX_ISO_DIR pass through to vm.sh and gate.sh. Test VMs only (password "x").
set -eu
ROOT=$(cd "$(dirname "$0")/.." && pwd)
cd "$ROOT"
VM="$ROOT/.vm"
BOOT=uefi; case ${1:-} in uefi|bios) BOOT=$1; shift ;; esac
G=none; [ "$BOOT" = uefi ] || G=none-bios # gate.sh writes .vm/gate-$G.txt
[ $# -gt 0 ] || set -- install build checks fetch clis
OUT="$VM/taskimage-gate.txt" LOG="$VM/taskimage-gate.log"
mkdir -p "$VM"
: > "$OUT"
! command -v caffeinate >/dev/null || { caffeinate -i -w $$ & }
log() { printf '%s %s\n' "$(date +%H:%M:%S)" "$*" | tee -a "$OUT"; }
die() { log "ABORT $*"; exit 1; }
root() { { echo x; cat; } | hack/vm.sh ssh 'sudo -S -p "" sh -s'; } # stdin: a script run as root on the VM
bootid() { hack/vm.sh ssh cat /proc/sys/kernel/random/boot_id 2>/dev/null || :; }
running() { [ -f "$VM/qemu.pid" ] && kill -0 "$(cat "$VM/qemu.pid")" 2>/dev/null; }
wait_boot() {
  end=$(( $(date +%s) + $2 ))
  while :; do b=$(bootid); [ -n "$b" ] && [ "$b" != "$1" ] && return 0; [ "$(date +%s)" -lt $end ] || return 1; sleep 5; done
}
up() { running || { hack/vm.sh boot >>"$LOG" 2>&1 & }; wait_boot none 900 || die "no SSH (see $VM/boot-*.log)"
  echo '[ "$(timeout 600 systemctl is-system-running --wait)" = running ] || systemctl --failed --no-pager' | root >>"$LOG" 2>&1 || :; }
guest() {
  root >"$VM/guest.out" 2>>"$LOG" || :
  while IFS= read -r l; do case $l in PASS*|FAIL*) log "$l" ;; *) printf '%s\n' "$l" >>"$LOG" ;; esac; done <"$VM/guest.out"
  grep -q '^fails=' "$VM/guest.out" || log "FAIL the check block on the VM did not finish (see $LOG)"
}

# prelude: what each stage's block on the VM starts with
prelude() { cat <<'EOF'
fails=0
cd /
check() { if (eval "$2") >>$G/check.log 2>&1; then echo "PASS $1"; else echo "FAIL $1"; fails=$((fails+1)); fi; }
G=/var/tmp/ti-gate # row holds the record's four columns once there is one
mkdir -p $G
A=/var/lib/agentbox
B=$A/current/bin/agentbox IMG=$A/data/images/task CF=$A/current/image/task/Containerfile
V=$($B version)
W=$A/data/workspaces/ti
# img KEY: that line of agentbox status's image section
img() { $B status 2>/dev/null | awk -v k="  $1: " '/^[^ ]/ {s = $0} s == "image" && index($0, k) == 1 {print substr($0, length(k) + 1)}'; }
# reaches STATE SECONDS: the image gets to that state; from a build, failed ends the wait too
reaches() { i=0; until s=$(img state); [ "$s" = "$1" ]; do i=$((i+1)); [ $i -lt "$2" ] && [ "$s" != failed ] || { $B status; return 1; }; sleep 1; done; echo "$1 after $i s"; }
sql() { python3 -c 'import sqlite3, sys
for r in sqlite3.connect("file:%s?mode=ro" % sys.argv[1], uri=True).execute(sys.argv[2]): print(*r)' "$@"; }
row() { sql $A/rootd.db "select id, archive_sha256, config_digest, release from task_images order by built_at desc limit 1"; }
restart_rootd() { systemctl restart agentbox-rootd.service && systemctl is-active -q agentbox-rootd.service; }
# upod AGENT ARGS: podman as that agent, in its user manager
upod() { a=$1; shift; systemctl start "user@$(id -u "ag-$a").service" && systemd-run --user -M "ag-$a@" --wait --pipe --quiet --collect podman "$@" </dev/null; }
field() { $B task list | python3 -c 'import json,sys; t=[x for x in json.load(sys.stdin)["tasks"] if x["task"]==sys.argv[1]]; print(t[0].get(sys.argv[2],"") if t else "")' "$1" "$2"; }
wait_end() { i=0; while [ -z "$(field "$1" end_reason)" ]; do i=$((i+1)); [ $i -lt 1800 ] || return 1; sleep 0.5; done; }
# new AGENT SCRIPT: agentbox task new of a sh task, its reply in $G/new and its id in $G/id
new() { echo "$2" | $B task new --agent "$1" --cli sh --deadline 15m > $G/new 2>&1; r=$?; cat $G/new; sed -n 's/.*"task":"\(task_[0-9A-Z]*\)".*/\1/p' $G/new > $G/id; return $r; }
# runs AGENT SCRIPT: that task completes
runs() { new "$1" "$2" && T=$(cat $G/id) && wait_end "$T" && [ "$(field "$T" end_reason)" = completed ]; }
# refused AGENT WORDS: task new fails with a reply that holds WORDS
refused() { ! new "$1" true && grep -qF "$2" $G/new; }
# only AGENT DIGEST: the agent's podman holds that one image, or none for ""
only() { ims=$(upod "$1" images -q --no-trunc | sort -u) && echo "$1 has: $ims" && [ "$ims" = "$2" ]; }
# has AGENTS: agentbox status says within 10 min that the podman of each, and of no other, has the image
has() { i=0; until [ "$(img agents)" = "$1" ]; do i=$((i+1)); [ $i -lt 600 ] || { $B status; return 1; }; sleep 1; done; }
# whole AGENT: its podman has the image by rootd's one name, with as many files as ti's
whole() { files() { upod "$1" run --rm --pull=never --network=none "$CFG" find / -xdev -type f 2>/dev/null | wc -l; }; n=$(files ti) m=$(files "$1")
  upod "$1" images --format "{{.Repository}}:{{.Tag}}" > $G/names; echo "ti's has $n files, $1's $m"; cat $G/names; [ "$n" -gt 10000 ] && [ "$n" = "$m" ] && [ "$(cat $G/names)" = "localhost/agentbox-task:$(echo "${CFG#sha256:}" | cut -c1-12)" ]; }
EOF
}
postlude() { cat <<'EOF'
check "no failed units" '[ -z "$(systemctl --failed --no-legend --plain)" ]'
sed 's/^/  | /' $G/check.log | tail -c 200000; : > $G/check.log # the checks' own output: the lines a tool printed count for nothing here
echo "fails=$fails"
EOF
}

for s; do case $s in
install)
  # the second key that hack/cli-gate.sh's install seeds: its checks, which clis runs, look for the comment
  [ -f "$VM/id_canary" ] || ssh-keygen -q -t ed25519 -N "" -C canary.person@example.invalid -f "$VM/id_canary"
  SEED_SSH_KEY=$(cat "$VM/id_canary.pub") hack/gate.sh none "$BOOT" >>"$LOG" 2>&1 || die "hack/gate.sh none failed; see $VM/gate-$G.txt"
  log "PASS install: hack/gate.sh none (install, release pipeline, firstboot, no failed units)" ;;
build)
  up
  { prelude; cat <<'EOF'
check "the test box runs the stub: agentbox status says so, and it built no image" '[ "$(img state)" = "test image" ] && [ ! -e $IMG ] && [ -z "$(row 2>/dev/null)" ]'
mkdir -p /etc/systemd/system/agentboxd.service.d && printf '[Service]\nEnvironment=AGENTBOX_TEST_CLI=sh\n' > /etc/systemd/system/agentboxd.service.d/50-ti.conf
rm -f /etc/systemd/system/agentbox-rootd.service.d/50-gate.conf
systemctl daemon-reload && systemctl restart agentboxd.service

# --- one byte of the Containerfile changed ---
alerts() { cat $A/audit/seg-*.jsonl | grep '"type":"ALERT"' | grep '"reason":"task_image_failed"' > $G/alerts; wc -l < $G/alerts; }
sent() { sql /var/lib/ntfy/cache.db "select count(*) from messages where topic='$(cat $A/control/ntfy/alerts.topic)' and title='agentbox: task image'"; }
queued() { sql $A/rootd.db "select (select count(*) from alert_outbox) + (select count(*) from audit_outbox)"; }
units() { journalctl -q -o cat --since "$T0" -u "osbuild-image@*" -u "osbuild-fetch@task-*"; }
failed() { i=0; until [ "$(img state)" = failed ]; do i=$((i+1)); [ $i -lt 120 ] || return 1; sleep 0.5; done; $B status; }
cp -p "$(readlink -f $CF)" $G/Containerfile
printf ' ' | dd of=$CF bs=1 seek=$(( $(stat -Lc %s $CF) - 1 )) conv=notrunc status=none
T0=$(date '+%Y-%m-%d %H:%M:%S')
check "a Containerfile changed by one byte: agentbox status says failed, with IMAGE_RELEASE_SHA256 and the next try" '
  [ "$(cmp -l $G/Containerfile $CF | wc -l)" = 1 ] && restart_rootd && failed && img error | grep -q IMAGE_RELEASE_SHA256 && [ -n "$(img nextTry)" ]'
check "  ... it wrote nothing: no unit of the image ran, no data/images/task and no task_images row" '
  [ ! -e $IMG ] && [ -z "$(row)" ] && [ -z "$(units)" ]'
# ntfy restarts with rootd (Requires=), so an alert of rootd's first second goes out with the outbox's next try, 10 s later
check "  ... one ALERT task_image_failed with the release, and one ntfy alert, though rootd started again" '
  sleep 5; restart_rootd && failed || exit 1; sleep 5; i=0; until [ "$(queued)" = 0 ]; do i=$((i+1)); [ $i -lt 30 ] || break; sleep 1; done
  echo "$(alerts) ALERT, $(sent) ntfy alert, $(queued) queued"; cat $G/alerts
  [ "$(queued)" = 0 ] && [ "$(alerts)" = 1 ] && grep -qF "\"release\":\"$V\"" $G/alerts && [ "$(sent)" = 1 ]'
check "agent add works before the first image" '$B agent add --name ti && only ti ""'
check "  ... and task new is refused task_image_pending" 'refused ti "\"reason\":\"task_image_pending\""'
check "  ... and attach says why" '$B attach --agent ti --cli bash </dev/null >$G/at 2>&1; r=$?; cat $G/at; [ $r = 1 ] && grep -q "has not built its first task image yet" $G/at'
cat $G/Containerfile > $CF

# --- the real build, a RUN step of it on the way ---
# came: ten .debs of the image have come
came() { i=0; until [ "$(ls $IMG/task-*/fetch/debs/*.deb 2>/dev/null | wc -l)" -ge 10 ]; do i=$((i+1)); [ $i -lt 1200 ] || return 1; sleep 0.5; done; }
check "with the release's own bytes, the box fetches its inputs, until a restart of rootd once ten .debs have come" '
  cmp $G/Containerfile $CF && restart_rootd && came && restart_rootd'
# step: while the build runs, one process of a RUN step: its ids, privileges and network devices, and the fewest seccomp
# filters that a process of podman's has
step() { c=/sys/fs/cgroup/system.slice/system-osbuild\\x2dimage.slice; end=$(( $(date +%s) + 5400 ))
  while [ "$(date +%s)" -lt $end ] && [ ! -e $G/step.stop ]; do
    for p in $(find "$c" -path '*/build/*' -name cgroup.procs -exec cat {} + 2>/dev/null); do
      u=$(stat -c %u /proc/$p 2>/dev/null) && [ "${u:-0}" -ge 2113929216 ] || continue
      { grep -E '^(Name|Uid|Gid|NoNewPrivs|Seccomp):' /proc/$p/status && echo "uid_map $(cat /proc/$p/uid_map)" && echo "devices $(awk -F: 'NR > 2 {print $1}' /proc/$p/net/dev | xargs)"
        echo "filters $(cat "$c"/*/podman/cgroup.procs | while read -r q; do sed -n 's/^Seccomp_filters:.//p' /proc/$q/status; done | sort -n | head -1)"; } > $G/step.new 2>/dev/null &&
        grep -q '^devices .' $G/step.new && grep -q '^filters .' $G/step.new && mv $G/step.new $G/step && return
    done; sleep 0.2
  done; }
rm -f $G/step $G/step.stop; step & S=$!
check "  ... the next attempt keeps those .debs, builds the image and records it within 90 minutes" '
  reaches ready 5400 && units | grep "Need to get [0-9.,]* [kM]B/[0-9.,]* [kM]B of archives"; r=$?; journalctl -q -b -u agentbox-rootd.service -o cat --since "$T0" | grep "task image: "; exit $r'
touch $G/step.stop; wait $S
row > $G/row
read -r ID SUM CFG RELEASE < $G/row
check "  ... a RUN step ran as root of 65536 host ids from 0x7E000000 up, with a seccomp filter, no_new_privs and no network device but lo" '
  cat $G/step && [ "$(awk "/^uid_map/ {print \$2, \$3, \$4}" $G/step)" = "0 2113929216 65536" ] && grep -qx "Seccomp:.2" $G/step && grep -qx "NoNewPrivs:.1" $G/step && grep -qx "devices lo" $G/step'
check "  ... its archive is root's, in the shared stores' subvolume, with the recorded SHA-256 and config digest, and no input is left" '
  cat $G/row; ls -la $IMG; [ "$(ls -A $IMG)" = "$ID.tar" ] && [ "$(stat -c "%U %a %F" $IMG/$ID.tar)" = "root 444 regular file" ] &&
  [ "$(stat -c %d $IMG)" = "$(stat -c %d $A/data/images)" ] && [ "$(sha256sum < $IMG/$ID.tar | cut -d" " -f1)" = "$SUM" ] && [ "$RELEASE" = "$V" ] &&
  [ "$(python3 -c "import json, sys, tarfile
t = tarfile.open(sys.argv[1]); r = lambda n: json.loads(t.extractfile(n).read())
print(r(\"blobs/sha256/\" + r(\"index.json\")[\"manifests\"][0][\"digest\"][7:])[\"config\"][\"digest\"])" $IMG/$ID.tar)" = "$CFG" ]'
check "  ... agentbox status names it, and ti, whose podman holds it alone" '$B status; [ "$(img image)" = "$CFG" ] && [ "$(img release)" = "$V" ] && [ "$(img agents)" = "[\"ti\"]" ] && only ti "$CFG"'
cat > $G/probe.py <<'PY'
import ctypes, errno, os, re, socket
print("root", *sorted(os.listdir("/")))
print("etc", *sorted(os.path.relpath(os.path.join(d, f), "/etc") for d, _, fs in os.walk("/etc") for f in fs))
print("others", *sorted(e for d in ("/var", "/run", "/usr/local", "/dev/pts", "/dev/shm") for e in os.listdir(d)))
print("writable", *(d for d in ("/", "/etc", "/etc/containers/policy.json", "/usr") if os.access(d, os.W_OK)))
print("devices", *sorted(os.listdir("/sys/class/net")))
print("processes", sum(p.isdigit() for p in os.listdir("/proc")))
for p in ("/run/agentbox-rootd/rootd-admin.sock", "/run/systemd/private", "/run/dbus/system_bus_socket"):
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try: s.connect(p); print("connected", p)
    except OSError as e: print("refused", p, e.errno)
c = ctypes.CDLL(None, use_errno=True)
c.syscall(425, 1, None)  # io_uring_setup, on arm64 and amd64
print("io_uring", errno.errorcode.get(ctypes.get_errno()))
print("filters", re.search(r"^Seccomp_filters:\s*(\d+)", open("/proc/self/status").read(), re.M)[1])
PY
check "a unit with the build's properties has /usr and podman's policy of the host, read-only, and no more: no state, socket, terminal, /usr/local, other process or network" '
  $B osbuild image build-task --props > $G/props && { set --; while IFS= read -r p; do set -- "$@" -p "$p"; done < $G/props
    systemd-run --wait --pipe --quiet --collect "$@" /usr/bin/python3 -I -c "$(cat $G/probe.py)" < /dev/null > $G/probe.out; cat $G/probe.out; } &&
  grep -qxE "root bin dev etc lib( lib64)? proc run sbin sys tmp usr var" $G/probe.out && grep -qx "etc containers/policy.json" $G/probe.out && grep -qxE "others( tmp)?" $G/probe.out &&
  grep -qx writable $G/probe.out && grep -qx "devices lo" $G/probe.out && [ "$(sed -n "s/^processes //p" $G/probe.out)" -le 2 ] && [ "$(grep -c "^refused /run" $G/probe.out)" = 3 ]'
check "  ... io_uring, which makes sockets that the unit's limit on them never sees, answers ENOSYS there and not outside (#876)" '
  grep -qx "io_uring ENOSYS" $G/probe.out && python3 -I $G/probe.py | grep "^io_uring" | grep -vx "io_uring ENOSYS"'
check "  ... and each process of podman's in the build had one seccomp filter more than those properties give: the services', which refuses btrfs's ioctls" '
  grep "^filters" $G/step $G/probe.out && [ "$(sed -n "s/^filters //p" $G/step)" = $(( $(sed -n "s/^filters //p" $G/probe.out) + 1 )) ]'
EOF
  postlude; } | guest ;;
checks)
  up
  hack/vm.sh ssh 'cat > /tmp/taskimage-tools.sh' < hack/taskimage-tools.sh || die "copying the tools check to the VM failed"
  b=$(bootid)
  { prelude; cat <<'EOF'
read -r ID SUM CFG RELEASE < $G/row
U=$(id -u ag-ti)
cat > $W/look.sh <<'SH'
# what a task and an attach session see of their image, into /workspace/look
f=/etc/ssl/certs/ca-certificates.crt
{ echo "usr $(awk '$5 ~ "^/(usr|etc/ssl|etc/alternatives|etc/ld)" {print $5}' /proc/self/mountinfo | xargs)"
  echo "ca $(stat -Lc '%u:%g %a' $f) $(stat -c '%u:%g' /etc/ssl/certs) $(( $(grep -c BEGIN $f) > 100 ))"
  echo "write $( [ ! -w $f ] && ! (echo x >> $f) 2>/dev/null && ! (: > /etc/ssl/certs/new.pem) 2>/dev/null && echo refused)"
  echo "clis $(for c in claude codex opencode; do command -v $c; done | xargs)"; } > /workspace/look 2>&1
touch /workspace/looked
SH
# saw: that look is an image of the box's own: no mount of the host's /usr or /etc, and its own CLIs
saw() { cat $W/look && grep -qx "usr /usr/local/bin/agentbox" $W/look && grep -qx "clis /usr/local/bin/claude /usr/local/bin/codex /usr/local/bin/opencode" $W/look; }
wait_for() { i=0; until [ -e "$1" ]; do i=$((i+1)); [ $i -lt 240 ] || return 1; sleep 0.5; done; }
check "a task's container is the recorded image by its config digest, with --pull=never" 'rm -f $W/look $W/looked; new ti "sh /workspace/look.sh; sleep 600" && T=$(cat $G/id) && wait_for $W/looked &&
  upod ti container inspect --format "{{.Image}} {{.Config.CreateCommand}}" "task-$T" > $G/ctr; r=$?
  { upod ti rmi -i "${CFG#sha256:}"; echo "exit $?"; upod ti ps --format "{{.Names}}"; } > $G/rmi 2>&1; $B task stop --task "$T" && wait_end "$T"; cat $G/ctr
  [ $r = 0 ] && grep -q "^${CFG#sha256:} " $G/ctr && grep -q -- " --pull=never " $G/ctr && grep -qF " $CFG /usr/local/bin/agentbox taskrun]" $G/ctr'
check "  ... podman removes no image that a live task runs, but with -f, which rootd leaves out then" '
  cat $G/rmi; grep -q "^exit [1-9]" $G/rmi && grep -qx "task-$(cat $G/id)" $G/rmi'
check "  ... it mounts nothing of the host's /usr or /etc: its claude, codex and opencode are the image's" 'saw'
check "  ... #522: its CA bundle and /etc/ssl/certs are root's, and the task can't write either" 'grep -qx "ca 0:0 644 0:0 1" $W/look && grep -qx "write refused" $W/look'
check "an attach session's container is the same image, with no mount of the host's /usr or /etc" '
  trap "" PIPE; rm -f $W/look $W/looked $G/tty; mkfifo $G/tty; { timeout 180 $B attach --agent ti --cli bash < $G/tty > $G/at 2>&1 & } ; exec 3> $G/tty
  i=0; until N=$(upod ti ps --format "{{.Names}}" | grep "^attach-"); do i=$((i+1)); [ $i -lt 60 ] || break; sleep 1; done
  upod ti container inspect --format "{{.Image}}" "$N" > $G/ctr; sleep 3; printf "sh /workspace/look.sh\nexit\n" >&3; exec 3>&-; wait_for $W/looked; wait; cat $G/at $G/ctr
  [ "$(cat $G/ctr)" = "${CFG#sha256:}" ] && saw && grep -q "token scan: clean, tasks may start" $G/at'
# typed as a person does: git starts neither without a terminal. What the terminal echoes has the $, the answer the value. sudo leaves TERM
# unknown here, and in such a terminal less asks for RETURN first
check "#1097 git in an attach session shows a log in its pager, and opens the editor for a commit's message" '
  trap "" PIPE; rm -f $G/tty; mkfifo $G/tty; { TERM=xterm-256color timeout 180 $B attach --agent ti --cli bash < $G/tty > $G/at 2>&1 & } ; exec 3> $G/tty
  i=0; until upod ti ps --format "{{.Names}}" | grep -q "^attach-"; do i=$((i+1)); [ $i -lt 60 ] || break; sleep 1; done; sleep 3
  for l in "cd /tmp && git init -q r && cd r && git config user.name t && git config user.email t@example.com" "git commit -q --allow-empty -m one" "git log; echo log=\$?" "git commit --allow-empty"; do
    printf "%s\n" "$l" >&3; sleep 2; done
  printf "iwritten in the editor\033:wq\r" >&3; sleep 2; printf "git log -1 --format=%%s >m; echo subject=\$(cat m)\nexit\n" >&3; exec 3>&-; wait; cat -v $G/at
  grep -q "log=0" $G/at && grep -q "subject=written in the editor" $G/at'

install -m 0644 /tmp/taskimage-tools.sh $W/taskimage-tools.sh; rm -f $W/tools
t0=$(date +%s)
check "hack/taskimage-tools.sh runs in a task to its end" 'runs ti "sh /workspace/taskimage-tools.sh > /workspace/tools 2>&1"; r=$?; cat $W/tools; [ $r = 0 ] && grep -q "^fails=" $W/tools'
echo "the tools took $(( $(date +%s) - t0 )) s"
grep '^PASS\|^FAIL' $W/tools | sed 's/ / in a task: /'
n=$(grep -c '^FAIL' $W/tools) || :
fails=$((fails + ${n:-0}))
rm -f $W/taskimage-tools.sh $W/tools

# --- one byte appended to the archive ---
$B agent list | grep -q '"name":"tj"' && $B agent remove --name tj >/dev/null
T0=$(date '+%Y-%m-%d %H:%M:%S')
printf x >> $IMG/$ID.tar
check "one byte appended to the archive: a new agent's load is refused IMAGE_RECORD_SHA256, and its podman holds no image" '
  $B agent add --name tj && refused tj "\"code\":\"IMAGE_RECORD_SHA256\"" && only tj "" && journalctl -q -u agentbox-rootd.service -o cat --since "$T0" | grep -q "task image: agent tj: IMAGE_RECORD_SHA256"'
check "  ... an agent that has the image still runs a task" 'runs ti true'
check "  ... and the box builds the image again" 'i=0; until [ "$(img state)" = building ]; do i=$((i+1)); [ $i -lt 60 ] || { $B status; exit 1; }; sleep 0.5; done'
truncate -s -1 $IMG/$ID.tar
# an older image of the box's in ti's podman, as after an upgrade: the base stands in for it
OLD=$(cat $A/data/images/bases/*.config)
check "ti's podman has an older image too, which the box recorded" '
  install -m 0644 $A/data/images/bases/*.tar $W/old.tar && upod ti load -q -i $W/old.tar && upod ti untag ${OLD#sha256:} && upod ti tag ${OLD#sha256:} localhost/agentbox-task:old; r=$?; rm -f $W/old.tar; [ $r = 0 ] &&
  python3 -I -c "import sqlite3, sys
with sqlite3.connect(sys.argv[1], timeout=30) as c: c.execute(\"INSERT INTO task_images(id, archive_sha256, config_digest, release, built_at) VALUES(?,?,?,?,1)\", (\"task-old\", \"0\" * 64, sys.argv[2], \"0.0.0\"))" $A/rootd.db $OLD &&
  [ "$(upod ti images -q --no-trunc | sort -u | wc -l)" = 2 ]'
# as a task that ends on a full disk: podman can't write there that the container is gone. btrfs reserves more than it uses, and a sync
# gives the rest back
cat > $W/fill.sh <<'SH'
i=0
for n in 1 2 3; do
  for s in 1G 64M 1M 4K; do while fallocate -l $s /workspace/fill.$i 2>/dev/null; do i=$((i+1)); done; done
  while [ $i -lt 100000 ] && (: > /workspace/fill.$i) 2>/dev/null; do i=$((i+1)); done; sync
done
echo "$i files fill the disk"
SH
check "#1001 a container of that image fills ti's disk and ends: podman can't remove it, and once there is room again it still keeps the image" '
  upod ti run --rm --pull=never --network=none --userns=keep-id --name left -v $W:/workspace ${OLD#sha256:} sh /workspace/fill.sh; echo "exit $?"; rm -f $W/fill.*; sync
  upod ti ps -a --external; [ "$(upod ti ps -a --external --format "{{.Names}}")" = left ] && ! upod ti rmi -i ${OLD#sha256:}'
# high: memory.high of the unit that loads tj's image, once it runs
high() { i=0; until p=$(pgrep -of "^/usr/bin/podman load") && cat "/sys/fs/cgroup$(cut -d: -f3 /proc/$p/cgroup)/memory.high" > $G/high; do i=$((i+1)); [ $i -lt 3000 ] || return; sleep 0.2; done; }
rm -f $G/high; high 2>/dev/null & H=$!
check "  ... with that byte gone and rootd started again, that build ends with nothing left, and tj gets the image and runs a task" '
  restart_rootd && reaches ready 600 && [ "$(row | cut -d" " -f3)" = "$CFG" ] && [ "$(ls -A $IMG)" = "$ID.tar" ] && [ -z "$(systemctl list-units --plain --no-legend "osbuild-image@*" "osbuild-fetch@task-*")" ] &&
  only tj "$CFG" && runs tj true && [ "$(img agents)" = "[\"ti\",\"tj\"]" ] && whole tj'
wait $H
check "  ... that load ran with a bound on its page cache, so it can't fill tj's share of memory with it (#218)" 'echo "memory.high $(cat $G/high)"; [ "$(cat $G/high)" = 268435456 ]'
check "  ... and the older image is gone from ti's podman" 'only ti "$CFG"'
check "  ... and so is the container that kept it" 'L=$(upod ti ps -a --external --format "{{.Names}}") && echo "containers: $L" && [ -z "$L" ]'

# --- a load that ends early ---
S=$A/data/agents/tj/storage
# again: tj's podman loses the image, and rootd, started again, loads it; returns once podman has written 1 GiB of it
again() { upod tj rmi -f "${CFG#sha256:}" && restart_rootd || return 1; i=0; until [ "$(du -sm $S/load 2>/dev/null | cut -f1)" -gt 1024 ] 2>/dev/null; do i=$((i+1)); [ $i -lt 1500 ] || return 1; sleep 0.2; done; du -sm $S/load; }
check "a load that is killed half-way leaves none of podman's copies of the archive in tj's store" '
  again && pkill -9 -f "^/usr/bin/podman load" || exit 1; i=0; while [ -e $S/load ]; do i=$((i+1)); [ $i -lt 50 ] || exit 1; sleep 0.2; done; ls -A $S; ! ls -d $S/container_images_*'
check "  ... and tj's next start loads the image again, whole" 'new tj true; has "[\"ti\",\"tj\"]" && whole tj && runs tj true'
check "tj's podman loads it once more, up to the end of podman load" 'again && while pgrep -f "^/usr/bin/podman load"; do sleep 0.1; done > /dev/null'
EOF
  postlude; } | guest
  hack/vm.sh cut >>"$LOG" 2>&1 || die "vm.sh cut failed"
  wait_boot "$b" 900 || die "no SSH after the power cut"
  { prelude; cat <<'EOF'
read -r ID SUM CFG RELEASE < $G/row
check "the power went then. After that boot, a task of ti's runs as soon as agentboxd takes it" '
  i=0; until systemctl is-active -q agentbox-rootd.service && systemctl is-active -q agentboxd.service; do i=$((i+1)); [ $i -lt 300 ] || exit 1; sleep 1; done
  t0=$(date +%s); runs ti true; r=$?; echo "it took $(( $(date +%s) - t0 )) s"; journalctl -q -b -u agentbox-rootd.service -o cat | grep "task image: \|podman"; [ $r = 0 ]'
check "  ... with the image it had, and no new build" 'reaches ready 300 && only ti "$CFG" && [ "$(row | cut -d" " -f3)" = "$CFG" ] && [ -z "$(journalctl -q -b -o cat -u "osbuild-image@*")" ]'
check "  ... and rootd loads tj's image again, whole: a power cut can take files of a load that podman takes for whole" '
  has "[\"ti\",\"tj\"]" && journalctl -q -b -u agentbox-rootd.service -o cat | grep "agent tj has $CFG, loaded in" && whole tj && runs tj true'
check "agent remove tj: its archive has its workspace, and its podman store without the copy of the image" '
  a=$A/data/archive/agent-$(($(id -u ag-tj) - 70000)); [ -e $W/../tj ] && [ ! -e $a ] && $B agent remove --name tj && ls -lA $a $a/agent $a/agent/storage && [ -d $a/workspace ] && [ -d $a/agent/storage ] && [ -z "$(ls -A $a/agent/storage)" ]'
timeout 600 systemctl is-system-running --wait
EOF
  postlude; } | guest ;;
fetch)
  up
  { prelude; cat <<'EOF'
E=$A/control/egress
# root writes common.list: a grant to it waits for an approver's signature (#359). With a rename, as a list read half-written
# allows nothing
check "registry.npmjs.org:443 and pypi.org:443 on common.list, written as root" '
  install -d -m 0755 $E && { cat $E/common.list 2>/dev/null; printf "registry.npmjs.org:443\npypi.org:443\n"; } > $E/.ti-common && chmod 0644 $E/.ti-common && mv $E/.ti-common $E/common.list && $B egress list'
check "#336 C.2 in a task of the box's own image: curl fetches left-pad from npm and pip's page from PyPI through the proxy" '
  rm -f $W/npm.json $W/pypi.html
  runs ti "curl -fsS https://registry.npmjs.org/left-pad -o /workspace/npm.json; curl -fsS https://pypi.org/simple/pip/ -o /workspace/pypi.html" && ls -la $W/npm.json $W/pypi.html &&
  [ "$(python3 -c "import json, sys; print(json.load(open(sys.argv[1]))[\"name\"])" $W/npm.json)" = left-pad ] && grep -q "pip-[0-9.]*-py3-none-any.whl" $W/pypi.html'
check "  ... each by one CONNECT, which tainted the task" 'T=$(cat $G/id); cat $A/audit/seg-*.jsonl | grep "\"type\":\"TAINT\"" | grep "\"task:$T\"" | grep -o "\"proxy:[a-z.:0-9]*\"" | sort > $G/taints; cat $G/taints
  [ "$(cat $G/taints | xargs)" = "proxy:pypi.org:443 proxy:registry.npmjs.org:443" ]'
EOF
  postlude; } | guest ;;
clis)
  r=0; KEEP_VM=1 hack/cli-gate.sh checks >>"$LOG" 2>&1 || r=$?
  n=$(grep -c ' PASS ' "$VM/cli-gate.txt") || :
  if [ $r = 0 ]; then log "PASS hack/cli-gate.sh checks on the image the box built: $n checks"
  else log "FAIL hack/cli-gate.sh checks on the image the box built: exit $r, $n checks passed"; grep ' FAIL \| ABORT ' "$VM/cli-gate.txt" | cut -d' ' -f2- | while IFS= read -r l; do log "  $l"; done; fi ;;
*) die "unknown stage $s (install, build, checks, fetch or clis)" ;;
esac; done
[ -n "${KEEP_VM:-}" ] || echo 'systemctl poweroff' | root >/dev/null 2>&1 || :
grep -q '^[0-9:]* FAIL' "$OUT" && { echo "task image gate: FAIL; see $OUT"; exit 1; }
grep -q 'ABORT' "$OUT" && exit 1
echo "task image gate: all checks passed"
