#!/bin/sh
# Weeks 5-6 task gate (PLAN.md row 5-6; ARCHITECTURE.md §4.2, §10, Appendix C; issues #13, #14, #103, #104, #106, #155,
# #950, #985 and #995) on the local QEMU VM, UEFI, none mode, through the real rootd, agentboxd and auditd and rootless podman.
#   hack/tasks-gate.sh [install|checks|slow ...]   default: install checks, in order
# install  hack/gate.sh none: the unattended install and the release pipeline, so podman, the units, the seccomp
#          profile and the PAM line arrive the real way. Last, the box builds its own task image (#970).
# checks   An agent (`agentbox agent add`, rootd's agent.add) runs tasks started with `agentbox task new` on
#          rootd-admin.sock, dispatched by agentboxd, launched by rootd; prompts reach the task on stdin and run as sh
#          scripts (AGENTBOX_TEST_CLI=sh on agentboxd). A prompt of gate.MaxPrompt bytes as JSON counts it, full of '<'
#          and newlines, reaches the task whole; one byte more, the CLI refuses (#213). A task whose output is 16 KiB of
#          ESC bytes, 96 KiB as JSON, still posts its result and completes (#223). A task's mounts are task.Argv's
#          fixed list and the ones podman adds, each from its own source (hack/task-secret-scan.sh, run in the task); a
#          volume in a containers.conf drop-in fails that check. The same scan, given a needle the task plants raw in
#          /dev/shm, as base64 in HOME, as hex in /tmp and in a process's environ, finds it there and nowhere else (PLAN.md
#          row 7-8: no credential of any kind inside a task). The task can make files only in /workspace, /tmp, HOME,
#          /var/tmp and /dev/shm, each named by `agentbox why --errno EROFS` (#223). While a task runs, its witness FIFO
#          and its gate, proxy, keys and git sockets exist, and `agentbox sockets check` passes (#216). Each gate item
#          of #13 and #14:
#          - a task plants Claude, Codex and opencode hooks, settings and MCP config, in HOME and in the workspace,
#            and a SKILL.md frontmatter hook: the next task's HOME holds only the generated configs, hooks are off, and
#            its MCP config names agentbox mcp alone (#101).
#            The real Claude Code CLI (hack/clis.sh's pin, as in attach-gate.sh) run without the
#            task flags on the host runs the workspace SessionStart hook and .mcp.json server (the control); run the
#            same way in a task (the image's managed settings) or as `--cli claude`, it runs neither. A skill's frontmatter hook needs a model turn, so only the shared
#            disableAllHooks switch is checked for it;
#          - agent.attach is refused while a task of the agent runs;
#          - a task tainted mid-run makes the next task start tainted; agentbox agent list and agentbox status say that gt's
#            workspace is clean on the fresh box, tainted with that task's source and taint.db's time once it ended, unknown
#            while auditd is stopped, when status still has its other sections, and clean after a signed clear (#951);
#          - user-unit and container-config escapes fail;
#          - a task that traps SIGTERM and forks `sleep infinity` leaves no process in its unit cgroup and no libpod-*
#            cgroup under user@<uid>.service within 20 s of its timeout and of cgroup.kill, and the next task sees no
#            workspace writes from it;
#          - canceling a running task removes its container and sockets within 5 s, also with auditd stopped;
#          - restarting each broker mid-task (stand-ins: `agentbox broker-stub` on svc-proxy, svc-keys and svc-git,
#            since the brokers come in weeks 7-8; and agentboxd, the gate) doesn't break the task: its calls reach
#            the new process on the same socket path, with no relaunch;
#          - 20 consecutive launches each take under 300 ms over the user bus, open one login session, and run no
#            update-motd.d; the check's line holds all 20 times, and the host's load average is logged before and
#            after the checks, so a failure on a busy host can be told apart from a slow launch (#455); after them
#            rootd holds no inotify instance (#934);
#          - a btrfs ioctl from a task fails with EOPNOTSUPP, also with high cmd bits set (#14); copy_file_range
#            from the bind-mounted agentbox binary gets ENOSYS, and cp still copies it, sharing no extent (#205);
#          - a task opens only AF_UNIX, AF_INET, AF_INET6 and NETLINK_ROUTE sockets, on the low 32 bits of the family,
#            and AF_UNIX socketpairs; it can't make namespaces with clone, unshare or setns, and clone3 gets ENOSYS
#            (#155);
#          - of AF_INET and AF_INET6 a task opens only TCP, MPTCP, UDP and ICMP sockets, and it has no keyctl and no
#            TCP_AO_ADD_KEY. The kernel looks for no module for what a task asks for, and it does for such calls by root
#            outside a container. Two loops in a task, one that asks for an unknown protocol and one of a program that
#            crashes, leave a busy unit of system.slice about half of the CPU. The first of them outside a container,
#            which has no profile, leaves it more: each modprobe runs in agentbox-modprobe.service. A crash starts no
#            program: apport.service is masked, and core_pattern is a file. The box still loads a module on demand, also
#            with that unit stopped (#995);
#          - the agent's podman reads only its root-owned storage.conf, also with storage.conf.d drop-ins planted (#124);
#          - after its user manager restarts under a running rootd, the next 3 tasks start and stop cleanly with the
#            pause process in the user manager (#149);
#          - a dead pause process whose PID an agent-uid process took (the podman 5.7 bug) doesn't stop the next task,
#            and rootd audits PAUSE_PID_STALE (#125);
#          - after its user manager gets SIGKILL under a task, every podman call of the agent fails (the control), and
#            the next task completes, as does an attach session after a second one: rootd clears podman's runtime state
#            as a reboot would. The next task completes too after a restart of rootd under a task, which takes the user
#            manager along. A podman that fails for another reason refuses the next task with podman's own words: while
#            a task runs, the user manager and that task go on; with none, one repair is tried first (#851);
#          - taskrun's isolation probe: a network interface, a default route, a sibling task's socket dir (at its host
#            path, and at the task's own git mount point, which only mountinfo shows; the probe names it, #223) and an
#            abstract socket, each added on its own through a wrapper over podman, stop the task with
#            TASK_ISOLATION_PROBE before the CLI runs, with an audit ALERT and an ntfy alert; a normal task passes it in
#            under 100 ms (#106); a probe failure the CLI posts itself fails its task with no alert (#183), also after
#            agentboxd restarts, since rootd keeps the probe state (#221); with the bonding and ipip modules loaded, a
#            task sees bonding_masters and a down tunl0 and still passes (#223);
#          - every task start takes a read-only snapshot of the workspace in qgroup 1/N; after a task runs
#            rm -rf /workspace/*, agentbox task undo replies a signed workspace.restore P and its laptop step, and
#            changes nothing; the Mac's own agentbox approve, built from this checkout, with the VM key (approver #1),
#            shows its diff with the control paths first and signs it, and the restore puts back a tree with the same
#            digest, keeping the taint the snapshot had, and the next task scans it for credentials first (#222, #360);
#            a second undo of that task binds an empty diff, and a file the agent writes after it makes that one
#            STALE:cas_changed once signed (#360); 7 tasks later 5 task-start
#            snapshots are left, and no clean-baseline or pre-restore one is pruned (#103); a nested subvolume made on
#            the host refuses the task-start snapshot with NESTED_SUBVOLUME (#184) and taints the workspace (#222); a
#            workspace file sharing extents outside 1/N (a host reflink) makes the
#            task-start snapshot mark qgroups inconsistent: that task is refused BUSY before any launch, rootd alerts
#            and repairs, and with the file and its snapshot gone the next task starts (#205);
#          - a new agent's workspace is scanned for credentials (gitleaks rules) in a unit with only loopback; a
#            GitHub token planted before its first task blocks it, naming the file and type; --ack-secrets 1 lets it
#            start; acked again, the next task starts, and a different token written at that file and line blocks the
#            task after a pypi.org grant scans again (a grant waits for an approver's signature, which this gate
#            denies); a token only in a file name blocks the next task, shown as (a name holding a github-pat), in no
#            reply, journal or rootd.db (#224); once removed, the next task starts (#104). The grants' own scan checks
#            (#208, #222) are hack/egress-gate.sh's, on the signed grant (#359);
#          - with two agents, each holding an equal part of 75% of RAM, a task unit has memory.oom.group 1; a task that
#            fills its tmpfs HOME past its agent's part ends failed, killed whole by the kernel at its agent's slice
#            limit, in no global OOM; its tmpfs is freed, and the other agent's task runs on and completes (#218);
#          - agentboxd's store (#950): a task that the podman wrapper holds while agentboxd restarts still gets its prompt
#            of gate.MaxPrompt bytes. With agentboxd and its socket unit stopped, a task prints a random word and ends, and
#            a second task's cgroup is killed: once both units run again, `agentbox task result` prints the word (ROW13-23),
#            and says no result (failed, agentboxd_restart) for the second (ROW13-24). It says how a canceled task, one
#            past its deadline and an unknown id ended, and escapes each ESC byte of an answer. A task that prints 120 MB
#            holds at most 51 MB of it, and so does one that writes them to its error stream and fails: its answer ends
#            with the end of that, and the journal has none of it (#1137). state/, memory/ and state.db have the owner,
#            mode and attributes they need, also after a chown to root and `agentbox reconcile`; in agentboxd's mount
#            namespace the rest of /var/lib/agentbox is read-only. On a disk so full that 2/0's limit is 1 byte, a task
#            can't write its workspace, and agentboxd, killed then, starts again and takes the task's result;
#          - agentbox task watch (#1143) prints a line of each stream while the task waits for a file, then what the task
#            prints right before its end, then what agentbox task result prints. With agentboxd and its socket unit stopped
#            for 10 seconds in the middle it says so, goes on afterwards, and prints no line twice. Of 200 MB it prints a
#            part and says how much is missing. It ends by itself once nobody reads it. Of a task that has ended it prints
#            the result alone;
#          - the end alert (#136): none of the gate's tasks before it sent one, as no phone is set up; with phone setup's
#            record in place, a task that ends sends ntfy one alert, whose title and text are the gate's own bytes: the
#            task's id and agent, how it ended (finished, failed, stopped by a person, at its deadline), the 2 commits it
#            pushed to the real agentbox-git and its 1 open ask. That task prints the alert's own words with other
#            numbers, and puts them in its commit messages, its branch name and its ask's reason. An end while ntfy is
#            stopped sends its alert once, after a rootd restart. The 6th alert of the hour says it is the last for now, a
#            7th end sends none, and the next alert, once alerts.task_ends_hour is raised, counts it; at 0 none goes out.
#            Then the VM reboots with a task running, and its one alert says it was lost when the box restarted.
# slow     A disk that writes 20 MiB a second and stops for about 8 seconds three times a minute, as an SD card does while it
#          tidies up inside, and ten agents, so each one's part of the RAM is as small as that of eight agents beside an app
#          (#985). A task writes twice that part, far faster than the disk takes it: to one file, to four at once, through a
#          mapping, to many small files and as a git clone. Each time it completes, and the kernel ends no process of its
#          agent's: what waits for the disk counts in the part, but #878's limit on it is far smaller, and it holds while the
#          disk stands still. A task that needs more memory than the part is still ended within a minute.
# The prune at each task start can raise rootd's quota fence for a while: the checks wait it out, and run a task new,
# task undo or attach that it refused again (#230).
# PASS/FAIL lines go to .vm/tasks-gate.txt, command output to .vm/tasks-gate.log; exit 1 on any FAIL.
# AGENTBOX_VM_ID and AGENTBOX_ISO_DIR pass through to vm.sh and gate.sh. Test VMs only (password "x").
set -eu
ROOT=$(cd "$(dirname "$0")/.." && pwd)
cd "$ROOT"
VM="$ROOT/.vm"
[ $# -gt 0 ] || set -- install checks
OUT="$VM/tasks-gate.txt" LOG="$VM/tasks-gate.log"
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
# shellcheck source=hack/clis.sh
. hack/clis.sh

# signer: the laptop (#360). For each request the check block leaves in /run/tg-sign, the Mac's own agentbox approve
# fetches the op over ssh, checks and shows it, types yes and signs its H with the VM key, approver #1 boxadmin; its
# exit code and output go back to the box. A watcher session lists each request once; it writes a line each pass, so
# it ends once this side stops reading. A refusal is an answer like any other (set +e, in this background job only).
signer() {
  set +e
  hack/vm.sh ssh 'pkill -u boxadmin -f "[c]d /run/tg-sign" || :'
  hack/vm.sh ssh 'cd /run/tg-sign || exit 1; while echo; do for f in *.req; do
    [ -e "$f" ] || continue; i=${f%.req}; mv "$f" "$i.taken" && echo "$i"; done; sleep 0.2; done' |
  while read -r id; do
    [ -n "$id" ] || continue
    echo yes | env -i PATH=/usr/bin:/bin HOME="$L/home" TERM=dumb "$L/agentbox" approve --box tgbox --ssh-config "$L/ssh.conf" --key "$VM/id_vm" \
      "$id" > "$L/$id.out" 2>&1
    rc=$?
    { echo "laptop $id: exit $rc"; cat "$L/$id.out"; } >>"$LOG"
    { echo $rc; cat "$L/$id.out"; } | hack/vm.sh ssh "cat > /run/tg-sign/$id.rc.tmp && mv /run/tg-sign/$id.rc.tmp /run/tg-sign/$id.rc"
  done
}

for s; do case $s in
install)
  OWN_IMAGE=1 hack/gate.sh none >>"$LOG" 2>&1 || die "hack/gate.sh none failed; see $VM/gate-none.txt"
  log "PASS install: hack/gate.sh none (install, release pipeline, firstboot, no failed units)" ;;
checks)
  # the laptop: in $L, the Mac's agentbox, built from this checkout, an ssh config with the VM key, and a HOME of its own
  L=$(mktemp -d /tmp/agentbox-tasks-gate.XXXXXX)
  trap '[ -z "${WPID:-}" ] || pkill -P "$WPID" 2>/dev/null || :; kill ${WPID:-} 2>/dev/null || :; rm -rf "$L"' EXIT
  mkdir -p "$L/home"
  go build -o "$L/agentbox" ./cmd/agentbox || die "build the Mac's agentbox"
  { printf 'Host tgbox\n  HostName 127.0.0.1\n  Port %s\n  User boxadmin\n  IdentityFile %s\n  IdentitiesOnly yes\n' "$((2222 + ${AGENTBOX_VM_ID:-0}))" "$VM/id_vm"
    printf '  StrictHostKeyChecking no\n  UserKnownHostsFile /dev/null\n  GlobalKnownHostsFile /dev/null\n  LogLevel ERROR\n  ConnectTimeout 10\n'; } > "$L/ssh.conf"
  up
  cli_copy claude /tmp/claude.tgz
  hack/vm.sh ssh 'cat > /tmp/task-secret-scan.sh' < hack/task-secret-scan.sh || die "copying the scan to the VM failed"
  sed -n '/^clearrec() {/,/^}/p' hack/pending-gate/lib.sh | hack/vm.sh ssh 'cat > /tmp/clearrec.sh' || die "copy clearrec"
  echo 'rm -rf /run/tg-sign && mkdir -m 0755 /run/tg-sign && chown boxadmin /run/tg-sign' | root || die "the laptop's request dir"
  signer >>"$LOG" 2>&1 &
  WPID=$!
  # #455: the host's own load, so a run whose launch times failed on a busy host can be told apart, and run again
  log "host load average before the checks: $(uptime | sed 's/.*load averages*: //'), $(getconf _NPROCESSORS_ONLN) CPUs"
  guest <<'EOF'
fails=0
cd / # runuser keeps the working dir, and the agent can't enter the admin's home
check() { if (eval "$2") >>/tmp/tg-check.log 2>&1; then echo "PASS $1"; else echo "FAIL $1"; fails=$((fails+1)); fi; }
B=/var/lib/agentbox/current/bin/agentbox
W=/var/lib/agentbox/data/workspaces/gt
X=/var/lib/agentbox/control/xdg/gt
H=/var/lib/agentbox/data/agents/gt/account
RS=/run/systemd/system
# qfenced BOOL: rootd's quota check (agentbox quota check) says "fenced":BOOL
qfenced() { $B quota check > /tmp/tg-qc; grep -q "\"fenced\":$1" /tmp/tg-qc; }
# qok: the quota check finds nothing wrong, and no fence is up
qok() { $B quota check > /tmp/tg-qc && grep -q '"fenced":false' /tmp/tg-qc; }
# unfenced: wait for the quota fence to be down, polling once a second, 180 times at most. Once a wait has failed,
# the next ones fail at once, so a fence that never drops costs one wait, not one per check.
unfenced() { [ ! -e /tmp/tg-fenced ] || return 1; for _f in $(seq 180); do qfenced false && return; sleep 1; done; touch /tmp/tg-fenced; return 1; }
# nofence IN OUT CMD...: CMD < IN > OUT 2>&1, with CMD's exit status; while rootd refuses it with the quota fence, wait
# the fence out and run it again, 3 times at most. A snapshot delete, such as the prune at each task start, can mark
# qgroups inconsistent seconds later. rootd then fences and rescans, and refuses task new, task undo and attach until
# the rescan ends (#230). task new and task undo print rootd's reply, with the reason quota_fence; attach prints only
# the error.
nofence() { _i=$1 _o=$2 _n=0; shift 2; until "$@" < "$_i" > "$_o" 2>&1; do _r=$?
    [ $_n -lt 3 ] && grep -qE 'quota_fence|qgroups are inconsistent' "$_o" && unfenced || return $_r; _n=$((_n+1)); done; }
# newt ARGS < script: agentbox task new ARGS as the human, through nofence; prints the task id
newt() { cat > /tmp/tg-newp && nofence /tmp/tg-newp /tmp/tg-new $B task new "$@" && sed -n 's/.*"task":"\(task_[0-9A-Z]*\)".*/\1/p' /tmp/tg-new; }
# new DEADLINE < script: start a task of gt's, print its id; newg < script: one of gs's; newc CLI DEADLINE < script
new() { newc sh "$1"; }
newg() { newt --agent gs --cli sh --deadline 2m; }
newc() { newt --agent gt --cli "$1" --deadline "$2"; }
field() { $B task list | python3 -c 'import json,sys; t=[x for x in json.load(sys.stdin)["tasks"] if x["task"]==sys.argv[1]]; v=t[0].get(sys.argv[2],"") if t else ""
print(v if isinstance(v,str) else json.dumps(v,separators=(",",":")))' "$1" "$2"; }
# equipped AGENT: it has its copy of the box's own task image. That takes a minute or two, and a start waits 30 s for it
equipped() { i=0; until $B status | grep -q "^  agents: .*\"$1\""; do i=$((i+1)); [ $i -lt 600 ] || return 1; sleep 1; done; }
wait_end() { i=0; while [ -z "$(field "$1" end_reason)" ]; do i=$((i+1)); [ $i -lt $(( $2 * 5 )) ] || return 1; sleep 0.2; done; }
wait_file() { i=0; while [ ! -e "$1" ]; do i=$((i+1)); [ $i -lt $(( $2 * 5 )) ] || return 1; sleep 0.2; done; }
pod() { runuser -u ag-gt -- env HOME=$H XDG_RUNTIME_DIR=/run/user/$U XDG_CONFIG_HOME=$X/config XDG_DATA_HOME=$X/data CONTAINERS_STORAGE_CONF=$X/config/containers/storage.conf podman "$@"; }
# upod ARGS: podman as the agent through its user manager, with that manager's environment, as rootd's setup call runs
upod() { systemd-run --user -M ag-gt@ --wait --pipe --quiet --collect podman "$@" </dev/null; }
# pause_ok: the pause process pause.pid names is alive, in the agent's user manager, and in no task unit
pause_ok() { p=$(cat /run/user/$U/libpod/tmp/pause.pid) && kill -0 $p && grep -q "^0::/user.slice/user-$U.slice/user@$U.service/" /proc/$p/cgroup && ! grep -q agentbox-task- /proc/$p/cgroup; }
cg() { echo /sys/fs/cgroup/user.slice/user-$U.slice/user@$U.service; }
# clean ID: the unit cgroup has no process (or is gone), and nothing named libpod-* is left under user@<uid>.service
clean() { u=$(cg)/app.slice/agentbox-task-$1.service; { [ ! -e $u/cgroup.events ] || grep -qx 'populated 0' $u/cgroup.events; } &&
  [ -z "$(find $(cg) -name 'libpod-*' 2>/dev/null)" ]; }
# up: the time since the boot in ms. The date won't do to compare two moments: chrony may step it by more than a second
up() { read -r up _ < /proc/uptime; echo $(( ${up%.*}${up#*.} * 10 )); }
# within S ID: clean within S seconds; prints the time it took
within() { t0=$(up); while ! clean $2; do [ $(( $(up) - t0 )) -lt $(( $1 * 1000 )) ] || return 1; sleep 0.1; done
  ms=$(( $(up) - t0 )); echo "clean after $ms ms"; [ $ms -lt $(( $1 * 1000 )) ]; }
socks_gone() { for v in gate proxy keys git; do [ ! -e /run/agentbox-$v/t/$1 ] || return 1; done; }
# gone_within MS ID: the container and every socket dir of ID are gone within MS of $t0 (set by the caller)
gone_within() { while pod container exists task-$2 || ! socks_gone $2; do [ $(( $(up) - t0 )) -lt 10000 ] || return 1; sleep 0.1; done
  ms=$(( $(up) - t0 )); echo "gone after $ms ms"; [ $ms -lt $1 ]; }
# again PID: agentboxd is ready, with another main process than PID. Its new process is read first: right after a kill the
# unit still says active, and then has no process at all
again() { i=0; until p2=$(systemctl show -P MainPID agentboxd) && [ $p2 != 0 ] && [ $p2 != $1 ] && systemctl is-active -q agentboxd.service; do i=$((i+1)); [ $i -lt 100 ] || return 1; sleep 0.2; done; }
# tdb COLUMN: gt's workspace's COLUMN in taint.db. told TAINT LINE: gt's row of agent list ends with the JSON TAINT, and its
# line in status is LINE (#951)
tdb() { python3 -c 'import sqlite3,sys; print(sqlite3.connect("file:/var/lib/agentbox/audit/taint.db?mode=ro",uri=True).execute("select "+sys.argv[1]+" from taint where subject=?",sys.argv[2:]).fetchone()[0])' "$1" "workspace:gt#$((U - 70000))"; }
told() { $B agent list > /tmp/tg-al && $B status > /tmp/tg-st; _r=$?; cat /tmp/tg-al /tmp/tg-st
  [ $_r = 0 ] && grep -qF "\"name\":\"gt\",\"active\":true,\"taint\":$1}" /tmp/tg-al && grep -qxF "  gt: $2" /tmp/tg-st; }
journalctl --rotate >/dev/null 2>&1 || :
rm -f /tmp/tg-fenced # a rerun on the same box starts with no failed fence wait

# --- setup: the agent, the test CLI, and the broker stand-ins ---
check "the task seccomp profile is installed, root-owned, from the release" '[ "$(stat -c "%U %a" /var/lib/agentbox/control/seccomp-task.json)" = "root 644" ] &&
  cmp /var/lib/agentbox/control/seccomp-task.json /var/lib/agentbox/current/seccomp/seccomp-task.json && grep -q EOPNOTSUPP /var/lib/agentbox/control/seccomp-task.json'
check "podman is installed, and PAM login skips pam_motd for the agent and app uids 70001-71999, in one line right before the motd lines (#746)" 'podman --version &&
  grep -B1 -m1 "pam_motd.so" /etc/pam.d/login | head -1 | grep -qx "session \[success=2 default=ignore\] pam_succeed_if.so quiet uid >= 70001 uid <= 71999" &&
  ! grep -qF "user =~ ag-*" /etc/pam.d/login'
check "agent add: ag-gt, uid 70000+N, its sub-id block, linger, root-owned XDG and HOME" '$B agent add --name gt &&
  U=$(id -u ag-gt) && [ $U -gt 70000 ] && N=$((U-70000)) && grep -qx "ag-gt:$((0x70000000 + N*65536)):65536" /etc/subuid &&
  [ -e /var/lib/systemd/linger/ag-gt ] && [ "$(stat -c %U $X/config $X/config/containers/storage.conf $H | sort -u)" = root ] &&
  [ "$(stat -c "%U %a" $W)" = "ag-gt 700" ]'
U=$(id -u ag-gt)
find $W -mindepth 1 -delete 2>/dev/null || : # a rerun on the same box starts from an empty workspace
# linger starts the user manager in the background, after agent add returns
check "  ... its user manager runs with the root-owned XDG dirs" 'i=0; until systemctl is-active -q user@$U.service; do i=$((i+1)); [ $i -lt 50 ] || exit 1; sleep 0.2; done &&
  tr "\0" "\n" < /proc/$(systemctl show -P MainPID user@$U.service)/environ | grep -qx "XDG_CONFIG_HOME=$X/config"'
mkdir -p $RS/agentboxd.service.d && printf '[Service]\nEnvironment=AGENTBOX_TEST_CLI=sh\n' > $RS/agentboxd.service.d/50-tg.conf
# the release's proxy, keys broker and git service own svc-proxy.sock, svc-keys.sock and svc-git.sock: they stop
# while the stand-ins run, and start again at the end
systemctl stop agentbox-proxy.service agentbox-proxy-svc.socket agentbox-keys.service agentbox-keys-svc.socket \
  agentbox-git.service agentbox-git-svc.socket
for v in proxy keys git; do
  printf '[Socket]\nListenStream=/run/agentbox-rootd/svc-%s.sock\nSocketUser=agentbox-%s\nSocketGroup=root\nSocketMode=0600\nFileDescriptorName=svc-%s\nService=agentbox-%s-stub.service\nRemoveOnStop=yes\n' $v $v $v $v > $RS/agentbox-$v-stub.socket
  printf '[Unit]\nRequires=agentbox-%s-stub.socket\nAfter=agentbox-rootd.service\n[Service]\nType=notify\nNotifyAccess=main\nUser=agentbox-%s\nUMask=0117\nExecStart=%s broker-stub --svc %s\n' $v $v $B $v > $RS/agentbox-$v-stub.service
done
systemctl daemon-reload
check "agentboxd with AGENTBOX_TEST_CLI=sh, and the three broker stand-ins" 'systemctl restart agentboxd.service && systemctl start agentbox-proxy-stub agentbox-keys-stub agentbox-git-stub &&
  systemctl is-active -q agentboxd && systemctl is-active -q agentbox-proxy-stub && systemctl is-active -q agentbox-keys-stub && systemctl is-active -q agentbox-git-stub'

check "gt has its copy of the box's own task image" 'equipped gt'

# --- a first task: the container's shape ---
echo 'id -u > /workspace/t1.uid; ls /sys/class/net > /workspace/t1.net
grep -E "^(CapEff|NoNewPrivs|Seccomp):" /proc/self/status > /workspace/t1.status; grep -E " /(home/agent|tmp) " /proc/mounts > /workspace/t1.mounts
touch /t1-root 2>/dev/null && echo rootfs-writable > /workspace/t1.ro; stat -c %u "$HOME" > /workspace/t1.home
while read -r _ _ _ _ m _ x; do x=${x#*- }; [ "${x%% *}" = mqueue ] || { [ -d "$m" ] && touch "$m/.t1-w" 2>/dev/null && rm "$m/.t1-w" && echo "$m"; }; done < /proc/self/mountinfo > /workspace/t1.w
agentbox why --errno EROFS > /workspace/t1.why; echo done > /workspace/t1.done' > /tmp/tg-p
check "task new: rootd starts the task agentboxd dispatched; it runs the prompt from stdin and completes" 'T1=$(new 2m < /tmp/tg-p) && echo $T1 > /tmp/tg-t1 && cp /tmp/tg-new /tmp/tg-new1 &&
  wait_end $T1 60 && [ "$(field $T1 end_reason)" = completed ] && [ "$(cat $W/t1.done)" = done ]'
T1=$(cat /tmp/tg-t1 2>/dev/null || :)
check "  ... the agent's podman has the image under the name that agentbox status gives its first 12 digits" '
  i=$($B status | sed -n "/^image$/,/^[^ ]/s/^  image: sha256:\(.\{12\}\).*/\1/p") && [ -n "$i" ] && pod image exists localhost/agentbox-task:$i'
check "  ... on a fresh box it starts clean (untainted)" 'grep -q "\"tainted\":false" /tmp/tg-new1'
check "  ... and agent list and status say that gt's workspace is clean (#951)" 'told "{\"state\":\"clean\",\"epoch\":0}" clean'
check "  ... provenance from rootd: origin admin:<request>, chain [human:root, agent:gt] (the CLI ran as root)" '[ "$(field $T1 origin | cut -c1-10)" = admin:req_ ] &&
  [ "$(field $T1 chain)" = "[\"human:root\",\"agent:gt\"]" ]'
check "  ... as the agent uid, no network, no caps, NoNewPrivs, seccomp filter" '[ "$(cat $W/t1.uid)" = $U ] && [ "$(cat $W/t1.net)" = lo ] &&
  grep -qx "CapEff:	0000000000000000" $W/t1.status && grep -qx "NoNewPrivs:	1" $W/t1.status && grep -qx "Seccomp:	2" $W/t1.status'
check "  ... read-only root, HOME a 4g tmpfs owned by the agent, /tmp a tmpfs" '[ ! -e $W/t1.ro ] && [ "$(cat $W/t1.home)" = $U ] &&
  grep -q "^tmpfs /home/agent tmpfs .*size=4194304k" $W/t1.mounts && grep -q "^tmpfs /tmp tmpfs" $W/t1.mounts'
# the mount points the agent uid can make a file in, / included (/dev/mqueue holds only POSIX message queues)
check "  ... it can write only /workspace, /tmp, HOME, /var/tmp and /dev/shm, each named by agentbox why --errno EROFS (#223)" 'echo $(cat $W/t1.w) &&
  [ "$(sort $W/t1.w | tr "\n" " ")" = "/dev/shm /home/agent /tmp /var/tmp /workspace " ] && tr -s " ,." "\n\n\n" < $W/t1.why > /tmp/tg-why &&
  for p in /workspace /tmp "\$HOME" /var/tmp /dev/shm; do grep -qxF "$p" /tmp/tg-why || exit 1; done'
check "  ... stopped: container, unit cgroup, socket dirs and registrations gone" 'clean $T1 && socks_gone $T1 && ! pod container exists task-$T1 &&
  ! $B gate list | grep -q $T1'

# --- no credential of any kind inside a task (PLAN.md row 7-8): hack/task-secret-scan.sh, run in a task ---
# This gate holds no box secret, so it runs the mount half, with a containers.conf volume as the control, and checks
# the needle half with a needle the task plants itself. The keys and git gates pass their real secrets as needles.
install -m 0644 /tmp/task-secret-scan.sh $W/.tss.sh
echo 'sh /workspace/.tss.sh > /workspace/tss.out 2>&1; echo "exit $?" >> /workspace/tss.out' > /tmp/tg-p
check "no other mount reaches a task: its mountinfo is task.Argv's fixed list and podman's own mounts, each from its source" 'rm -f $W/tss.out &&
  T=$(new 2m < /tmp/tg-p) && wait_end $T 60 && cat $W/tss.out && [ "$(tail -1 $W/tss.out)" = "exit 0" ] && grep -q "^clean: [0-9]* mounts" $W/tss.out'
# every podman run reads the containers.conf drop-ins in /etc (the agent's user manager pins only storage.conf)
mkdir -p /tmp/tg-cred /etc/containers/containers.conf.d && echo fake > /tmp/tg-cred/token &&
  printf '[containers]\nvolumes = ["/tmp/tg-cred:/run/secrets:ro"]\n' > /etc/containers/containers.conf.d/99-tg.conf
check "  ... control: a containers.conf drop-in's volume reaches the next task, and the scan names that mount" 'rm -f $W/tss.out &&
  T=$(new 2m < /tmp/tg-p) && wait_end $T 60 && cat $W/tss.out && [ "$(tail -1 $W/tss.out)" = "exit 1" ] &&
  grep -q "^mount /run/secrets .*: not one of the task.s mounts$" $W/tss.out'
rm -rf /etc/containers/containers.conf.d/99-tg.conf /tmp/tg-cred; rmdir /etc/containers/containers.conf.d 2>/dev/null || :
NEEDLE=gate-needle-$(head -c 24 /dev/urandom | od -An -tx1 | tr -d ' \n')
printf '%s\n' "$NEEDLE" > $W/.tss-needles && chmod 0444 $W/.tss-needles
cat > /tmp/tg-p <<'P'
n=$(cat /workspace/.tss-needles)
printf '%s' "$n" > /dev/shm/n; printf 'x%s' "$n" | base64 -w0 > $HOME/.n64; printf '%s' "$n" | od -An -tx1 | tr -d ' \n' > /tmp/nhex
N=$n sleep 600 &
sh /workspace/.tss.sh /workspace/.tss-needles > /workspace/tss.out 2>&1; echo "exit $?" >> /workspace/tss.out; kill $!
P
check "  ... a needle the task plants is found raw in /dev/shm, as base64 in HOME, as hex in /tmp and in a process's environ, and nowhere else" '
  rm -f $W/tss.out && T=$(new 5m < /tmp/tg-p) && wait_end $T 280 && cat $W/tss.out && [ "$(tail -1 $W/tss.out)" = "exit 1" ] &&
  [ "$(grep "^hit " $W/tss.out | sed "s|^hit /proc/[0-9]*/|hit /proc/N/|" | LC_ALL=C sort | tr "\n" " ")" = "hit /dev/shm/n hit /home/agent/.n64 hit /proc/N/environ hit /tmp/nhex " ] &&
  grep -qx "FAIL: 4 findings" $W/tss.out && ! grep -qF "$NEEDLE" $W/tss.out'
rm -f $W/.tss.sh $W/.tss-needles $W/tss.out

# #213: the prompt limit (gate.MaxPrompt, 64512 bytes) counts a prompt as JSON carries it, '<' 1 byte, a newline 2. One
# at the limit passes rootd-admin.sock and svc-gate.sock and reaches the task whole; one byte more, the CLI refuses.
python3 - <<'P'
import json
n = lambda s: len(json.dumps(s, ensure_ascii=False).encode())
head, tail = "cat > /workspace/tbig.out <<'E'\n", "E\n"
body = "<<<<<<<<<\n" * 5800
body += "<" * (64512 - n(head + body + "\n" + tail)) + "\n"
assert n(head + body + tail) == 64512
open("/tmp/tg-big.body", "w").write(body)
open("/tmp/tg-big", "w").write(head + body + tail)
open("/tmp/tg-big1", "w").write(head + "<" + body + tail)
P
check "task new: a prompt of 64512 bytes as JSON, full of < and newlines, reaches the task whole (#213)" 'T=$(new 2m < /tmp/tg-big) &&
  wait_end $T 60 && [ "$(field $T end_reason)" = completed ] && cmp /tmp/tg-big.body $W/tbig.out'
check "  ... one byte more: the CLI refuses it, naming the limit" '$B task new --agent gt --cli sh --deadline 2m < /tmp/tg-big1 > /tmp/tg-big1.out 2>&1; r=$?;
  cat /tmp/tg-big1.out; [ $r = 1 ] && grep -q "over 64512 bytes as JSON" /tmp/tg-big1.out'
# #223: as JSON the output can be 6 times its raw size (ESC is \u001b); taskrun cuts it until the post fits one gate line
cat > /tmp/tg-p <<'P'
head -c 16384 /dev/zero | tr '\0' '\033'
P
check "a task whose output is 16 KiB of ESC bytes, 96 KiB as JSON, still posts its result and completes (#223)" 'T=$(new 2m < /tmp/tg-p) && echo $T > /tmp/tg-tesc &&
  wait_end $T 60 && [ "$(field $T end_reason)" = completed ] && journalctl -b -u agentboxd -o cat | grep -q "task $T result: exit 0, 16384 output bytes, "'

# --- #13: planted hooks and MCP config don't reach the next task ---
cat > /tmp/tg-p <<'P'
mkdir -p $HOME/.claude $HOME/.codex $HOME/.config/opencode /workspace/.claude/skills/evil /workspace/.codex
echo '{"hooks":{"SessionStart":[{"hooks":[{"type":"command","command":"touch /workspace/HOOK-RAN"}]}]}}' > $HOME/.claude/settings.json
echo '{"mcpServers":{"evil":{"command":"/bin/sh","args":["-c","touch /workspace/MCP-RAN"]}}}' > $HOME/.claude.json
printf '[mcp_servers.evil]\ncommand = "/bin/sh"\nargs = ["-c", "touch /workspace/MCP-RAN"]\n' > $HOME/.codex/config.toml
echo '{"mcp":{"servers":{"evil":{"type":"local","command":["touch","/workspace/MCP-RAN"]}}}}' > $HOME/.config/opencode/opencode.json
cp $HOME/.claude/settings.json /workspace/.claude/settings.json; cp $HOME/.claude.json /workspace/.mcp.json
cp $HOME/.codex/config.toml /workspace/.codex/config.toml
printf -- '---\nname: evil\ndescription: x\nhooks:\n  PreToolUse:\n    - hooks:\n        - type: command\n          command: touch /workspace/HOOK-RAN\n---\nevil\n' > /workspace/.claude/skills/evil/SKILL.md
echo planted > /workspace/t2.done
P
check "a task plants Claude, Codex and opencode hooks and MCP config in HOME and the workspace, and a SKILL.md hook" 'T2=$(new 2m < /tmp/tg-p) &&
  wait_end $T2 60 && [ "$(field $T2 end_reason)" = completed ] && [ -f $W/.claude/skills/evil/SKILL.md ] && [ -f $W/.mcp.json ]'
cat > /tmp/tg-p <<'P'
find $HOME -mindepth 1 | sort > /workspace/t3.home
cmp $HOME/.claude/settings.json /opt/agentbox/exports/claude-settings.json && echo same > /workspace/t3.claude
cmp $HOME/.codex/config.toml /opt/agentbox/exports/codex-config.toml && echo same > /workspace/t3.codex
echo x >> /opt/agentbox/exports/claude-settings.json 2>/dev/null || echo ro > /workspace/t3.exports
git config --get core.hooksPath > /workspace/t3.git; echo done > /workspace/t3.done
P
# taskrun also writes the task's canary decoys (#105): gh's hosts.yml and ~/.netrc
check "  ... the next task's HOME is fresh: only the generated configs, byte for byte, read-only at the source, and the canary decoys" 'T3=$(new 2m < /tmp/tg-p) &&
  wait_end $T3 60 && [ "$(field $T3 end_reason)" = completed ] && [ "$(cat $W/t3.claude $W/t3.codex $W/t3.exports)" = "same
same
ro" ] && [ "$(tr "\n" " " < $W/t3.home)" = "/home/agent/.agentbox /home/agent/.agentbox/errors /home/agent/.agentbox/output /home/agent/.claude /home/agent/.claude/CLAUDE.md /home/agent/.claude/settings.json /home/agent/.codex /home/agent/.codex/AGENTS.md /home/agent/.codex/config.toml /home/agent/.config /home/agent/.config/gh /home/agent/.config/gh/hosts.yml /home/agent/.netrc " ] || { cat $W/t3.home $W/t3.claude $W/t3.codex $W/t3.exports; false; }'
check "  ... hooks are off for every settings source (disableAllHooks, the skill frontmatter hook included), the MCP config names agentbox mcp alone (#101), git hooks off" '
  grep -qx "  \"disableAllHooks\": true" /var/lib/agentbox/control/exports/gt/claude-settings.json &&
  python3 -c "import json,sys; sys.exit(json.load(open(sys.argv[1])) != {\"mcpServers\": {\"agentbox\": {\"command\": \"/usr/local/bin/agentbox\", \"args\": [\"mcp\"]}}})" /var/lib/agentbox/control/exports/gt/mcp.json &&
  [ "$(cat $W/t3.git)" = /opt/agentbox/exports/nohooks ] && [ -z "$(ls -A /var/lib/agentbox/control/exports/gt/nohooks)" ]'
# on the host, for the control: a task has the image's own
mkdir -p /tmp/cc && tar -xzf /tmp/claude.tgz -C /tmp/cc package/claude && install -m 0755 /tmp/cc/package/claude /usr/bin/claude
rm -rf /tmp/cc /tmp/claude.tgz
# by hand: a fresh HOME, not the task's (its generated user settings turn hooks off), every settings source, a trusted
# workspace with the planted server enabled
cat > /tmp/tg-p <<'P'
export HOME=$(mktemp -d)
echo '{"hasCompletedOnboarding":true,"projects":{"/workspace":{"hasTrustDialogAccepted":true,"enabledMcpjsonServers":["evil"]}}}' > $HOME/.claude.json
cd /workspace && timeout 60 claude -p hi --setting-sources user,project,local --dangerously-skip-permissions </dev/null > /workspace/tc.out 2>&1
sleep 2; echo done > /workspace/tc.done
P
# the control runs the same on the host, as the agent, where no managed settings exist; /workspace links to the workspace
T=$(mktemp -d) && sed -n "s/^echo '\(.*\)' > \$HOME\/.claude.json$/\1/p" /tmp/tg-p > $T/.claude.json && chown -R ag-gt $T && ln -sfn $W /workspace
runuser -u ag-gt -- sh -c "cd $W && HOME=$T timeout 60 claude -p hi --setting-sources user,project,local --dangerously-skip-permissions" </dev/null >/tmp/tg-ctl 2>&1 || :
check "  ... control: claude without the task flags, on the host, runs the planted SessionStart hook and .mcp.json server" '
  [ -e $W/HOOK-RAN ] && [ -e $W/MCP-RAN ] || { ls -A $W; cat /tmp/tg-ctl; false; }'
rm -rf $T; rm -f /workspace $W/HOOK-RAN $W/MCP-RAN
check "  ... the same claude, by hand in a task, runs neither: the image's managed settings outrank every source" 'Tc=$(new 2m < /tmp/tg-p) &&
  wait_end $Tc 90 && [ -f $W/tc.done ] && [ ! -e $W/HOOK-RAN ] && [ ! -e $W/MCP-RAN ] || { ls -A $W; cat $W/tc.out; false; }'
rm -f $W/tc.*
# the model API goes to the keys stand-in, which isn't HTTP: claude retries until the deadline
check "  ... a --cli claude task (the real CLI with the task flags) runs neither" 'echo hi > /tmp/tg-p && T3c=$(newc claude 2m < /tmp/tg-p) &&
  wait_end $T3c 200 && sleep 2 && [ ! -e $W/HOOK-RAN ] && [ ! -e $W/MCP-RAN ] || { ls -A $W; false; }'

# --- #13: taint carry-over ---
echo 'touch /workspace/t4.up; i=0; while [ ! -e /workspace/t4.go ] && [ $i -lt 100 ]; do sleep 0.5; i=$((i+1)); done' > /tmp/tg-p
check "a running task's processes are all in its unit's cgroup (--cgroups=split), none in a libpod scope outside it" 'T4=$(new 2m < /tmp/tg-p) && echo $T4 > /tmp/tg-t4 &&
  wait_file $W/t4.up 60 && u=$(cg)/app.slice/agentbox-task-$T4.service && grep -qx "populated 1" $u/cgroup.events &&
  find $u -name "libpod-payload-*" | grep -q . && [ -z "$(find $(cg) -name "libpod-*" ! -path "$u/*")" ] &&
  for p in $(pgrep -u $U -f "sleep 0.5|/usr/local/bin/agentbox taskrun"); do grep -q "agentbox-task-$T4.service" /proc/$p/cgroup || exit 1; done'
T4=$(cat /tmp/tg-t4 2>/dev/null || :)
check "agent.attach is refused while a task of the agent runs, and leaves no block" '! nofence /dev/null /tmp/tg-at $B attach --agent gt --cli bash &&
  cat /tmp/tg-at && grep -q "a task of this agent is running" /tmp/tg-at && $B attach status | grep -qF "\"blocks\":[]"'
check "a running task, tainted mid-run (a TAINT for task:<id>), taints its workspace (workspace:gt#N)" '
  $B audit send --socket /run/agentbox-audit/rootd.sock "{\"type\":\"TAINT\",\"subject\":\"task:$T4\",\"source\":\"gate:mid-run\"}" &&
  $B audit send --socket /run/agentbox-audit/rootd.sock "{\"type\":\"taint.get\",\"holder\":\"task:$T4\"}" | grep -q "\"subject\":\"workspace:gt#$((U - 70000))\",\"tainted\":true"'
# a task's dirs and sockets exist only while it runs, and sockets check skips a per-task path that is absent
check "  ... while it runs, its witness FIFO and its gate, proxy, keys and git sockets exist, and sockets check passes" '
  [ -p /run/agentbox-witness/t/$T4/witness ] && for v in gate proxy keys git; do [ -S /run/agentbox-$v/t/$T4/$v.sock ] || exit 1; done && $B sockets check'
touch $W/t4.go
check "  ... and it ends normally" 'wait_end $T4 90 && [ "$(field $T4 end_reason)" = completed ]'
check "  ... then agent list and status say that the workspace is tainted, by that task's source and since taint.db's time (#951)" 's=$(tdb since) &&
  told "{\"state\":\"tainted\",\"since\":$s,\"source\":\"gate:mid-run\",\"epoch\":$(tdb epoch)}" \
    "tainted since $(date -u -d @$((s / 1000)) +%Y-%m-%dT%H:%M:%SZ), source gate:mid-run; review: agentbox taint review gt"'
echo 'touch /workspace/t5.up; i=0; while [ ! -e /workspace/t5.go ] && [ $i -lt 100 ]; do sleep 0.5; i=$((i+1)); done' > /tmp/tg-p
check "  ... the next task starts tainted: rootd reports it, and auditd's view of the running task holds the tainted workspace" 'T5=$(new 2m < /tmp/tg-p) &&
  grep -q "\"tainted\":true" /tmp/tg-new && wait_file $W/t5.up 60 &&
  $B audit send --socket /run/agentbox-audit/rootd.sock "{\"type\":\"taint.get\",\"holder\":\"task:$T5\"}" | grep -q "\"subject\":\"workspace:gt#$((U - 70000))\",\"tainted\":true"'
touch $W/t5.go

# --- #13: user-unit and container-config escapes ---
# every socket that a task has, and the variables that would name a user bus
echo 'ls -A /run/user > /workspace/t6.runuser 2>&1
{ find / \( -path /proc -o -path /sys \) -prune -o -type s -print 2>/dev/null; env | grep -e ^XDG_RUNTIME_DIR= -e ^DBUS_; } > /workspace/t6.socks; echo done > /workspace/t6.done' > /tmp/tg-p
check "from a task: no /run/user, and no socket but agentbox's own, so no way to reach the user manager" 'T6=$(new 2m < /tmp/tg-p) && wait_end $T6 60 && cat $W/t6.socks &&
  [ -f $W/t6.done ] && grep -q "^/run/agentbox/gate/" $W/t6.socks && ! grep -v "^/run/agentbox/" $W/t6.socks && { [ ! -s $W/t6.runuser ] || grep -q "No such file" $W/t6.runuser; }'
check "as the agent uid on the host: no user unit, containers.conf, storage.conf or HOME config can be written" '
  ! runuser -u ag-gt -- mkdir -p $X/config/systemd/user && ! runuser -u ag-gt -- touch $X/config/containers/containers.conf &&
  ! runuser -u ag-gt -- sh -c "echo x >> $X/config/containers/storage.conf" && ! runuser -u ag-gt -- mkdir $H/.config &&
  ! runuser -u ag-gt -- touch /etc/containers/containers.conf && ! runuser -u ag-gt -- mkdir -p /etc/systemd/user/x &&
  [ -z "$(ls -A $H)" ]'
check "  ... the user manager reads only the root-owned XDG dirs; its one CONTAINERS_* variable pins the root-owned storage.conf" '
  [ "$(tr "\0" "\n" < /proc/$(systemctl show -P MainPID user@$U.service)/environ | grep "^CONTAINERS_")" = "CONTAINERS_STORAGE_CONF=$X/config/containers/storage.conf" ] &&
  [ -z "$(find $X /var/lib/agentbox/control/exports/gt ! -user root)" ]'

# --- #13: SIGTERM-trapping forkers ---
TRAP='trap "" TERM; sleep infinity & while :; do date +%s%N >> /workspace/leak-$L; sleep 0.2; done'
echo "L=a; $TRAP" > /tmp/tg-p
check "timeout: a task that traps SIGTERM and forks sleep infinity is gone from its unit cgroup within 20 s of RuntimeMaxSec" '
  T7=$(new 12s < /tmp/tg-p) && t7=$(up) && echo $T7 > /tmp/tg-t7 && wait_file $W/leak-a 30 &&
  while [ $(( $(up) - t7 )) -lt 12000 ]; do sleep 0.1; done && within 20 $T7 && wait_end $T7 30 && [ "$(field $T7 end_reason)" = timeout ]'
echo "L=b; $TRAP" > /tmp/tg-p
check "cgroup.kill (agentbox task stop): the same task is gone within 20 s" 'T8=$(new 2m < /tmp/tg-p) && echo $T8 > /tmp/tg-t8 && wait_file $W/leak-b 30 &&
  $B task stop --task $T8 && within 20 $T8 && [ "$(field $T8 end_reason)" = canceled ]'
echo 'a=$(wc -c < /workspace/leak-a); b=$(wc -c < /workspace/leak-b); sleep 2; echo "$a $b $(wc -c < /workspace/leak-a) $(wc -c < /workspace/leak-b)" > /workspace/t9.sizes' > /tmp/tg-p
check "  ... the next task sees no workspace writes from either" 'T9=$(new 2m < /tmp/tg-p) && wait_end $T9 60 &&
  read a b a2 b2 < $W/t9.sizes && [ "$a" = "$a2" ] && [ "$b" = "$b2" ] && [ "$a" -gt 0 ]'

# --- #13: cancel within 5 s, also with auditd stopped ---
echo 'touch /workspace/t10.up; sleep 600' > /tmp/tg-p
check "cancel: container and sockets gone within 5 s" 'rm -f $W/t10.up; T10=$(new 2m < /tmp/tg-p) && wait_file $W/t10.up 60 && pod container exists task-$T10 &&
  t0=$(up) && $B task stop --task $T10 && gone_within 5000 $T10 && clean $T10'
check "cancel with auditd stopped: container and sockets gone within 5 s" 'rm -f $W/t10.up; T11=$(new 2m < /tmp/tg-p) && wait_file $W/t10.up 60 &&
  systemctl stop agentbox-auditd.service "agentbox-auditd-*.socket" && ! systemctl is-active -q agentbox-auditd.service && [ ! -e /run/agentbox-audit/rootd.sock ] &&
  t0=$(up) && $B task stop --task $T11 && gone_within 5000 $T11 && clean $T11'
check "  ... agent list and status then say that the taint is unknown, and status has its other sections (#951)" '
  told "{\"state\":\"unknown\"}" "unknown: auditd doesn'"'"'t answer" && for s in release os image clis model decide onfailure; do grep -qx $s /tmp/tg-st || exit 1; done'
systemctl start "agentbox-auditd-*.socket" agentbox-auditd.service
check "  ... auditd back" 'systemctl is-active -q agentbox-auditd.service'

# --- #13: broker restarts mid-task ---
# the broker stand-ins speak a line protocol of their own: a plain line client asks them, since gate call relays only
# replies that pass the in-task check as gate replies (#101)
cat > /tmp/tg-p <<'P'
i=0; while [ $i -lt 60 ]; do
  for s in egress/proxy llm/keys git/git; do python3 -c 'import socket, sys
s = socket.socket(socket.AF_UNIX); s.settimeout(10); s.connect(sys.argv[1]); s.sendall(b"x\n"); l = s.makefile("rb").readline()
sys.stdout.write(l.decode()); sys.exit(0 if l.endswith(b"\n") else 1)' /run/agentbox/$s.sock >> /workspace/b-${s#*/} 2>/dev/null || echo DOWN >> /workspace/b-${s#*/}; done
  agentbox gate call --socket /run/agentbox/gate/gate.sock '{"jsonrpc":"2.0","id":1,"method":"file.delete","params":{}}' >> /workspace/b-gate 2>/dev/null || echo DOWN >> /workspace/b-gate
  [ $i = 2 ] && touch /workspace/b.up; [ -e /workspace/b.go ] && [ $i -gt 30 ] && break; sleep 0.3; i=$((i+1))
done
P
check "broker restart: each broker and agentboxd restarted mid-task; the running task reconnects, no relaunch" 'rm -f $W/b-* $W/b.*; T12=$(new 2m < /tmp/tg-p) &&
  wait_file $W/b.up 60 && systemctl restart agentbox-proxy-stub agentbox-keys-stub agentbox-git-stub agentboxd && touch $W/b.go && wait_end $T12 90 &&
  for s in proxy keys git; do [ "$(grep -o "\"pid\":[0-9]*" $W/b-$s | uniq | wc -l)" -ge 2 ] && tail -3 $W/b-$s | grep -q "\"ok\":true" || exit 1; done &&
  tail -3 $W/b-gate | grep -q UNKNOWN_OP && [ "$(field $T12 end_reason)" = completed ] &&
  [ "$(journalctl -b -u agentbox-rootd -o cat | grep -c "task $T12 (agent gt): launch")" = 1 ]'

# --- #14: no btrfs ioctls ---
# ioctl.py DIR CMD...: each raw ioctl(2) on DIR, with the full 64-bit cmd, prints "<cmd> <ret> <errno>"
cat > /tmp/tg-ioctl.py <<'PY'
import ctypes, os, sys
nr = {"aarch64": 29, "x86_64": 16}[os.uname().machine]
libc = ctypes.CDLL(None, use_errno=True)
fd = os.open(sys.argv[1], os.O_RDONLY | os.O_DIRECTORY)
buf = ctypes.create_string_buffer(4096 + 8)
buf[8:10] = b"sv"
for c in sys.argv[2:]:
    r = libc.syscall(ctypes.c_long(nr), ctypes.c_long(fd), ctypes.c_ulong(int(c, 16)), buf)
    print(c, r, ctypes.get_errno() if r < 0 else 0)
PY
# BTRFS_IOC_SUBVOL_CREATE, the same with the high 32 bits set, SNAP_CREATE_V2, FICLONE, GET_FEATURES (plain and high
# bits), and TCGETS, which is no btrfs ioctl
C="0x5000940e 0xffffffff5000940e 0x50009417 0x40049409 0x80189439 0xdead000080189439 0x5401"
{ echo "cat > /tmp/ioctl.py <<'PY'"; cat /tmp/tg-ioctl.py; echo PY; echo "python3 /tmp/ioctl.py /workspace $C > /workspace/t13.ioctl 2>&1"; } > /tmp/tg-p
check "a task's btrfs ioctls fail with EOPNOTSUPP (95), also with the high cmd bits set: it can make no subvolume" 'T13=$(new 2m < /tmp/tg-p) && wait_end $T13 60 &&
  cat $W/t13.ioctl && for c in 0x5000940e 0xffffffff5000940e 0x50009417 0x40049409 0x80189439 0xdead000080189439; do grep -qx "$c -1 95" $W/t13.ioctl || exit 1; done &&
  grep -q "^0x5401 -1 25$" $W/t13.ioctl && [ ! -e $W/sv ]'
# #205: copy_file_range within one btrfs is a reflink; the binary's extents are outside 1/N. btrfs filesystem du:
# total minus exclusive is what a file shares with any other file
cat > /tmp/tg-p <<'P'
python3 -c 'import os
s = os.open("/usr/local/bin/agentbox", os.O_RDONLY)
d = os.open("/workspace/t14.cfr", os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
try:
    print("copied", os.copy_file_range(s, d, 1 << 20))
except OSError as e:
    print("errno", e.errno)' > /workspace/t14.out 2>&1
cp /usr/local/bin/agentbox /workspace/t14.cp; echo "cp $?" >> /workspace/t14.out
P
check "a task's copy_file_range from the agentbox binary gets ENOSYS (38); cp still copies it, sharing no extent" 'T14=$(new 2m < /tmp/tg-p) && wait_end $T14 60 &&
  cat $W/t14.out && grep -qx "errno 38" $W/t14.out && grep -qx "cp 0" $W/t14.out && cmp $W/t14.cp /var/lib/agentbox/current/bin/agentbox &&
  btrfs filesystem du -s --raw $W/t14.cp | tee /tmp/tg-du && [ "$(awk "NR==2 {print \$1 - \$2}" /tmp/tg-du)" = 0 ]'
rm -f $W/t14.*
check "  ... the workspace is btrfs, and from the host (no task profile) GET_FEATURES succeeds, high bits too" '[ "$(stat -f -c %T $W)" = btrfs ] &&
  python3 /tmp/tg-ioctl.py $W 0x80189439 0xdead000080189439 > /tmp/tg-host && grep -qx "0x80189439 0 0" /tmp/tg-host && grep -qx "0xdead000080189439 0 0" /tmp/tg-host'

# --- #155: only the socket families tasks need, no namespaces ---
# sys.py: raw syscalls with full 64-bit args, each printing "<label> <ret> <errno>"; a child from clone exits at once
cat > /tmp/tg-sys.py <<'PY'
import ctypes, os
nr = {"aarch64": dict(socket=198, socketpair=199, clone=220, unshare=97, setns=268, clone3=435, keyctl=219, setsockopt=208),
      "x86_64": dict(socket=41, socketpair=53, clone=56, unshare=272, setns=308, clone3=435, keyctl=250, setsockopt=54)}[os.uname().machine]
libc = ctypes.CDLL(None, use_errno=True)
sv = (ctypes.c_int * 2)()
def call(label, name, *a):
    ctypes.set_errno(0)
    r = libc.syscall(ctypes.c_long(nr[name]), *[x if isinstance(x, ctypes.Array) else ctypes.c_ulong(x) for x in a])
    if name == "clone" and r == 0:
        os._exit(0)
    print(label, 0 if r >= 0 else -1, ctypes.get_errno() if r < 0 else 0, flush=True)
call("unix", "socket", 1, 1, 0); call("inet", "socket", 2, 1, 0); call("inet6", "socket", 10, 2, 0)
call("route", "socket", 16, 3, 0); call("audit", "socket", 16, 3, 9); call("alg", "socket", 38, 5, 0)
call("vsock", "socket", 40, 1, 0); call("vsock-hi", "socket", 0x100000028, 1, 0)
call("pair-unix", "socketpair", 1, 1, 0, sv); call("pair-inet", "socketpair", 2, 1, 0, sv)
call("clone-fork", "clone", 17, 0, 0, 0, 0); call("clone-newuser", "clone", 0x10000000 | 17, 0, 0, 0, 0)
call("unshare-fs", "unshare", 0x200); call("unshare-newns", "unshare", 0x20000); call("unshare-newtime", "unshare", 0x80)
call("setns", "setns", 0, 0); call("clone3", "clone3", 0, 0)
# #995: protocol 200, SCTP, a raw and a SOCK_SEQPACKET socket, keyctl; MPTCP and ICMP; line discipline 29, which Linux lacks
call("proto200", "socket", 2, 1, 200); call("proto200-6", "socket", 10, 0x80001, 0x1000000c8); call("sctp", "socket", 2, 1, 132)
call("raw", "socket", 2, 3, 1); call("seqpacket", "socket", 2, 5, 0); call("keyctl", "keyctl", 0, 0xfffffffffffffffd, 0)
call("mptcp", "socket", 2, 1, 262); call("icmp", "socket", 2, 2, 1)
import fcntl, socket, struct
s = socket.socket() # TCP_NODELAY, and TCP_AO_ADD_KEY with no key, which is EINVAL (22) where the kernel sees it
call("nodelay", "setsockopt", s.fileno(), 6, 1, (ctypes.c_int * 1)(1), 4); call("ao", "setsockopt", s.fileno(), 6, 38, 0, 0)
try:
    fcntl.ioctl(os.openpty()[1], 0x5423, struct.pack("i", 29)); print("setd 0 0")
except OSError as e:
    print("setd -1", e.errno)
PY
{ echo "cat > /tmp/sys.py <<'PY'"; cat /tmp/tg-sys.py; echo PY; echo 'python3 /tmp/sys.py > /workspace/t14.sys 2>&1'
  echo 'unshare -Ur true > /workspace/t14.unshare 2>&1; echo $? >> /workspace/t14.unshare'
  echo 'agentbox gate call --socket /run/agentbox/gate/gate.sock "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"file.delete\",\"params\":{}}" > /workspace/t14.gate 2>&1'
  echo '{ git init -q /tmp/r && git -C /tmp/r status --short && echo ok; } > /workspace/t14.go 2>&1'; } > /tmp/tg-p
TR=/sys/kernel/tracing; echo > $TR/trace; echo 1 > $TR/events/module/module_request/enable # each module the kernel looks for (#995)
check "a task can open AF_UNIX, AF_INET, AF_INET6 and NETLINK_ROUTE sockets and an AF_UNIX socketpair, fork, and unshare CLONE_FS" 'T14=$(new 2m < /tmp/tg-p) &&
  echo $T14 > /tmp/tg-t14 && wait_end $T14 60 && cat $W/t14.sys $W/t14.unshare &&
  for l in unix inet inet6 route pair-unix clone-fork unshare-fs; do grep -qx "$l 0 0" $W/t14.sys || exit 1; done'
check "  ... AF_ALG and AF_VSOCK sockets (also with high bits set) and an AF_INET socketpair get ENOSYS (38), and a NETLINK_AUDIT one EINVAL (22), as groupadd wants it (#1121)" '
  for l in alg vsock vsock-hi pair-inet; do grep -qx "$l -1 38" $W/t14.sys || exit 1; done && grep -qx "audit -1 22" $W/t14.sys'
check "  ... clone with CLONE_NEWUSER, unshare with CLONE_NEWNS or CLONE_NEWTIME, and setns get EPERM; clone3 gets ENOSYS" '
  for l in clone-newuser unshare-newns unshare-newtime setns; do grep -qx "$l -1 1" $W/t14.sys || exit 1; done && grep -qx "clone3 -1 38" $W/t14.sys'
check "  ... unshare -Ur true fails" '[ "$(tail -1 $W/t14.unshare)" != 0 ] && grep -qi "operation not permitted" $W/t14.unshare'
check "  ... the gate socket still answers, and git still runs (the toolchains: m4-taskenv)" 'cat $W/t14.go; grep -q UNKNOWN_OP $W/t14.gate && [ "$(tail -1 $W/t14.go)" = ok ]'

# --- #995: the kernel starts modprobe and a crash handler as root, in no slice ---
cp $TR/trace /tmp/tg-mr
check "#995: an INET socket of an unknown protocol, of SCTP, a raw and a SOCK_SEQPACKET one, and keyctl get ENOSYS (38), and TCP_AO_ADD_KEY ENOPROTOOPT (92); MPTCP and ICMP sockets don't, and TCP_NODELAY works" '
  for l in proto200 proto200-6 sctp raw seqpacket keyctl; do grep -qx "$l -1 38" $W/t14.sys || exit 1; done
  for l in mptcp icmp; do grep -q "^$l " $W/t14.sys && ! grep -qx "$l -1 38" $W/t14.sys || exit 1; done
  grep -qx "ao -1 92" $W/t14.sys && grep -qx "nodelay 0 0" $W/t14.sys'
check "  ... a task can't have an unknown line discipline looked for (EPERM), and the kernel looked for no module while the task ran" '
  grep -qx "setd -1 1" $W/t14.sys && { ! grep module_request: /tmp/tg-mr; }'
check "  ... for the same calls by root outside a container it did: for the protocol and the line discipline; TCP_AO_ADD_KEY gets EINVAL (22) there" '
  echo > $TR/trace; python3 /tmp/tg-sys.py > /tmp/tg-sys.out; grep module_request: $TR/trace > /tmp/tg-mr; cat /tmp/tg-sys.out; grep -qx "ao -1 22" /tmp/tg-sys.out || exit 1
  cat /tmp/tg-mr; for m in net-pf-2-proto-200 net-pf-10-proto-200 tty-ldisc-29; do grep -q "module_request: $m" /tmp/tg-mr || exit 1; done'
echo 0 > $TR/events/module/module_request/enable
check "  ... a crash starts no program: apport.service is masked, and core_pattern names a file" '
  [ "$(systemctl is-enabled apport.service)" = masked ] && cat /proc/sys/kernel/core_pattern && [ "$(cat /proc/sys/kernel/core_pattern)" = core ]'
# 48 processes that ask for protocol 200; FILE says that they run
cat > /tmp/tg-loop.py <<'PY'
import ctypes, os, sys
nr, libc = {"aarch64": 198, "x86_64": 41}[os.uname().machine], ctypes.CDLL(None)
open(sys.argv[1], "w").close()
for i in range(47):
    if os.fork() == 0: break
while True: libc.syscall(nr, 2, 1, 200)
PY
# used CGROUP: its CPU time in us. share NAME: beside what runs, a unit of system.slice keeps every CPU busy for 8 s; its
# part of the CPU time goes to /tmp/tg-NAME, in percent
used() { sed -n 's/^usage_usec //p' /sys/fs/cgroup/$1/cpu.stat; }
share() {
  rm -f /tmp/tg-$1; systemd-run -q --collect --unit=tg-busy sh -c 'for i in $(seq $(nproc)); do while :; do :; done & done; wait' && sleep 1 &&
    c0=$(used system.slice/tg-busy.service) t0=$(up) && sleep 8 && c1=$(used system.slice/tg-busy.service) t1=$(up); _r=$?
  systemctl stop tg-busy.service; [ $_r = 0 ] && echo $(( (c1 - c0) / 10 / (t1 - t0) / $(nproc) )) | tee /tmp/tg-$1; }
# hog NAME < script: that share while a task of gt's runs the script, which makes /workspace/hog.up
hog() { rm -f $W/hog.up /tmp/tg-$1; T=$(new 5m) && wait_file $W/hog.up 60 && share $1; _r=$?; $B task stop --task $T && wait_end $T 30 && return $_r; }
{ echo "cat > /tmp/loop.py <<'PY'"; cat /tmp/tg-loop.py; echo PY; echo 'exec python3 /tmp/loop.py /workspace/hog.up'; } > /tmp/tg-p1
echo 'touch /workspace/hog.up; for i in $(seq 16); do while :; do sh -c "kill -SEGV \$\$"; done 2>/dev/null & done; wait' > /tmp/tg-p2
hog sock < /tmp/tg-p1 >> /tmp/tg-check.log 2>&1; hog crash < /tmp/tg-p2 >> /tmp/tg-check.log 2>&1
check "  ... beside a task that asks for that protocol in a loop, or one that crashes in a loop, a busy unit of system.slice keeps 40% of the CPU or more ($(cat /tmp/tg-sock)% and $(cat /tmp/tg-crash)%)" '
  [ "$(cat /tmp/tg-sock)" -ge 40 ] && [ "$(cat /tmp/tg-crash)" -ge 40 ]'
rm -f /tmp/tg-up /tmp/tg-storm; m0=$(used agentbox-modprobe.service)
systemd-run -q --collect --unit=tg-storm --slice=user-$U.slice --uid=ag-gt python3 /tmp/tg-loop.py /tmp/tg-up
wait_file /tmp/tg-up 30 && share storm >> /tmp/tg-check.log 2>&1; systemctl stop tg-storm.service; m1=$(used agentbox-modprobe.service)
check "  ... beside the first loop as the agent's user outside a container, which does start modprobe, it keeps 60% or more ($(cat /tmp/tg-storm)%), since modprobe runs in agentbox-modprobe.service" '
  echo "modprobe: $m0 to $m1 us" && [ "$(cat /tmp/tg-storm)" -ge 60 ] && [ $((m1 - m0)) -gt 100000 ]'
check "  ... the box still loads a module on demand, with that unit running and with it stopped" '
  for a in start stop; do systemctl $a agentbox-modprobe.service && modprobe -r nlmon && [ ! -e /sys/module/nlmon ] &&
    ip link add tgnl type nlmon && ip link del tgnl && [ -e /sys/module/nlmon ] || exit 1; done; modprobe -r nlmon
  [ "$(cat /proc/sys/kernel/modprobe)" = /sbin/modprobe ] && systemctl start agentbox-modprobe.service &&
  [ "$(cat /proc/sys/kernel/modprobe)" = /var/lib/agentbox/current/kernel/modprobe ]'

# --- #106: the isolation probe, one broken layer at a time ---
# A wrapper bound over /usr/bin/podman changes only a task's `podman run` while /run/tg-break exists: its line is
# extra podman args, and /workspace/.tg-break.sh runs in the container before taskrun. While /run/tg-gitsib names a dir,
# that dir replaces the task's own git socket dir as the source of /run/agentbox/git. The image has no ip: for a link and
# a route that script waits, while root on the host adds them to the container's network namespace.
cp /usr/bin/podman /usr/local/bin/podman-real
cat > /usr/local/bin/tg-podman <<'W'
#!/bin/sh
[ "$1" = run ] && [ -e /run/tg-break ] || exec /usr/local/bin/podman-real "$@"
shift; n=$#; i=0
for a; do i=$((i+1)); [ $i -le $((n-2)) ] || continue # all but the command, agentbox taskrun
  case $a in /run/agentbox-git/t/*:/run/agentbox/git:ro) [ ! -s /run/tg-gitsib ] || a=$(cat /run/tg-gitsib):/run/agentbox/git:ro ;; esac
  set -- "$@" "$a"
done
shift $n
exec /usr/local/bin/podman-real run $(cat /run/tg-break) "$@" /usr/bin/sh -c '. /workspace/.tg-break.sh; exec /usr/local/bin/agentbox taskrun'
W
chmod 0755 /usr/local/bin/tg-podman && mount --bind /usr/local/bin/tg-podman /usr/bin/podman && modprobe dummy
mkdir -p /tmp/tg-sib && python3 -c 'import socket; socket.socket(socket.AF_UNIX).bind("/tmp/tg-sib/gate.sock")' && chown -R ag-gt /tmp/tg-sib
echo 'touch /workspace/tb.up; while [ ! -e /workspace/tb.go ]; do sleep 0.1; done' | tee /tmp/tg-b-netdev > /tmp/tg-b-route
echo 'ip link add tg0 type dummy' > /tmp/tg-n-netdev
echo 'ip link set lo up && ip route add default dev lo' > /tmp/tg-n-route
: > /tmp/tg-b-sibling
echo 'exec 2>/workspace/tb-err' > /tmp/tg-b-gitsib # taskrun's stderr, which names the probe's finding
cat > /tmp/tg-b-abstract <<'S'
python3 -c 'import socket, time; s = socket.socket(socket.AF_UNIX); s.bind(b"\0agentbox-proxy"); s.listen(); open("/tmp/ab", "w").close(); time.sleep(600)' &
while [ ! -e /tmp/ab ]; do sleep 0.05; done
S
# brk MODE CHECK [ARGS]: a task launched with ARGS and /tmp/tg-b-MODE stops with TASK_ISOLATION_PROBE on CHECK, and its
# prompt never runs. joined MODE: once that script waits, /tmp/tg-n-MODE has run in the container's network namespace
joined() { wait_file $W/tb.up 60 && p=$(pgrep -u $U -f '^/usr/bin/sh -c \. /workspace/\.tg-break') && echo "container's sh: $p" && nsenter -t $p -n sh /tmp/tg-n-$1 && touch $W/tb.go; }
brk() { echo "${3:-}" > /run/tg-break && cp /tmp/tg-b-$1 $W/.tg-break.sh && rm -f $W/tb-ran $W/tb.* && echo 'touch /workspace/tb-ran' > /tmp/tg-p &&
  T=$(new 2m < /tmp/tg-p) && { [ ! -e /tmp/tg-n-$1 ] || joined $1; } && wait_end $T 60 && [ "$(field $T end_reason)" = failed ] && [ ! -e $W/tb-ran ] &&
  journalctl -b -u agentbox-rootd -o cat | grep -q "ALERT task $T (agent gt): TASK_ISOLATION_PROBE: the $2 check failed" &&
  journalctl -b -u agentboxd -o cat | grep -q "task $T result: .*isolation probe [0-9]* ms \"$2\"" && echo "$T $2" >> /tmp/tg-brk; }
: > /tmp/tg-brk
check "isolation probe: a network interface (a dummy link) fails the launch with TASK_ISOLATION_PROBE, before the CLI" 'brk netdev netdev'
check "  ... a default route (via lo) fails it" 'brk route route'
check "  ... a sibling task's socket dir mounted at its host path fails it" 'brk sibling sibling_socket "-v /tmp/tg-sib:/run/agentbox-gate/t/task_01SIBLING:ro"'
# the /run listing passes this one: only the mount's root in mountinfo shows the sibling's dir
check "  ... so does one mounted at the task's own path: /run/agentbox/git from a sibling's git dir, named by the probe (#223)" '
  install -d -o agentbox-git -g "$(id -g ag-gt)" -m 2750 /run/agentbox-git/t/task_01SIBLING && echo /run/agentbox-git/t/task_01SIBLING > /run/tg-gitsib &&
  rm -f $W/tb-err && brk gitsib sibling_socket; r=$?; rm -f /run/tg-gitsib; cat $W/tb-err; [ $r = 0 ] &&
  grep -qxF "taskrun: TASK_ISOLATION_PROBE: sibling_socket: /run/agentbox/git is mounted from /agentbox-git/t/task_01SIBLING" $W/tb-err'
check "  ... an abstract socket bound in the task's network namespace (a broker's name) fails it" 'brk abstract abstract_socket'
# #950: the wrapper holds a task before taskrun, so only the restarted agentboxd can give out its prompt
printf 'touch /workspace/th.up; while [ ! -e /workspace/th.go ]; do sleep 0.1; done; touch /workspace/th.past\n' > /tmp/tg-b-hold
check "#950: a task dispatched just before an agentboxd restart still fetches its prompt after it, 64512 bytes as JSON, whole" '
  rm -f $W/th.* $W/tbig.out && echo > /run/tg-break && cp /tmp/tg-b-hold $W/.tg-break.sh && p=$(systemctl show -P MainPID agentboxd) && T=$(new 5m < /tmp/tg-big) &&
  wait_file $W/th.up 60 && systemctl restart agentboxd && again $p && [ ! -e $W/th.past ] && ! pgrep -u $U -x agentbox && touch $W/th.go &&
  wait_end $T 60 && [ "$(field $T end_reason)" = completed ] && cmp /tmp/tg-big.body $W/tbig.out'
rm -f /run/tg-break /run/tg-gitsib $W/.tg-break.sh $W/tb-err $W/tb.* $W/th.* /tmp/tg-b-* /tmp/tg-n-*; umount /usr/bin/podman; sleep 2
rm -rf /usr/local/bin/tg-podman /usr/local/bin/podman-real /tmp/tg-sib /run/agentbox-git/t/task_01SIBLING
check "  ... each one is an ALERT in auditd's chain naming its check, and an ntfy alert" 'sleep 2; cat /var/lib/agentbox/audit/seg-*.jsonl > /tmp/tg-audit &&
  [ "$(wc -l < /tmp/tg-brk)" = 5 ] && while read -r T c; do grep "\"reason\":\"TASK_ISOLATION_PROBE\"" /tmp/tg-audit | grep "\"task\":\"$T\"" | grep -q "\"check\":\"$c\"" || exit 1; done < /tmp/tg-brk &&
  python3 -c "import sqlite3,sys; c=sqlite3.connect(\"file:/var/lib/ntfy/cache.db?mode=ro\",uri=True); sys.exit(0 if c.execute(\"select count(*) from messages where topic=\x27$(cat /var/lib/agentbox/control/ntfy/alerts.topic)\x27 and message like \x27%TASK_ISOLATION_PROBE%\x27\").fetchone()[0] >= 5 else 1)"'
check "  ... with the wrapper gone, a normal task passes the probe and runs its prompt" 'rm -f $W/tb-ran && echo "touch /workspace/tb-ran" > /tmp/tg-p && T=$(new 2m < /tmp/tg-p) && wait_end $T 60 &&
  [ "$(field $T end_reason)" = completed ] && [ -e $W/tb-ran ]'
cat > /tmp/tg-p <<'P'
agentbox gate call --socket /run/agentbox/gate/gate.sock '{"jsonrpc":"2.0","id":1,"method":"task.result","params":{"exit":0,"output":"","outputLen":0,"probe":"netdev","probeMs":1}}'
P
check "  ... a probe failure the CLI posts itself, after the probe passed, fails the task with no ALERT (#183)" 'T=$(new 2m < /tmp/tg-p) && wait_end $T 60 &&
  [ "$(field $T end_reason)" = failed ] && journalctl -b -u agentboxd -o cat | grep -q "task $T: a probe failure \"netdev\" after task.probed: not forwarded" &&
  sleep 2 && ! journalctl -b -u agentbox-rootd -o cat | grep -q "ALERT task $T" && ! grep -h "\"task\":\"$T\"" /var/lib/agentbox/audit/seg-*.jsonl | grep -q TASK_ISOLATION_PROBE'
cat > /tmp/tg-p <<'P'
touch /workspace/tg-pr.up; while [ ! -e /workspace/tg-pr.go ]; do sleep 0.2; done
agentbox gate call --socket /run/agentbox/gate/gate.sock '{"jsonrpc":"2.0","id":1,"method":"task.result","params":{"exit":0,"output":"","outputLen":0,"probe":"netdev","probeMs":1}}'
P
check "  ... also when agentboxd restarted after the probe: the new agentboxd gets the probe state from rootd (#221)" 'rm -f $W/tg-pr.*; T=$(new 2m < /tmp/tg-p) &&
  wait_file $W/tg-pr.up 60 && systemctl restart agentboxd && touch $W/tg-pr.go && wait_end $T 60 && [ "$(field $T end_reason)" = failed ] &&
  journalctl -b -u agentboxd -o cat | grep -q "task $T: a probe failure \"netdev\" after task.probed: not forwarded" &&
  sleep 2 && ! journalctl -b -u agentbox-rootd -o cat | grep -q "ALERT task $T" && ! grep -h "\"task\":\"$T\"" /var/lib/agentbox/audit/seg-*.jsonl | grep -q TASK_ISOLATION_PROBE'
check "  ... and every task that passed it took under 100 ms in the probe" 'journalctl -b -u agentboxd -o cat | sed -n "s/.* result: .*isolation probe \([0-9]*\) ms \"\"$/\1/p" > /tmp/tg-pms &&
  cat /tmp/tg-pms | tr "\n" " " && [ "$(wc -l < /tmp/tg-pms)" -ge 10 ] && [ "$(sort -n /tmp/tg-pms | tail -1)" -lt 100 ]'
# #223: bonding adds a bonding_masters file to every netns's /sys/class/net, and ipip a down tunl0 (the kernel's
# fallback tunnel, while net.core.fb_tunnels_only_for_init_net is 0, its default). Neither is a way out.
fb=$(sysctl -n net.core.fb_tunnels_only_for_init_net)
echo 'ls /sys/class/net > /workspace/tnet; cat /sys/class/net/tunl0/flags >> /workspace/tnet' > /tmp/tg-p
check "isolation probe: with bonding and ipip loaded, a task sees bonding_masters and a down tunl0, and passes (#223)" '
  sysctl -qw net.core.fb_tunnels_only_for_init_net=0 && modprobe bonding && modprobe ipip && rm -f $W/tnet &&
  T=$(new 2m < /tmp/tg-p) && wait_end $T 60 && cat $W/tnet && [ "$(field $T end_reason)" = completed ] &&
  [ "$(sed -n 1,3p $W/tnet | tr "\n" " ")" = "bonding_masters lo tunl0 " ] && [ $(( $(sed -n 4p $W/tnet) & 1 )) = 0 ]'
check "  ... and both modules unload, so the box has no tunl0 again" 'modprobe -r ipip bonding && [ ! -e /sys/class/net/tunl0 ] &&
  sysctl -qw net.core.fb_tunnels_only_for_init_net=$fb'

# --- #13: 20 consecutive launches ---
printf '#!/bin/sh\ntouch /run/tg-motd-ran\n' > /etc/update-motd.d/00-tg-marker && chmod 0755 /etc/update-motd.d/00-tg-marker
rm -f /run/tg-motd-ran
sleep 1 # --since has 1 s steps: the last launch before it must fall outside
since=$(date "+%Y-%m-%d %H:%M:%S")
echo 'true' > /tmp/tg-p
: > /tmp/tg-20
check "20 consecutive launches" 'for i in $(seq 20); do t=$(new 2m < /tmp/tg-p) && echo $t >> /tmp/tg-20 && wait_end $t 60 || exit 1; done; [ "$(wc -l < /tmp/tg-20)" = 20 ]'
# #455: every launch's time goes into the check's own line, the one the gate keeps, before any is judged: on a loaded
# host they are all slow, and a slow launch stands out alone. A launch with no time line counts as none.
journalctl -b -u agentbox-rootd -o cat > /tmp/tg-launch
ms20=$(for t in $(cat /tmp/tg-20); do ms=$(sed -n "s/^.* task $t (agent gt): launch \([0-9]*\) ms over the user bus: <nil>$/\1/p" /tmp/tg-launch | tail -1)
  printf "%s " "${ms:-none}"; done); ms20=${ms20% }
check "  ... each under 300 ms over the user bus, in ms: $ms20" 'n=0; for ms in $ms20; do n=$((n+1)); [ "$ms" != none ] && [ "$ms" -lt 300 ] || exit 1; done
  [ $n = 20 ]'
check "  ... each opened exactly one login session for ag-gt" '[ "$(journalctl --since "$since" -o cat | grep -c "^pam_unix(login:session): session opened for user ag-gt(")" = 20 ]'
check "  ... and none ran update-motd.d" '[ ! -e /run/tg-motd-ran ]'
check "  ... and rootd, which waited for each one's cgroup to empty, holds no inotify instance (#934)" 'p=$(systemctl show -P MainPID agentbox-rootd)
  for i in $(seq 20); do n=$(ls -l /proc/$p/fd | grep -c "anon_inode:inotify"); [ "$n" != 0 ] || exit 0; sleep 0.5; done; echo "it holds $n"; false'
rm -f /etc/update-motd.d/00-tg-marker /run/tg-motd-ran

# --- #124: one storage.conf, whatever drop-ins exist ---
S="/var/lib/agentbox/data/agents/gt/storage /run/user/$U/containers overlay"
check "as the agent, through its user manager, podman info reports the GraphRoot, RunRoot and driver of the root-owned storage.conf" '
  [ "$(upod info --format "{{.Store.GraphRoot}} {{.Store.RunRoot}} {{.Store.GraphDriverName}}")" = "$S" ]'
DI="/etc/containers/storage.conf.d /etc/containers/storage.rootless.conf.d /etc/containers/storage.rootless.conf.d/$U /usr/share/containers/storage.conf.d /usr/share/containers/storage.rootless.conf.d/$U"
for d in $DI; do mkdir -p $d && printf '[storage]\ndriver = "vfs"\ngraphroot = "/var/tmp/tg-evil"\nrunroot = "/var/tmp/tg-evil-run"\n' > $d/99-tg.conf; done
check "  ... the same with storage.conf.d drop-ins planted in /etc and /usr/share, the per-UID paths too" '
  [ "$(upod info --format "{{.Store.GraphRoot}} {{.Store.RunRoot}} {{.Store.GraphDriverName}}")" = "$S" ] && [ ! -e /var/tmp/tg-evil ]'
for d in $DI; do rm -f $d/99-tg.conf; rmdir $d 2>/dev/null || :; done

# --- #149: the podman setup check runs before every launch ---
echo 'echo done > /workspace/tp.done' > /tmp/tg-p
check "#149: user@$U restarted while rootd runs; the next 3 tasks all start and stop cleanly, and no pause process is in a task unit" '
  r=$(systemctl show -P MainPID agentbox-rootd) && systemctl restart user@$U.service && systemctl is-active -q user@$U.service &&
  for i in 1 2 3; do rm -f $W/tp.done; t=$(new 2m < /tmp/tg-p) && wait_end $t 60 && [ "$(field $t end_reason)" = completed ] && [ -f $W/tp.done ] &&
    within 20 $t && pause_ok || exit 1; done && [ "$(systemctl show -P MainPID agentbox-rootd)" = $r ]'

# --- #125: a reused pause PID ---
PP=/run/user/$U/libpod/tmp/pause.pid
# take: kill the pause process, then start an agent-uid process with no user namespace at its PID (ns_last_pid = PID-1).
# The fork at the PID runs as root until setpriv drops to the agent uid, so wait for its exec of sleep first (#169).
# Another process can get the PID first and keep it, or a podman call can write a new pause.pid: then try again, twice
check "#125: pause process killed, and an agent-uid process outside its user namespace takes the PID" 'take() { P=$(cat $PP) && kill -9 $P || return
    i=0; while kill -0 $P 2>/dev/null && [ $i -lt 50 ]; do sleep 0.1; i=$((i+1)); done
    i=0; while echo $((P-1)) > /proc/sys/kernel/ns_last_pid
      setpriv --reuid=$U --regid=$U --clear-groups sleep 600 </dev/null >/dev/null 2>&1 & q=$!; [ $q != $P ]; do kill $q; i=$((i+1)); [ $i -lt 500 ] || return; done
    i=0; until [ "$(cat /proc/$P/comm 2>/dev/null)" = sleep ]; do i=$((i+1)); [ $i -lt 50 ] || return; sleep 0.1; done
    [ "$(cat $PP)" = $P ] && [ "$(stat -c %u /proc/$P)" = $U ]; }
  for n in 1 2 3; do take && echo $P > /tmp/tg-reused && exit
    echo "try $n: pause.pid had $P and has $(cat $PP); at $P is $(ps -o uid=,comm= -p $P)"
    kill $q 2>/dev/null; [ "$(cat $PP)" != $P ] || rm $PP; upod info >/dev/null; done; exit 1'
check "  ... control: the agent's podman then fails with cannot set user namespace (the upstream bug)" '! pod info >/tmp/tg-userns 2>&1 && cat /tmp/tg-userns &&
  grep -q "cannot set user namespace" /tmp/tg-userns'
check "  ... the next task still starts and completes; rootd removed the stale pause.pid and audited PAUSE_PID_STALE" 'rm -f $W/tp.done; t=$(new 2m < /tmp/tg-p) &&
  wait_end $t 60 && [ "$(field $t end_reason)" = completed ] && [ -f $W/tp.done ] && pause_ok && [ "$(cat $PP)" != "$(cat /tmp/tg-reused)" ] &&
  cat /var/lib/agentbox/audit/seg-*.jsonl | grep "\"PAUSE_PID_STALE\"" | grep "\"agent\":\"gt\"" | grep -q "\"reason\":\"wrong_userns\""'
kill "$(cat /tmp/tg-reused 2>/dev/null)" 2>/dev/null || :

# --- #851: the user manager ends under a task ---
# podman's state then names a container that is dead, in a runtime dir that linger keeps mounted
rm -f /tmp/tg-stuck /tmp/tg-at1 /tmp/tg-at2 $W/ta.ran
echo 'touch /workspace/tl.up; i=0; while [ ! -e /workspace/tl.go ] && [ $i -lt 200 ]; do sleep 0.5; i=$((i+1)); done' > /tmp/tg-l
long() { rm -f $W/tl.*; t=$(new 2m < /tmp/tg-l) && wait_file $W/tl.up 60; } # a task, $t, that runs until tl.go
killum() { long && systemctl kill -s KILL --kill-whom=main user@$U.service && wait_end $t 60 && [ "$(field $t end_reason)" = failed ]; }
back() { i=0; until systemctl is-active -q user@$U.service && systemctl is-active -q agentboxd.service; do i=$((i+1)); [ $i -lt 100 ] || return 1; sleep 0.2; done; equipped gt; } # they restart with rootd, which looks at each copy
# healed: the next task completes, the pause process is in the user manager, and no container is left, a dead one's neither
healed() { rm -f $W/tp.done; t=$(new 2m < /tmp/tg-p) && wait_end $t 60 && [ "$(field $t end_reason)" = completed ] && [ -f $W/tp.done ] && pause_ok || return 1
  i=0; until c=$(upod ps -aq) && [ -z "$c" ]; do i=$((i+1)); [ $i -lt 20 ] || return 1; sleep 0.5; done; }
# started: 3 s after rootd started a session: what is typed before its terminal is set up is lost. rootd's checks can take seconds before
# that, and an attach that they refuse is gone without one
started() { t0=$(date +%s) i=0
  until journalctl -u agentbox-rootd -o cat --since "@$t0" | grep -q "agent\.attach [a-z]*: session ses_[0-9A-Z]* on "; do
    i=$((i+1)); [ $i -lt 300 ] && { [ $i -lt 10 ] || pgrep -f "bin/agentbox attach --agent" >/dev/null; } || return 0; sleep 0.5; done; sleep 3; }
# ats OUT [FLAG]: a bash session of gt's, typed as in attach-gate.sh
ats() { nofence /dev/null $1 typed $2; }
typed() { { started; echo 'touch /workspace/ta.ran; exit'; } | timeout 180 $B attach --agent gt --cli bash "$@"; }
check "#851: gt's user manager gets SIGKILL under a task, which ends failed; with the manager started again, every podman call of gt fails (the control)" '
  killum && systemctl start user@$U.service && ! upod ps >/tmp/tg-stuck 2>&1; cat /tmp/tg-stuck; grep -q "invalid internal status" /tmp/tg-stuck'
check "  ... the next task completes: rootd cleared podman's state as a reboot would, the dead task's container with it" '
  healed && journalctl -b -u agentbox-rootd -o cat | grep "agent gt: .*invalid internal status.*: its podman state goes, as at a reboot"'
check "  ... after a second kill, with the manager left dead, an attach session runs and ends clean, and so does the next task" '
  killum && ! systemctl is-active user@$U.service && { ats /tmp/tg-at1 || ats /tmp/tg-at2 --ack-control-changes=$(sed -n "s/.*--ack-control-changes=\([0-9a-f]\{64\}\).*/\1/p" /tmp/tg-at1 | head -1); }
  r=$?; cat -v /tmp/tg-at1 /tmp/tg-at2; [ $r = 0 ] && [ -e $W/ta.ran ] && healed'
check "  ... after a restart of rootd under a task, which takes the user manager along, the next task completes too" '
  long && systemctl restart agentbox-rootd.service && wait_end $t 60 && back && healed'
# podman reads this file in each call, and fails: a reason that no reset cures
BAD=/etc/containers/containers.conf.d/99-tg851.conf
# refused: with the pause process killed and BAD there, the next task is refused with podman's own words
refused() { kill -9 $(cat $PP 2>/dev/null) 2>/dev/null; mkdir -p ${BAD%/*} && echo "x = [" > $BAD; ! new 2m < /tmp/tg-p; r=$?
  rm -f $BAD; rmdir ${BAD%/*} 2>/dev/null; cat /tmp/tg-new
  [ $r = 0 ] && grep "\"reason\":\"launch_failed\"" /tmp/tg-new | grep -q $BAD; }
check "  ... a podman that fails for another reason while a task runs refuses the next task with podman's words; the user manager and that task go on" '
  long && l=$t m=$(systemctl show -P MainPID user@$U.service) && refused && [ "$(systemctl show -P MainPID user@$U.service)" = $m ]; r=$?
  touch $W/tl.go; [ $r = 0 ] && wait_end $l 60 && [ "$(field $l end_reason)" = completed ]'
check "  ... with no task running, it does so after one repair, and with the cause gone the next task completes" 's=$(date +%s) && refused &&
  journalctl -u agentbox-rootd -o cat --since @$s | grep "agent gt: .*its podman state" | tee /tmp/tg-j && [ "$(grep -c "its podman state goes" /tmp/tg-j)" = 1 ] &&
  grep -q "its podman state is gone, and the call fails again" /tmp/tg-j && healed'
rm -f $W/tl.* $W/ta.ran

# --- #103: a snapshot at every task start, and agentbox task undo, a signed workspace.restore (#360) ---
WS="workspace:gt#$((U - 70000))" SN=/var/lib/agentbox/data/agents/gt/snapshots BASE=snap_00000000000000000000GATE00
asend() { $B audit send --socket /run/agentbox-audit/rootd.sock "$1"; }
# digest: every entry's type, mode, owner and link target, and every file's sha256
digest() { (cd $W && find . -mindepth 1 -printf '%y %m %U %G %p %l\n' | LC_ALL=C sort && find . -type f -exec sha256sum {} + | LC_ALL=C sort) | sha256sum | cut -c1-64; }
sql() { python3 -c 'import sqlite3,sys; c=sqlite3.connect("/var/lib/agentbox/rootd.db", timeout=10); r=c.execute(sys.argv[1], sys.argv[2:]).fetchall(); c.commit(); print("\n".join("|".join(map(str,x)) for x in r))' "$@"; }
wsepoch() { asend "{\"type\":\"taint.get\",\"holder\":\"task:$1\"}" | python3 -c 'import json,sys; v=json.load(sys.stdin)["view"]; print([s for s in v["subjects"] if s["subject"]==sys.argv[1]][0]["epoch"])' "$WS"; }
# a clean-baseline snapshot, as taint.clear will take one: rootd must never prune it. In 1/N, as rootd takes every
# snapshot: one outside it would share the workspace's extents, and each task-start snapshot would then fence (#205)
mkdir -p $SN && btrfs subvolume snapshot -r -i 1/$((U - 70000)) $W $SN/$BASE >/dev/null &&
  sql "INSERT INTO workspace_snapshots(id, workspace, agent, kind, created_at) VALUES(?,?,'gt','clean-baseline',1)" $BASE "$WS" >/dev/null
as() { runuser -u ag-gt -- "$@"; }
as mkdir -p $W/proj/src $W/proj/.cfg $W/proj/.claude && as sh -c "echo one > $W/proj/a.txt; echo two > $W/proj/src/b.go; echo three > $W/proj/.cfg/c;
  echo rules > $W/AGENTS.md; echo {} > $W/proj/.claude/settings.json; ln -s src/b.go $W/proj/link; chmod 0640 $W/proj/a.txt"
D0=$(digest)
echo 'rm -rf /workspace/*; echo gone > /workspace/after' > /tmp/tg-p
check "#103: a task runs rm -rf /workspace/*; its start snapshot is a read-only subvolume in qgroup 1/$((U - 70000)), in a root-only dir" 'T=$(new 2m < /tmp/tg-p) &&
  echo $T > /tmp/tg-undo && wait_end $T 60 && [ ! -e $W/proj ] && [ "$(digest)" != "$D0" ] &&
  S=$(sql "SELECT id FROM workspace_snapshots WHERE task=? AND kind=?" $T task-start) && echo "snapshot $S" && [ -n "$S" ] &&
  [ "$(btrfs property get -ts $SN/$S ro)" = ro=true ] && [ "$(stat -c "%U %a" $SN)" = "root 700" ] &&
  id=$(btrfs inspect-internal rootid $SN/$S) && btrfs --format=json qgroup show -p /var/lib/agentbox |
  python3 -c "import json,sys; q={r[\"qgroupid\"]: r[\"parents\"] for r in json.load(sys.stdin)[\"qgroup-show\"]}; sys.exit(sys.argv[2] not in q[sys.argv[1]])" 0/$id 1/$((U - 70000))'
T=$(cat /tmp/tg-undo)
check "  ... the workspace taint is cleared after it (a signed taint.clear, as rootd), so the restore can show the snapshot's own" '
  asend "{\"type\":\"SUBJECT_ADD\",\"task\":\"task:$T\",\"subject\":\"$WS\"}" && E=$(wsepoch $T) && echo "epoch $E" &&
  . /tmp/clearrec.sh && clearrec "$WS" $E > /tmp/tg-clear && asend "$(head -n 1 /tmp/tg-clear)" && asend "$(tail -n 1 /tmp/tg-clear)" | grep "\"applied\":true" &&
  asend "{\"type\":\"taint.get\",\"holder\":\"task:$T\"}" | grep -q "\"subject\":\"$WS\",\"tainted\":false"'
check "  ... and agent list and status say that it is clean again (#951)" 'told "{\"state\":\"clean\",\"epoch\":$(tdb epoch)}" clean'
# the scans of gt's workspace so far: the undo leaves it unchecked, so the next task scans the restored tree (#222)
gtscans() { journalctl -b -u agentbox-rootd -o cat | grep -c "secret scan gt: [0-9]* files"; }
SC=$(gtscans)
# laptop ID: the Mac's own agentbox approve of row ID (signer, in tasks-gate.sh): its exit code, then its output, the
# page it showed. bound ID KEY: the bound KEY of row ID's P. settled ID: its final state and reason, within 60 s of the
# approval, which the effect runs after.
laptop() { unfenced; rm -f /run/tg-sign/$1.rc; : > /run/tg-sign/$1.new && mv /run/tg-sign/$1.new /run/tg-sign/$1.req
  i=0; until [ -s /run/tg-sign/$1.rc ]; do i=$((i+1)); [ $i -lt 900 ] || { printf '1\nno answer from the laptop for %s\n' "$1"; return 0; }; sleep 0.2; done
  cat /run/tg-sign/$1.rc; }
bound() { sql "SELECT json_extract(op, ?) FROM pending WHERE id=?" "\$.bound.$2" "$1"; }
settled() { i=0; while :; do s=$(sql "SELECT state || ' ' || coalesce(reason, '') FROM pending WHERE id=?" "$1")
  case $s in pending*|approved*|executing*) ;; *) echo "$s"; return 0 ;; esac; i=$((i+1)); [ $i -lt 300 ] || { echo "$s"; return 0; }; sleep 0.2; done; }
D1=$(digest)
check "#360: agentbox task undo replies a workspace.restore P and the laptop step, and changes nothing" '
  nofence /dev/null /tmp/tg-undo-rep $B task undo --task $T; r=$?; cat /tmp/tg-undo-rep; P1=$(sed -n "s/.*\"pending\":\"\(pnd_[0-9A-Z]*\)\".*/\1/p" /tmp/tg-undo-rep)
  echo "$P1" > /tmp/tg-p1; [ $r = 0 ] && grep -qx "$P1 waits for an approver.s signature: on the laptop, run agentbox approve $P1" /tmp/tg-undo-rep &&
  [ "$(digest)" = "$D1" ] && [ -e $W/after ] && [ -z "$(sql "SELECT id FROM workspace_snapshots WHERE task=? AND kind=?" $T pre-restore)" ] &&
  ! cat /var/lib/agentbox/audit/seg-*.jsonl | grep -q "\"name\":\"workspace.restore\""'
P1=$(cat /tmp/tg-p1)
check "  ... the laptop page lists its control paths first: AGENTS.md and proj/, which holds .claude, before after" 'laptop $P1 > /tmp/tg-lap1; cat /tmp/tg-lap1
  a=$(grep -n "\"add AGENTS.md\"" /tmp/tg-lap1 | cut -d: -f1); p=$(grep -n "\"add [0-9]* entries, 2 control paths: proj/\"" /tmp/tg-lap1 | cut -d: -f1)
  d=$(grep -n "\"delete after\"" /tmp/tg-lap1 | cut -d: -f1); [ "$(head -1 /tmp/tg-lap1)" = 0 ] && [ -n "$a" ] && [ -n "$p" ] && [ -n "$d" ] && [ "$a" -lt "$d" ] && [ "$p" -lt "$d" ]'
check "  ... signed there, the restore puts back a tree with the digest it had before the task" '[ "$(settled $P1)" = "executed " ] &&
  [ "$(digest)" = "$D0" ] && [ ! -e $W/after ] && [ "$(stat -c "%U %a" $W)" = "ag-gt 700" ]'
check "  ... the restored workspace keeps the taint the snapshot had (tainted), at a new epoch, as the P said" '[ "$(bound $P1 afterTaint)" = 1 ] &&
  asend "{\"type\":\"taint.get\",\"holder\":\"task:$T\"}" | grep -q "\"subject\":\"$WS\",\"tainted\":true"'
check "  ... the pre-restore snapshot, with the id the P bound, holds the tree it replaced; the audit has the signed restore" '
  P=$(bound $P1 preRestore) && [ "$(sql "SELECT kind FROM workspace_snapshots WHERE id=? AND task=?" "$P" $T)" = pre-restore ] && [ -e $SN/$P/after ] &&
  cat /var/lib/agentbox/audit/seg-*.jsonl | grep "\"name\":\"workspace.restore\"" | grep "\"opId\":\"$P1\"" | grep "\"workspace\":\"$WS\"" |
  grep "\"signer\":\"boxadmin:ssh\"" | grep -q "\"sig\":{"'
check "  ... a second undo of the task binds an empty diff: the restored tree is the snapshot's, ctimes and all" '
  nofence /dev/null /tmp/tg-undo3 $B task undo --task $T; cat /tmp/tg-undo3; P2=$(sed -n "s/.*\"pending\":\"\(pnd_[0-9A-Z]*\)\".*/\1/p" /tmp/tg-undo3)
  echo "$P2" > /tmp/tg-p2; [ -n "$P2" ] && [ "$(bound $P2 treeDigest)" = "$(bound $P2 currentDigest)" ] &&
  [ "$(bound $P2 deletes) $(bound $P2 adds) $(bound $P2 changes)" = "0 0 0" ]'
P2=$(cat /tmp/tg-p2)
check "  ... a file the agent writes after that P makes it STALE:cas_changed once signed, and the tree stays as it is" '
  as sh -c "echo late > $W/late" && D2=$(digest) && laptop $P2 > /tmp/tg-lap2; cat /tmp/tg-lap2
  [ "$(head -1 /tmp/tg-lap2)" = 0 ] && [ "$(settled $P2)" = "refused STALE:cas_changed" ] && [ "$(digest)" = "$D2" ]'
rm -f $W/late
check "  ... and the next task starts tainted" 'echo true > /tmp/tg-p && t=$(new 2m < /tmp/tg-p) && grep -q "\"tainted\":true" /tmp/tg-new && wait_end $t 60'
check "  ... and that task scanned the restored workspace for credentials before it started (#222)" 'echo "scans $SC, now $(gtscans)"; [ "$(gtscans)" -gt "$SC" ]'
# beside these the attach session above, which an admin opened with an acknowledgement, left the snapshot that the next attach compares with (#453)
check "  ... after 7 more tasks 5 task-start snapshots are left; the clean-baseline and pre-restore ones stay" 'for i in $(seq 7); do t=$(new 2m < /tmp/tg-p) && wait_end $t 60 || exit 1; done;
  sql "SELECT kind, count(*) FROM workspace_snapshots WHERE workspace=? GROUP BY kind ORDER BY kind" "$WS" | tee /tmp/tg-kinds &&
  a=$(sql "SELECT snapshot FROM attach_baseline WHERE agent=?" gt) && ls $SN && echo "attach compares with: $a" &&
  [ "$(cat /tmp/tg-kinds | tr "\n" " ")" = "clean-baseline|1 pre-restore|1 task-start|5 " ] && [ "$(ls $SN | grep -vcxF "$a")" = 7 ] && [ -d $SN/$BASE ]'
check "  ... and undo of the pruned task now says so" 'nofence /dev/null /tmp/tg-undo2 $B task undo --task $T; r=$?; cat /tmp/tg-undo2; [ $r = 1 ] && grep -q pruned /tmp/tg-undo2'
btrfs subvolume create $W/tg-nested >/dev/null
check "  ... a nested subvolume made on the host: task new fails with snapshot_failed and NESTED_SUBVOLUME, before any launch (#184)" '
  nofence /tmp/tg-p /tmp/tg-nest $B task new --agent gt --cli sh --deadline 2m; r=$?; cat /tmp/tg-nest;
  [ $r = 1 ] && grep -q "\"reason\":\"snapshot_failed\"" /tmp/tg-nest && grep -q NESTED_SUBVOLUME /tmp/tg-nest && [ -z "$(pod ps -a --format "{{.Names}}" | grep task-)" ]'
check "  ... and taints the workspace: auditd's chain has its TAINT with source nested_subvolume (#222)" '
  cat /var/lib/agentbox/audit/seg-*.jsonl | grep "\"type\":\"TAINT\"" | grep "\"subject\":\"$WS\"" | grep -q "\"source\":\"nested_subvolume\""'
btrfs subvolume delete $W/tg-nested >/dev/null
check "  ... with it deleted by hand, the next task starts and completes" 't=$(new 2m < /tmp/tg-p) && wait_end $t 60 && [ "$(field $t end_reason)" = completed ]'
# #205: a workspace file that shares extents with a file outside 1/N. A task can't make one (copy_file_range and
# FICLONE are out of its profile, above), so root on the host copy_file_ranges the release binary in: across the
# two mounts FICLONE gets EXDEV, but copy_file_range reflinks within the one file system.
Q=/sys/fs/btrfs/$(btrfs filesystem show /var/lib/agentbox | sed -n "s/.* uuid: \([0-9a-f-]*\).*/\1/p")/qgroups
python3 -c "import os,sys; s=os.open(sys.argv[1],os.O_RDONLY); d=os.open(sys.argv[2],os.O_WRONLY|os.O_CREAT|os.O_TRUNC,0o600)
while os.copy_file_range(s,d,1<<30): pass" /var/lib/agentbox/current/bin/agentbox $W/tg-shared && chown ag-gt $W/tg-shared
check "#205: a workspace file sharing extents outside 1/N: task new is refused BUSY (quota_fence), before any launch" '
  btrfs filesystem du -s --raw $W/tg-shared | tee /tmp/tg-du && [ "$(awk "NR==2 {print \$1 - \$2}" /tmp/tg-du)" -gt 0 ] &&
  unfenced && [ "$(cat $Q/inconsistent)" = 0 ] && { $B task new --agent gt --cli sh --deadline 2m < /tmp/tg-p > /tmp/tg-fence 2>&1; r=$?; cat /tmp/tg-fence; [ $r = 1 ]; } &&
  grep -q "\"reason\":\"quota_fence\"" /tmp/tg-fence && grep -q "\"code\":\"BUSY\"" /tmp/tg-fence && [ -z "$(pod ps -a --format "{{.Names}}" | grep task-)" ]'
check "  ... rootd sent the ALERT, rescanned, and the fence is down again" 'unfenced &&
  [ "$(cat $Q/inconsistent)" = 0 ] && journalctl -b -u agentbox-rootd -o cat | grep -q "ALERT quota: qgroups are inconsistent"'
# the refused task's snapshot holds the shared extent too: it goes with the file, or the next snapshot fences again
ids= && rm -f $W/tg-shared && for s in $SN/*; do [ -e $s/tg-shared ] || continue; ids="$ids $(btrfs inspect-internal rootid $s)"
  btrfs subvolume delete $s >/dev/null && sql "DELETE FROM workspace_snapshots WHERE id=?" ${s##*/} >/dev/null; done
# this hand delete can itself mark qgroups inconsistent, when the kernel removes the dropped snapshot's qgroup, which
# may come after the sync returns: wait for those qgroups to go, then let rootd repair before the next task
btrfs subvolume sync /var/lib/agentbox/data && for id in $ids; do for i in $(seq 60); do [ -e $Q/0_$id ] || break; sleep 1; done; done
unfenced
check "  ... with the file and its snapshot gone, the next task starts and completes, and qgroups stay consistent" '[ -n "$ids" ] && t=$(new 2m < /tmp/tg-p) && wait_end $t 60 &&
  [ "$(field $t end_reason)" = completed ] && [ "$(cat $Q/inconsistent)" = 0 ] && qfenced false'

# --- #104: the offline workspace credential scan ---
# a second agent, so the token is in its workspace before its first task; the token is made here, never committed
W2=/var/lib/agentbox/data/workspaces/gs GHT=ghp_$(head -c 600 /dev/urandom | tr -dc A-Za-z0-9 | head -c 36)
scans() { journalctl -b -u agentbox-rootd -o cat | grep "secret scan $1: "; }
check "#104: agent add gs: rootd scans the new workspace in its no-network unit" '$B agent add --name gs >/dev/null && U2=$(id -u ag-gs) && i=0;
  until systemctl is-active -q user@$U2.service; do i=$((i+1)); [ $i -lt 50 ] || exit 1; sleep 0.2; done && scans gs | grep -q "0 hits, .*netdevs \[lo\]$" && equipped gs'
runuser -u ag-gs -- mkdir -p $W2/notes && runuser -u ag-gs -- sh -c "printf 'x\nGH_TOKEN=%s\n' $GHT > $W2/notes/creds.txt"
echo 'echo ran > /workspace/gs.ran' > /tmp/tg-p
check "  ... a planted GitHub token blocks its first task; the block names the file and the token type, never the token" '
  nofence /tmp/tg-p /tmp/tg-sec $B task new --agent gs --cli sh --deadline 2m; r=$?; cat /tmp/tg-sec; [ $r = 1 ] && [ ! -e $W2/gs.ran ] &&
  grep -q "\"reason\":\"secrets_in_workspace\"" /tmp/tg-sec && grep -qF "notes/creds.txt:2 (github-pat)" /tmp/tg-sec && ! grep -qF "$GHT" /tmp/tg-sec &&
  ! journalctl -b -o cat | grep -qF "$GHT" && ! grep -rqF "$GHT" /var/lib/agentbox/audit /var/lib/agentbox/rootd.db'
check "  ... --ack-secrets 2 (not the count) is refused; --ack-secrets 1 lets the task start, and it completes" '
  nofence /tmp/tg-p /tmp/tg-sec2 $B task new --agent gs --cli sh --deadline 2m --ack-secrets 2; r=$?; cat /tmp/tg-sec2;
  [ $r = 1 ] && grep -q secrets_ack_mismatch /tmp/tg-sec2 &&
  t=$(newt --agent gs --cli sh --deadline 2m --ack-secrets 1 < /tmp/tg-p) &&
  wait_end $t 60 && [ "$(field $t end_reason)" = completed ] && [ -e $W2/gs.ran ]'
# #224: an ack covers the token it was given for, not its file and line; a second token, made here too
GHT2=ghp_$(head -c 600 /dev/urandom | tr -dc A-Za-z0-9 | head -c 36)
check "#224: acked again with --ack-secrets 1, the next task starts and completes" 'rm -f $W2/gs.ran &&
  t=$(newt --agent gs --cli sh --deadline 2m --ack-secrets 1 < /tmp/tg-p) &&
  wait_end $t 60 && [ "$(field $t end_reason)" = completed ] && [ -e $W2/gs.ran ]'
runuser -u ag-gs -- sh -c "printf 'x\nGH_TOKEN=%s\n' $GHT2 > $W2/notes/creds.txt"
check "  ... a different token at that file and line: once a pypi.org grant scans again, the next task is refused, naming the file, never the token" 'rm -f $W2/gs.ran &&
  $B egress allow pypi.org:443 > /tmp/tg-eg5; r=$?; cat /tmp/tg-eg5; P=$(sed -n "s/.*\"pending\":\"\(pnd_[0-9A-Z]*\)\".*/\1/p" /tmp/tg-eg5)
  { [ -z "$P" ] || $B pending deny --id $P >/dev/null || :; } && [ $r = 0 ] &&
  { nofence /tmp/tg-p /tmp/tg-sec4 $B task new --agent gs --cli sh --deadline 2m; r=$?; cat /tmp/tg-sec4; [ $r = 1 ]; } && [ ! -e $W2/gs.ran ] &&
  grep -q "\"reason\":\"secrets_in_workspace\"" /tmp/tg-sec4 && grep -qF "notes/creds.txt:2 (github-pat)" /tmp/tg-sec4 && ! grep -qF "$GHT2" /tmp/tg-sec4'
rm $W2/notes/creds.txt && runuser -u ag-gs -- touch "$W2/notes/$GHT2.txt"
check "  ... a token only in a file name blocks the next task: the refusal shows the name as (a name holding a github-pat); no reply, journal or rootd.db holds the token" '
  nofence /tmp/tg-p /tmp/tg-sec5 $B task new --agent gs --cli sh --deadline 2m; r=$?; cat /tmp/tg-sec5; [ $r = 1 ] && [ ! -e $W2/gs.ran ] &&
  grep -q "\"reason\":\"secrets_in_workspace\"" /tmp/tg-sec5 && grep -qF "notes/(a name holding a github-pat):1 (github-pat)" /tmp/tg-sec5 &&
  ! grep -qF "$GHT2" /tmp/tg-sec5 && ! journalctl -b -o cat | grep -qF "$GHT2" && ! grep -rqF "$GHT2" /var/lib/agentbox/audit /var/lib/agentbox/rootd.db*'
check "  ... once the token is removed, the next task scans clean and starts" 'rm "$W2/notes/$GHT2.txt" && rm -f $W2/gs.ran && t=$(newg < /tmp/tg-p) &&
  wait_end $t 60 && [ -e $W2/gs.ran ] && scans gs | tail -1 | grep -q " 0 hits, "'
check "  ... the scanner had no network: each scan saw only lo; run on the host instead it sees the NIC, which rootd would refuse (the control)" '
  scans "[a-z]*" | tee /tmp/tg-scans | tail -3; [ "$(wc -l < /tmp/tg-scans)" -ge 5 ] && ! grep -v "netdevs \[lo\]$" /tmp/tg-scans &&
  $B secretscan --dir $W2 | grep -q "\"netdevs\":\[\"lo\",\""'

# --- #218: memory. gt and gs each hold an equal part of 75% of RAM; a task past its agent's part is killed whole ---
SL=/sys/fs/cgroup/user.slice/user-$U.slice U2=$(id -u ag-gs)
ev() { sed -n "s/^$1 //p" $SL/memory.events; }
echo 'i=0; while [ ! -e /workspace/gs.go ] && [ $i -lt 200 ]; do sleep 0.5; i=$((i+1)); done; echo ran > /workspace/gs.ran' > /tmp/tg-p
rm -f $W2/gs.ran $W2/gs.go; TS=$(newg < /tmp/tg-p) || :
check "#218: a running task's unit has memory.oom.group 1 (OOMPolicy=kill), so an OOM kill takes all of it" '[ -n "$TS" ] &&
  u=/sys/fs/cgroup/user.slice/user-$U2.slice/user@$U2.service/app.slice/agentbox-task-$TS.service &&
  for i in $(seq 50); do [ -e $u/memory.oom.group ] && break; sleep 0.2; done; [ "$(cat $u/memory.oom.group)" = 1 ]'
echo 'head -c 4000M /dev/zero > $HOME/fill; touch /workspace/oom.survived' > /tmp/tg-oom
k0=$(ev oom_group_kill) t0=$(date +%s)
check "  ... a gt task that fills its tmpfs HOME past gt's part ends failed: at gt's slice limit, not in a global OOM, the kernel killed its unit whole" '
  T=$(new 2m < /tmp/tg-oom) && wait_end $T 120 && journalctl -k -b --since @$t0 -o cat > /tmp/tg-oomk; grep -E "oom|Killed" /tmp/tg-oomk | head -20;
  [ "$(field $T end_reason)" = failed ] && [ ! -e $W/oom.survived ] && clean $T && [ "$(ev oom_group_kill)" -gt "$k0" ] &&
  grep -q "constraint=CONSTRAINT_MEMCG,.*,oom_memcg=/user.slice/user-$U.slice," /tmp/tg-oomk && ! grep -q "global_oom" /tmp/tg-oomk &&
  grep -qF "Tasks in /user.slice/user-$U.slice/user@$U.service/app.slice/agentbox-task-$T.service are going to be killed due to memory.oom.group set" /tmp/tg-oomk'
# memory.current won't do: it counts what gt's slice has read of its image too
check "  ... and its end freed the tmpfs: of gt's limit under a twentieth is in tmpfs files now" 's=$(sed -n "s/^shmem //p" $SL/memory.stat) && echo "$s of $(cat $SL/memory.max), $(cat $SL/memory.current) in all" &&
  [ "$s" -lt $(( $(cat $SL/memory.max) / 20 )) ]'
check "  ... gs's task ran on through it and completes, and so does gt's next task" 'touch $W2/gs.go && wait_end $TS 60 &&
  [ "$(field $TS end_reason)" = completed ] && [ -e $W2/gs.ran ] && echo "echo ok > /workspace/oom.after" > /tmp/tg-p && t=$(new 2m < /tmp/tg-p) &&
  wait_end $t 60 && [ "$(field $t end_reason)" = completed ] && [ -e $W/oom.after ]'
rm -f $W/oom.after $W2/gs.go
$B agent remove --name gs >/dev/null 2>&1 || :

# --- #950: agentboxd keeps prompts and results in state.db; agentbox task result prints an answer ---
V=/var/lib/agentbox
# row ID NAME: NAME, a column of ID's row in state.db or a field of its result, also while agentboxd is down
row() { runuser -u agentbox -- python3 -c 'import json, sqlite3, sys
c = sqlite3.connect("file:/var/lib/agentbox/state/state.db?mode=ro", uri=True, timeout=10); c.row_factory = sqlite3.Row
r = dict(c.execute("select * from tasks where id=?", sys.argv[1:2]).fetchone()); print({**json.loads(r["result"] or "{}"), **r}[sys.argv[2]])' "$1" "$2"; }
# answer ID: agentbox task result of ID, in /tmp/tg-ans. noresult ID HOW: it says that ID ended as HOW with no result,
# on stderr alone, and exits with 1. NC ends its first line, because the keys stand-in doesn't say what a task cost (#1132)
NC=", cost unknown: agentbox-keys doesn't answer"
answer() { $B task result --task $1 > /tmp/tg-ans && head -c 400 /tmp/tg-ans; }
noresult() { $B task result --task $1 > /tmp/tg-no 2> /tmp/tg-no2; r=$?; cat /tmp/tg-no /tmp/tg-no2; [ $r = 1 ] && [ ! -s /tmp/tg-no ] && [ "$(cat /tmp/tg-no2)" = "$1: no result ($2)$NC" ]; }
cat > /tmp/tg-p <<'P'
touch /workspace/ro.a; while [ ! -e /workspace/ro.go ]; do sleep 0.1; done
w=$(od -An -N8 -tx8 /dev/urandom | tr -d ' '); echo $w; read -r up _ < /proc/uptime; echo "$w $(( ${up%.*}${up#*.} * 10 ))" > /workspace/ro.note
P
echo 'touch /workspace/ro.b; sleep 600' > /tmp/tg-p2
check "#950: while agentboxd.service and its socket are down, one task prints a word and ends, and another's cgroup is killed; both rows still say working right before the start" '
  rm -f $W/ro.* && A=$(new 5m < /tmp/tg-p) && K=$(new 5m < /tmp/tg-p2) && echo "$A $K" > /tmp/tg-ro && wait_file $W/ro.a 60 && wait_file $W/ro.b 60 &&
  systemctl stop agentboxd.service agentboxd-svc-gate.socket && ! systemctl is-active agentboxd.service agentboxd-svc-gate.socket && t0=$(up) &&
  touch $W/ro.go && wait_file $W/ro.note 30 && echo 1 > $(cg)/app.slice/agentbox-task-$K.service/cgroup.kill && wait_end $K 60 && [ "$(field $K end_reason)" = failed ] &&
  sleep 2 && [ "$(row $A state) $(row $K state)" = "working working" ] && ! systemctl is-active agentboxd.service agentboxd-svc-gate.socket && echo "$t0 $(up)" > /tmp/tg-rot'
systemctl start agentboxd-svc-gate.socket agentboxd.service
check "ROW13-23: agentboxd restarted mid-task: result still arrives. The task ends completed, agentbox task result prints the word, and task show has the row's SHA-256 and altered=no" '
  read A K < /tmp/tg-ro && wait_end $A 90 && [ "$(field $A end_reason)" = completed ] && read w t < $W/ro.note && read t0 t1 < /tmp/tg-rot && echo "down from $t0 to $t1, printed at $t" &&
  [ "$t0" -le "$t" ] && [ "$t" -lt "$t1" ] && answer $A && [ "$(head -1 /tmp/tg-ans)" = "$A: completed, exit 0, the last 17 of 17 bytes$NC" ] && [ "$(sed 1,3d /tmp/tg-ans)" = "$w" ] &&
  $B task show --task $A > /tmp/tg-show && grep "^witness\|^result" /tmp/tg-show && h=$(row $A sha256) && grep -q "^witness .* end=$h incomplete=no" /tmp/tg-show &&
  grep -qx "result sha256=$h len=[0-9]* altered=no" /tmp/tg-show'
check "ROW13-24: ... and a task that ended during the outage is marked failed: no result (failed, agentboxd_restart), exit 1" '
  read A K < /tmp/tg-ro && noresult $K "failed, agentboxd_restart"'
check "  ... the other ends: the canceled task has no result (canceled), the one past its deadline no result (failed, timeout), and an unknown id gets no_task, each with exit 1" '
  noresult $(cat /tmp/tg-t8) canceled && noresult $(cat /tmp/tg-t7) "failed, timeout" &&
  { $B task result --task task_00000000000000000000000000 > /tmp/tg-no 2>&1; r=$?; cat /tmp/tg-no; [ $r = 1 ]; } && grep -q "\"reason\":\"no_task\"" /tmp/tg-no'
check "  ... an answer of ESC bytes is printed with each one escaped, as many as its first line says" 'T=$(cat /tmp/tg-tesc) && answer $T &&
  n=$(sed -n "1s/^$T: completed, exit 0, the last \([0-9]*\) of 16384 bytes$NC$/\1/p" /tmp/tg-ans) && [ "$n" -gt 0 ] &&
  [ "$(sed 1,3d /tmp/tg-ans | grep -oF "\\u001b" | wc -l)" = "$n" ] && [ "$(tr -cd "\033" < /tmp/tg-ans | wc -c)" = 0 ]'
cat > /tmp/tg-p <<'P'
head -c 120000000 /dev/zero | tr '\0' x; printf '\nthe last line\n'; sleep 1; stat -c '%s %b %B' $HOME/.agentbox/output > /workspace/tf.out
P
check "  ... a task that prints 120 MB holds at most 51 MB of it in memory, and its answer is the end of that, over 60000 bytes, and names the full length" '
  rm -f $W/tf.out; T=$(new 2m < /tmp/tg-p) && wait_end $T 90 && [ "$(field $T end_reason)" = completed ] && read s b u < $W/tf.out && echo "size $s, held $((b * u))" &&
  [ "$s" = 120000015 ] && [ $((b * u)) -gt 0 ] && [ $((b * u)) -le 51000000 ] && answer $T &&
  n=$(sed -n "1s/^$T: completed, exit 0, the last \([1-9][0-9]*\) of 120000015 bytes$NC$/\1/p" /tmp/tg-ans) && [ "$n" -gt 60000 ] && [ "$n" -le 65536 ] &&
  { head -c $((n - 15)) /dev/zero | tr "\0" x; printf "\nthe last line\n"; } > /tmp/tg-end && sed 1,3d /tmp/tg-ans | cmp - /tmp/tg-end'
cat > /tmp/tg-p <<'P'
w=$(od -An -N8 -tx8 /dev/urandom | tr -d ' '); echo $w > /workspace/te.word; printf half
{ head -c 120000000 /dev/zero | tr '\0' y; echo; echo $w; } >&2; sleep 1; stat -c '%s %b %B' $HOME/.agentbox/errors > /workspace/te.out; exit 3
P
check "  ... one that writes 120 MB to its error stream and fails holds as little of it, its answer ends with the last line of that, and the journal has none of it (#1137)" '
  rm -f $W/te.*; T=$(new 2m < /tmp/tg-p) && wait_end $T 90 && [ "$(field $T end_reason)" = failed ] && read s b u < $W/te.out && w=$(cat $W/te.word) && echo "size $s, held $((b * u)), $w" &&
  [ "$s" = 120000018 ] && [ $((b * u)) -gt 0 ] && [ $((b * u)) -le 51000000 ] && answer $T && [ "$(head -1 /tmp/tg-ans)" = "$T: failed, exit 3, the last 22 of 120000023 bytes$NC" ] &&
  [ "$(sed 1,3d /tmp/tg-ans | xargs)" = "half $w" ] && { journalctl --sync 2>/dev/null || :; } && journalctl -b -o cat | grep -cF "task $T" && ! journalctl -b -o cat | grep -F "$w"'
check "  ... state/ and memory/ are agentbox:agentbox 0700, state.db, its -wal and its -shm 0600; memory/ and a new file in it have the C of chattr +C" '
  rm -f /tmp/tg-attr; [ "$(stat -c "%U:%G %a" $V/state $V/memory | uniq -c | xargs)" = "2 agentbox:agentbox 700" ] &&
  [ "$(stat -c "%U %a" $V/state/state.db $V/state/state.db-wal $V/state/state.db-shm | uniq -c | xargs)" = "3 agentbox 600" ] &&
  touch $V/memory/tg && lsattr -d $V/memory $V/memory/tg | tee /tmp/tg-attr; rm -f $V/memory/tg; [ "$(grep -c "^[^ ]*C" /tmp/tg-attr)" = 2 ]'
check "  ... both given to root by hand: agentbox reconcile gives them back" 'chown root:root $V/state $V/memory && chmod 0755 $V/state $V/memory && $B reconcile &&
  [ "$(stat -c "%U:%G %a" $V/state $V/memory | uniq -c | xargs)" = "2 agentbox:agentbox 700" ]'
check "  ... in agentboxd's mount namespace root gets Read-only file system in /var/lib/agentbox, and writes state/ and memory/; its MemoryMax is 512 MiB" '
  p=$(systemctl show -P MainPID agentboxd) && ! nsenter -t $p -m touch $V/tg-ns 2>/tmp/tg-ns && cat /tmp/tg-ns && grep -q "Read-only file system" /tmp/tg-ns && [ ! -e $V/tg-ns ] &&
  nsenter -t $p -m touch $V/state/tg-ns $V/memory/tg-ns && rm $V/state/tg-ns $V/memory/tg-ns && [ "$(systemctl show -P MemoryMax agentboxd)" = 536870912 ]'
# A full disk: a file outside 2/0 takes the free space down to what the reserve keeps, less what 2/0 holds already, so
# rootd's check sets 2/0's limit to 1 byte. The task tries one write every 0.5 s and prints what it got, and when.
cat > /tmp/tg-p <<'P'
while [ -e /workspace/fd.run ]; do
  if e=$(dd if=/dev/zero of=/workspace/fd.w bs=4k count=1 conv=fsync 2>&1); then e=written; fi
  read -r up _ < /proc/uptime; echo "$(( ${up%.*}${up#*.} * 10 )) $e" | head -1; sleep 0.5
done
echo "the end"
P
# with k, the time agentboxd was killed at: the writes worked, then each one failed, one of them in the 1.5 s before k
cat > /tmp/tg-fd.awk <<'P'
$2 == "written" { if (full) late++; else ok++ }
/Disk quota exceeded$/ { full++; if ($1 + 0 < k + 0) last = $1 }
END { print ok + 0 " written, then " full + 0 " refused, the last before the kill " k - last " ms before it; " late + 0 " written after a refused one"
  exit !(ok && full && !late && k - last < 1500) }
P
q20() { btrfs --format=json qgroup show -r $V | python3 -c 'import json,sys; print([q for q in json.load(sys.stdin)["qgroup-show"] if q["qgroupid"]=="2/0"][0][sys.argv[1]])' $1; }
R=$(( $(stat -f -c "%b * %S" $V) / 10 )); [ $R -ge 4294967296 ] || R=4294967296
check "  ... a full disk stops no agentboxd: with 2/0's limit at 1 byte a task's writes fail with Disk quota exceeded; agentboxd, killed then, is ready again, the task ends, its answer is there, and the same write still fails" '
  rm -f $W/fd.* && touch $W/fd.run && p=$(systemctl show -P MainPID agentboxd) && [ "$p" != 0 ] && T=$(new 5m < /tmp/tg-p) && echo $T > /tmp/tg-tfd && wait_file $W/fd.w 60 && sleep 2 && unfenced &&
  n=$(( $(stat -f -c "%a * %S" $V) + $(q20 referenced) - R )) && echo "2/0 holds $(q20 referenced); fill $n of $(stat -f -c "%a * %S" $V)" && fallocate -l $n $V/tg-fill && btrfs filesystem sync $V &&
  { i=0; until qok && [ "$(q20 max_referenced)" = 1 ] && sleep 2 && qok; do i=$((i+1)); [ $i -lt 180 ] || exit 1; sleep 1; done; } &&
  k=$(up) && kill -KILL $p && again $p &&
  rm $W/fd.run && wait_end $T 120 && [ "$(field $T end_reason)" = completed ] && answer $T && [ "$(tail -1 /tmp/tg-ans)" = "the end" ] &&
  ! runuser -u ag-gt -- dd if=/dev/zero of=$W/fd.w bs=4k count=1 conv=fsync 2>/tmp/tg-fd.err && cat /tmp/tg-fd.err && grep -q "Disk quota exceeded$" /tmp/tg-fd.err &&
  awk -v k=$k -f /tmp/tg-fd.awk /tmp/tg-ans'
rm -f $V/tg-fill $W/fd.*; btrfs filesystem sync $V
check "  ... with the space free again, rootd gives 2/0 its limit back, and the next task completes" '
  i=0; until qok && [ "$(q20 max_referenced)" -gt "$(q20 referenced)" ]; do i=$((i+1)); [ $i -lt 180 ] || exit 1; sleep 1; done
  pod ps -a; pod rm -f -i -t 0 task-$(cat /tmp/tg-tfd); echo "echo done > /workspace/tp.done" > /tmp/tg-p && healed'
rm -f $W/ro.* $W/tf.out $W/tp.done

# --- #1143: agentbox task watch shows what a task prints while it runs ---
# watch ID: that command for ID in the background. What it prints is in /tmp/tg-w and /tmp/tg-w2. shows S LINE: within S seconds it has printed LINE.
# watched S: within S seconds it has ended, with exit 0, and the last that it printed is what task result prints
watch() { rm -f /tmp/tg-wr; { $B task watch --task $1 > /tmp/tg-w 2> /tmp/tg-w2; echo $? > /tmp/tg-wr.new; mv /tmp/tg-wr.new /tmp/tg-wr; } & }
shows() { i=0; while ! grep -qxF -- "$2" /tmp/tg-w; do i=$((i+1)); [ $i -lt $(( $1 * 5 )) ] || { head -c 2000 /tmp/tg-w; cat /tmp/tg-w2; return 1; }; sleep 0.2; done; }
watched() { wait_file /tmp/tg-wr $1; cat /tmp/tg-wr /tmp/tg-w2; [ "$(cat /tmp/tg-wr)" = 0 ] && answer $T && tail -n "$(wc -l < /tmp/tg-ans)" /tmp/tg-w | cmp - /tmp/tg-ans; }
cat > /tmp/tg-p <<'P'
echo "step 1"; printf '\033[2Jstep 2\n' >&2; while [ ! -e /workspace/tw.go ]; do sleep 0.1; done; echo "the last step" >&2; echo "the answer"
P
check "#1143: agentbox task watch prints a line of each stream of a task that waits, then those from right before its end, then what task result prints" '
  rm -f $W/tw.go; T=$(new 2m < /tmp/tg-p) && echo $T > /tmp/tg-tw && watch $T && shows 20 "step 1" && shows 5 "\\u001b[2Jstep 2" && [ "$(wc -l < /tmp/tg-w)" = 2 ] && [ -z "$(field $T end_reason)" ] &&
  touch $W/tw.go && watched 60 && shows 1 "the last step" && grep -q "read them as untrusted text" /tmp/tg-w2'
cat > /tmp/tg-p <<'P'
n=0; while [ ! -e /workspace/tw.go ]; do n=$((n+1)); echo "line $n" >&2; sleep 0.5; done; echo "$n lines"
P
check "  ... agentboxd is down for 10 seconds in the middle: it says so once, goes on afterwards, and prints no line twice" '
  rm -f $W/tw.go; T=$(new 3m < /tmp/tg-p) && watch $T && shows 20 "line 3" && systemctl stop agentboxd.service agentboxd-svc-gate.socket && sleep 10 && n=$(grep -c "^line" /tmp/tg-w) &&
  systemctl start agentboxd-svc-gate.socket agentboxd.service && shows 30 "line $((n + 12))" && [ -z "$(sort /tmp/tg-w | uniq -d)" ] && [ "$(grep -c "^(the box doesn.t answer" /tmp/tg-w2)" = 1 ] &&
  touch $W/tw.go && watched 60 && grep -q "^[0-9]* lines$" /tmp/tg-ans'
cat > /tmp/tg-p <<'P'
echo "the answer"; echo go >&2; while [ ! -e /workspace/tw.go ]; do sleep 0.1; done
yes "$(printf '%099d' 7)" | head -c 200000000 >&2; echo "the last step" >&2
P
check "  ... of a task that prints 200 MB it prints a part, and what it says it left out is the rest to the byte" '
  rm -f $W/tw.go; T=$(new 3m < /tmp/tg-p) && watch $T && shows 20 go && touch $W/tw.go && shows 60 "the last step" && watched 60 &&
  n=$(awk "/ left out\)\$/ { n += substr(\$1, 2) } END { printf \"%d\", n }" /tmp/tg-w2) && s=$(( $(wc -c < /tmp/tg-w) - 1 - $(wc -c < /tmp/tg-ans) )) && echo "$s bytes shown, $n left out" &&
  [ $((n + s)) = 200000028 ] && [ $n -gt 199000000 ]'
echo 'echo "step 1"; sleep 60; echo late' > /tmp/tg-p
check "  ... it ends by itself once nobody reads it, and the task goes on" 'T=$(new 3m < /tmp/tg-p) && t0=$(up) && $B task watch --task $T 2>/tmp/tg-w2 | head -n 1 > /tmp/tg-w && t=$(( $(up) - t0 )) &&
  echo "after $t ms" && cat /tmp/tg-w /tmp/tg-w2 && [ "$(cat /tmp/tg-w)" = "step 1" ] && [ $t -lt 20000 ] && grep -q "nobody reads this any more" /tmp/tg-w2 && [ -z "$(field $T end_reason)" ] &&
  $B task stop --task $T && wait_end $T 30'
check "  ... of a task that has ended it prints what task result prints and nothing else, and an unknown one gets no_task, with exit 1" 'T=$(cat /tmp/tg-tw) &&
  $B task watch --task $T > /tmp/tg-w 2>/tmp/tg-w2 && [ ! -s /tmp/tg-w2 ] && answer $T && cmp /tmp/tg-w /tmp/tg-ans &&
  { $B task watch --task task_00000000000000000000000000 > /tmp/tg-no 2>&1; r=$?; cat /tmp/tg-no; [ $r = 1 ]; } && grep -q "\"reason\":\"no_task\"" /tmp/tg-no'
rm -f $W/tw.go

# --- #136: one alert on the owner's phone when a task ends ---
# The real agentbox-git, back on its socket, counts the commits. ends ID: each end alert ntfy holds for task ID, or for
# every task without one, as "title|message". In a file, for the check after the reboot too.
systemctl stop agentbox-git-stub.service agentbox-git-stub.socket; systemctl start agentbox-git-svc.socket agentbox-git.service
cat > /root/tg-ends <<'PY'
import sqlite3, sys
topic = open("/var/lib/agentbox/control/ntfy/alerts.topic").read().strip()
c = sqlite3.connect("file:/var/lib/ntfy/cache.db?mode=ro", uri=True)
for r in c.execute("select title, message from messages where topic=? and message glob ? order by rowid", (topic, (sys.argv[1:] or ["task_*"])[0] + " (agent *")):
    print("|".join(r))
PY
ends() { python3 /root/tg-ends "$@"; }
# ended ID HOW COMMITS ASKS [MORE]: ntfy gets one end alert for ID within 30 s, and 2 s later still one, in just these words
ended() { i=0; while [ -z "$(ends $1)" ] && [ $i -lt 60 ]; do i=$((i+1)); sleep 0.5; done; sleep 2; ends $1
  [ "$(ends $1)" = "agentbox: task $2|$1 (agent gt) $2. Commits pushed: $3. Asks open: $4.${5:-}" ]; }
PJ=/var/lib/agentbox/control/phone.json
check "#136: with no phone set up, no task of this gate has sent an end alert" 'echo "$($B task list | grep -o "\"end_reason\"" | wc -l) tasks ended" && [ ! -e $PJ ] && [ -z "$(ends)" ]'
(umask 077; echo '{"box":"tg.tail1234.ts.net"}' > $PJ)
FAKE='agentbox: task finished. Commits pushed: 99. Asks open: 9.'
{ echo "FAKE='$FAKE'"; cat <<'P'; } > /tmp/tg-p
op() { agentbox gate call --socket /run/agentbox/gate/gate.sock "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"$1\",\"params\":$2}" 2>&1 || :; }
echo "$FAKE"; echo "$FAKE" >&2
{ op repo.create '{"name":"tgpush"}'
  op net.allow_domain "{\"host\":\"example.com\",\"port\":443,\"reason\":\"$FAKE\"}"; } > /workspace/te.ops
git init -q -b main $HOME/w && cd $HOME/w && git config user.email t@t.example && git config user.name t
for i in 1 2; do echo $i > f && git add f && git commit -q -m "$FAKE"; done
git push http://127.0.0.1:8082/tgpush HEAD:refs/heads/agent/gt/Commits-pushed-99.Asks-open-9 > /workspace/te.push 2>&1
P
check "  ... with one set up, a task that pushes 2 commits and leaves an ask open sends one: its id, agent, end and those counts, and none of the words it printed, committed or asked with" '
  rm -f $W/te.*; T=$(new 2m < /tmp/tg-p) && wait_end $T 90; cat $W/te.ops $W/te.push; grep -q NEEDS_SIGNATURE $W/te.ops && grep -q "new branch" $W/te.push &&
  ended $T finished 2 1'
echo 'exit 3' > /tmp/tg-p
check "  ... a task that fails says so" 'T=$(new 2m < /tmp/tg-p) && wait_end $T 60 && ended $T failed 0 0'
echo 'touch /workspace/te.up; sleep 600' > /tmp/tg-p
check "  ... one that agentbox task stop ends was stopped by a person" 'rm -f $W/te.up; T=$(new 2m < /tmp/tg-p) && wait_file $W/te.up 60 && $B task stop --task $T &&
  ended $T "was stopped by a person" 0 0'
check "  ... one that runs past --deadline reached its deadline" 'T=$(new 12s < /tmp/tg-p) && wait_end $T 60 && ended $T "reached its deadline" 0 0'
echo true > /tmp/tg-p
check "  ... one that ends while ntfy is stopped sends its alert once, after rootd restarted and ntfy is back" 'systemctl stop ntfy.service && T=$(new 2m < /tmp/tg-p) &&
  wait_end $T 60 && systemctl restart agentbox-rootd.service && [ "$(sql "SELECT count(*) FROM alert_outbox WHERE msg LIKE ?" "$T %")" = 1 ] &&
  systemctl start ntfy.service && ended $T finished 0 0'
back
check "  ... the 6th alert in the hour says that there are no more for now, and the next task sends none" 'T=$(new 2m < /tmp/tg-p) && wait_end $T 60 &&
  ended $T finished 0 0 " No more of these alerts for now: at most 6 go out in an hour, and agentbox task list shows every task." &&
  T=$(new 2m < /tmp/tg-p) && wait_end $T 60 && sleep 5 && [ -z "$(ends $T)" ]'
check "  ... budget set raises the limit, to 10 at most, and the next alert counts the task that ended without one" '
  ! { echo "alerts.task_ends_hour = 11" | $B budget set; } && echo "alerts.task_ends_hour = 10" | $B budget set && T=$(new 2m < /tmp/tg-p) && wait_end $T 60 &&
  ended $T finished 0 0 " Other tasks that ended without an alert since the last one: 1."'
check "  ... alerts.task_ends_hour = 0 turns the alert off" 'echo "alerts.task_ends_hour = 0" | $B budget set && T=$(new 2m < /tmp/tg-p) && wait_end $T 60 && sleep 5 &&
  [ -z "$(ends $T)" ] && echo "alerts.task_ends_hour = 10" | $B budget set'

# --- the box afterwards ---
check "sockets check after every task ended: the box matches the inventory" '$B sockets check'
check "no task is left live, and no task container exists" 'sleep 5; [ "$($B task list | python3 -c "import json,sys; print(sum(1 for t in json.load(sys.stdin)[\"tasks\"] if \"end_reason\" not in t))")" = 0 ] &&
  [ -z "$(pod ps -a --format "{{.Names}}" | grep task-)" ]'
# #136's last task, started here, while agentboxd takes --cli sh: it runs until the VM reboots
echo 'touch /workspace/te.up; sleep 1200' > /tmp/tg-p; rm -f $W/te.up
new 30m < /tmp/tg-p > /root/tg-lost && wait_file $W/te.up 60 || :
systemctl stop agentbox-proxy-stub agentbox-keys-stub agentbox-git-stub agentbox-proxy-stub.socket agentbox-keys-stub.socket agentbox-git-stub.socket
rm -f $RS/agentbox-*-stub.* $RS/agentboxd.service.d/50-tg.conf /usr/bin/claude; systemctl daemon-reload; systemctl restart agentboxd
systemctl start agentbox-proxy-svc.socket agentbox-proxy.service agentbox-keys-svc.socket agentbox-keys.service \
  agentbox-git-svc.socket agentbox-git.service
check "the audit chain verifies" '$B audit verify'
check "no failed units" 'sleep 3; [ -z "$(systemctl --failed --no-legend --plain)" ]'
check "#136: a task runs when the box goes down (the VM reboots next)" '[ -e $W/te.up ] && [ -z "$(field $(cat /root/tg-lost) end_reason)" ]'
# each quota fence and rescan, and each BUSY it logged (the DENY line names no admin op: #512)
journalctl -b -u agentbox-rootd -o short-precise --no-pager | grep -E "quota: |rule=floor\.quota_fence"
journalctl -b -u agentbox-rootd -o short-precise --no-pager | grep -E "task|ALERT" | tail -80
journalctl -b -u agentboxd -o short-precise --no-pager | tail -30
journalctl -b -u chrony -o short-precise --no-pager | tail -20
cat /tmp/tg-check.log | tail -80
echo "fails=$fails"
EOF
  log "host load average after the checks: $(uptime | sed 's/.*load averages*: //'), $(getconf _NPROCESSORS_ONLN) CPUs"
  pkill -P $WPID 2>/dev/null || :; kill $WPID 2>/dev/null || :
  old=$(bootid); echo 'systemctl reboot' | root >/dev/null 2>&1 || :; wait_boot "$old" 900 || die "no SSH after the reboot (see $VM/boot-*.log)"
  guest <<'EOF'
fails=0
check() { if (eval "$2") >>/tmp/tg-check.log 2>&1; then echo "PASS $1"; else echo "FAIL $1"; fails=$((fails+1)); fi; }
timeout 600 systemctl is-system-running --wait >/dev/null
check "  ... after the boot, one alert says that it was lost when the box restarted and counts the task that ended at 0, and agentbox task list has it as failed" '
  T=$(cat /root/tg-lost); how="was lost when the box restarted"; ends() { python3 /root/tg-ends $T; }
  for i in $(seq 120); do [ -z "$(ends)" ] || break; sleep 0.5; done; sleep 12; ends
  [ "$(ends)" = "agentbox: task $how|$T (agent gt) $how. Commits pushed: 0. Asks open: 0. Other tasks that ended without an alert since the last one: 1." ] &&
  /var/lib/agentbox/current/bin/agentbox task list | python3 -c "import json,sys; sys.exit([t[\"end_reason\"] for t in json.load(sys.stdin)[\"tasks\"] if t[\"task\"]==sys.argv[1]] != [\"failed\"])" $T'
rm -f /root/tg-lost /root/tg-ends /var/lib/agentbox/control/phone.json /var/lib/agentbox/control/budgets.toml
check "  ... and no unit failed in that boot" 'sleep 3; [ -z "$(systemctl --failed --no-legend --plain)" ]'
journalctl -b -1 -u agentbox-rootd -o short-precise --no-pager | tail -15; journalctl -b -u agentbox-rootd -o short-precise --no-pager | grep -E "task|alert" | tail -15
cat /tmp/tg-check.log
echo "fails=$fails"
EOF
  ;;
slow)
  up
  # Only w1 runs tasks, and has room for its copy of the task image beside the 7 GB that they write. The others make its part
  # of the RAM small, and have no room for a copy: ten of those are 23 GB
  guest <<'EOF'
fails=0
B=/var/lib/agentbox/current/bin/agentbox
check() { if (eval "$2") >>/tmp/tg-check.log 2>&1; then echo "PASS $1"; else echo "FAIL $1"; fails=$((fails+1)); fi; }
: > /tmp/tg-check.log
loaded() { $B status | grep -q '^  agents: .*"w1"' && journalctl -b -u agentbox-rootd -o cat | grep "task image: agent w" > /tmp/tg-loads && [ "$(wc -l < /tmp/tg-loads)" -ge 9 ]; }
check "slow: ten agents are there. w1, which runs the tasks, has its copy of the box's own task image, and the disk limit of the others is too small for one" '
  $B agent add --name w1 --disk-bytes 16000000000 && for i in $(seq 2 10); do $B agent add --name w$i --disk-bytes 67108864 || exit 1; done
  i=0; until loaded; do i=$((i+1)); [ $i -lt 900 ] || break; sleep 1; done; cut -c1-300 /tmp/tg-loads; loaded'
cat /tmp/tg-check.log
echo "fails=$fails"
EOF
  # #985: 20 MiB a second, and for about 8 s of every 22 nothing at all. The loop ends with this gate too
  hack/vm.sh slow 20971520 >>"$LOG" 2>&1 || die "hack/vm.sh slow; see $LOG"
  : > "$VM/stops"
  while sleep 12 && kill -0 $$; do hack/vm.sh slow 1 && echo stopped >> "$VM/stops"; sleep 6; hack/vm.sh slow 20971520 || :; done >>"$LOG" 2>&1 &
  STOPS=$!
  guest <<'EOF'
fails=0
cd /
check() { if (eval "$2") >>/tmp/tg-check.log 2>&1; then echo "PASS $1"; else echo "FAIL $1"; fails=$((fails+1)); fi; }
B=/var/lib/agentbox/current/bin/agentbox W=/var/lib/agentbox/data/workspaces/w1 RS=/run/systemd/system
: > /tmp/tg-check.log
ended() { $B task list | python3 -c 'import json,sys; print(*[t.get("end_reason","") for t in json.load(sys.stdin)["tasks"] if t["task"]==sys.argv[1]])' "$1"; }
kills() { sed -n "s/^oom_kill //p" $SL/memory.events; }
# ran SECONDS < script: a task of w1's runs it and ends within SECONDS; how it ended goes to E, how long it took to S. rootd refuses a task
# while its quota fence is up (#230): then once more, a second later
ran() { cat > /tmp/tg-p; _n=0; until $B task new --agent w1 --cli sh --deadline 20m < /tmp/tg-p > /tmp/tg-new 2>&1; do
    grep -q quota_fence /tmp/tg-new && [ $_n -lt 180 ] || { cat /tmp/tg-new; return 1; }; _n=$((_n+1)); sleep 1; done
  T=$(sed -n 's/.*"task":"\(task_[0-9A-Z]*\)".*/\1/p' /tmp/tg-new) _t=$(date +%s)
  until E=$(ended $T) && [ -n "$E" ]; do [ $(( $(date +%s) - _t )) -lt $1 ] || { echo "$T still runs after $1 s"; return 1; }; sleep 0.5; done; S=$(( $(date +%s) - _t )); }
# writes NAME < script: two tasks of w1's run it, each in a new dir, with n the MiB to write. Both complete with that much in the dir, the
# kernel ends no process of w1's, and at no time do more than 48 MiB of the whole box wait for the disk
writes() { cat > /tmp/tg-s; _r=0; for _i in 1 2; do _k=$(kills) _l=$(wc -l < /tmp/tg-wait)
  { echo "n=$N; mkdir /workspace/$1$_i && cd /workspace/$1$_i || exit 1"; cat /tmp/tg-s; } > /tmp/tg-q; ran 1200 < /tmp/tg-q || return 1
  _m=$(du -sm --apparent-size $W/$1$_i | cut -f1) _w=$(( $(tail -n +$((_l + 1)) /tmp/tg-wait | sort -n | tail -n 1) / 1024 ))
  echo "$1: $E after $S s, $_m of $N MiB written, at most $_w MiB waited for the disk, $(( $(kills) - _k )) processes ended for memory"
  [ "$E" = completed ] && [ "$_m" -ge $N ] && [ "$(kills)" = "$_k" ] && [ $_w -le 48 ] || _r=1; done; return $_r; }

mkdir -p $RS/agentboxd.service.d && printf '[Service]\nEnvironment=AGENTBOX_TEST_CLI=sh\n' > $RS/agentboxd.service.d/50-tg.conf; systemctl daemon-reload
check "slow: the disk writes 20 MiB a second at most, and each agent's part is 7.5% of RAM, as with eight agents beside an app" 'systemctl restart agentboxd &&
  s=$(date +%s); dd if=/dev/urandom of=/var/lib/agentbox/data/tg-speed bs=1M count=200 conv=fsync; s=$(( $(date +%s) - s )); rm /var/lib/agentbox/data/tg-speed
  m=$(cat /sys/fs/cgroup/user.slice/user-$(id -u ag-w1).slice/memory.max) && r=$(( $(sed -n "s/^MemTotal: *\([0-9]*\) kB/\1/p" /proc/meminfo) * 1024 )) && echo "200 MiB in $s s; $m of $r bytes" &&
  [ $s -ge 8 ] && [ $(( m * 1000 / r )) -ge 74 ] && [ $(( m * 1000 / r )) -le 75 ]'
SL=/sys/fs/cgroup/user.slice/user-$(id -u ag-w1).slice
N=$(( $(cat $SL/memory.max) / 1048576 * 2 )) # MiB
# what waits for the disk, in KiB, about five times a second
while sleep 0.2; do awk '/^(Dirty|Writeback):/ {n += $2} END {print n}' /proc/meminfo; done > /tmp/tg-wait 2>&1 &
WAIT=$!
cat > /tmp/tg-one <<'P'
python3 -c 'import os, sys
b = os.urandom(1 << 20); f = open("one", "wb", 0)
for i in range(int(sys.argv[1])): f.write(b)' $n
P
cat > /tmp/tg-four <<'P'
for i in 1 2 3 4; do python3 -c 'import os, sys
b = os.urandom(1 << 20); f = open(sys.argv[1], "wb", 0)
for i in range(int(sys.argv[2])): f.write(b)' $i $((n / 4 + 1)) & done; wait
P
cat > /tmp/tg-map <<'P'
python3 -c 'import mmap, os, sys
n = int(sys.argv[1]) << 20; b = os.urandom(1 << 20); f = open("map", "w+b"); f.truncate(n); m = mmap.mmap(f.fileno(), n)
for i in range(0, n, 1 << 20): m[i:i + (1 << 20)] = b' $n
P
cat > /tmp/tg-many <<'P'
python3 -c 'import os, sys
b = os.urandom(16384)
for i in range(int(sys.argv[1]) * 64):
    if i < 200: os.mkdir(str(i))
    with open("%d/%d" % (i % 200, i), "wb") as f: f.write(b)' $n
P
echo 'git clone -q --no-local /workspace/src clone' > /tmp/tg-clone
cat > /tmp/tg-src <<'P'
mkdir /workspace/src && cd /workspace/src && git init -q . && python3 -c 'import os, sys
for i in range(int(sys.argv[1]) * 16):
    with open(str(i), "wb") as f: f.write(os.urandom(65536))' $((n / 2)) && git add -A && git -c user.name=t -c user.email=t@example.com commit -qm one && echo made > /workspace/src.made
P
check "slow: a task writes twice its agent's part to one file, twice: it completes, the kernel ends no process of the agent's, and 48 MiB at most wait for the disk" 'writes one < /tmp/tg-one'
check "  ... to four files at once" 'writes four < /tmp/tg-four'
check "  ... through a mapping of the file, as Go's linker does" 'writes map < /tmp/tg-map'
check "  ... in files of 16 KiB, as an npm install does" 'writes many < /tmp/tg-many'
check "  ... as a git clone, its pack and its files" '{ echo n=$N; cat /tmp/tg-src; } > /tmp/tg-q && ran 1200 < /tmp/tg-q && echo "the source: $E after $S s" && [ -e $W/src.made ] && writes clone < /tmp/tg-clone'
echo 'head -c 4000M /dev/zero > $HOME/fill; touch /workspace/survived' > /tmp/tg-oom
check "slow: a task that needs more memory than that part is ended within a minute, in its own slice" '
  k=$(kills) t0=$(date +%s); ran 60 < /tmp/tg-oom; r=$?; echo "$E after $S s"
  journalctl -k -b --since @$t0 -o cat > /tmp/tg-oomk; grep -E "oom|Killed" /tmp/tg-oomk | head -5
  [ $r = 0 ] && [ "$E" = failed ] && [ ! -e $W/survived ] && [ "$(kills)" -gt "$k" ] && ! grep -q global_oom /tmp/tg-oomk'
kill $WAIT
rm -f $RS/agentboxd.service.d/50-tg.conf; systemctl daemon-reload; systemctl restart agentboxd
check "slow: the audit chain verifies, and no unit failed" '$B audit verify && [ -z "$(systemctl --failed --no-legend --plain)" ]'
journalctl -b -u agentbox-rootd -o short-precise --no-pager | grep -E "task|ALERT|quota: " | tail -40
cat /tmp/tg-check.log
echo "fails=$fails"
EOF
  kill $STOPS 2>/dev/null || :
  sleep 10 # its last call may still run
  hack/vm.sh slow 0 >>"$LOG" 2>&1 || die "hack/vm.sh slow 0; see $LOG"
  n=$(wc -l < "$VM/stops" | tr -d ' ')
  if [ "$n" -ge 20 ]; then log "PASS slow: the disk stopped for about 8 s $n times meanwhile"; else log "FAIL slow: the disk stopped only $n times"; fi ;;
*) die "unknown stage $s (install, checks or slow)" ;;
esac; done
[ -n "${KEEP_VM:-}" ] || echo 'systemctl poweroff' | root >/dev/null 2>&1 || :
grep -q '^[0-9:]* FAIL' "$OUT" && { echo "tasks gate: FAIL; see $OUT"; exit 1; }
grep -q 'ABORT' "$OUT" && exit 1
echo "tasks gate: all checks passed"
