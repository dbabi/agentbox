#!/bin/sh
# Agent accounts gate (PLAN.md row 5-6, ARCHITECTURE.md §4.1, Appendix C) on the local QEMU VM, UEFI, none mode.
#   hack/accounts-gate.sh [install|checks|fence|apps ...]   default: install checks fence, in order
# install  hack/gate.sh none: the unattended install and the release pipeline, so rootd, agentbox-accounts.service and
#          the regenerated gen/ reach the box by the real path (make release, install.sh).
# checks   `agentbox agent add` over rootd-admin.sock makes ag-<name> with uid/gid 70000+N, nologin and a root-owned
#          empty home; its 65536-wide sub-id block at 0x70000000+N*65536 in /etc/subuid and /etc/subgid; root-owned
#          XDG dirs with storage.conf; the user@ drop-in (Requires= and After= firewall, reconcile, rootd; the XDG env;
#          ExecStartPre=+fwcheck), the slice drop-in, linger and a running user manager. podman's signature config in
#          /etc/containers and the agent's HOME and XDG_CONFIG_HOME containers dirs sets no signedBy key, key path, key
#          data or lookaside, and its check (hack/accounts-gate/sigpolicy) fails on a signedBy policy (#139). The slice
#          holds an equal part of 75% of RAM for each active agent (MemoryMax=, no swap, no MemoryHigh=), in the unit
#          and its cgroup; the next agent's add shrinks a running slice's part at once, its removal gives it back, and
#          the parts never sum past 75% (#218). crontab refuses the agent's user, and every user but root, since a job
#          would run in cron.service, outside that slice (#917). os health alerts once while PSI's full avg60 says 10%
#          (a PSI file bound
#          in its own mount namespace), and the real one, under 5%, ends the condition (#218). Workspace, storage and
#          session-home subvolumes owned by the agent in qgroup 1/N under 2/0 with the requested limit. An agent at its quota gets
#          EDQUOT, also in its storage, while system state keeps writing and 2/0's limit still leaves the reserve. With the
#          agent over its quota, reconcile and agentbox-accounts.service still set its workspace back to 0700 (#741), and
#          with 2/0 full an agent with a list and a repo can still be removed and another added. With drop_subtree_threshold 1
#          a snapshot delete makes qgroups inconsistent: rootd freezes the agent's user manager, refuses file.write
#          through the task gate and task new with BUSY and alerts; after its rescan the flag is 0, the user manager
#          thaws and 1/N gives EDQUOT again (#79). The fence freezes the running agentbox-proxy and agentbox-git too, and
#          thaws them with the same main PIDs and no failed unit (#436). With a fence up, rootd is killed, and in the next
#          one rootd and then the firewall restart: systemctl gets an answer all the time, nothing of the agent writes,
#          and after each thaw every user manager and both services run, with no failed unit (#898). A unit with the
#          properties of the task image's build (#757) freezes too, a second one doesn't start, and the first goes on
#          after the thaws. Removing the newest
#          agent deletes its user, sub-ids and drop-ins and archives its subvolumes, its list and go.private patterns,
#          and agentbox-git moves its repos to git/.retired (#363); with the proxy running, btrfs finishes deleting its
#          Go module cache, since the purge closed its store (#412); adding another never reuses its uid or sub-id range,
#          and re-adding its name gets a new N, deleting a list the old one left. A nested subvolume refuses agent.remove with
#          NESTED_SUBVOLUME and taints workspace:<name>#<N>; re-adding that name gets a clean workspace subject while the
#          old one stays tainted. An agent add that a rootd restart catches in its agentbox-accounts.service start
#          (held 20 s) finishes, with an executed RESULT, and a request during that drain is refused "stopping" at once
#          (#273). After 8 rootd restarts in a row, an agent's user manager, which has no start limit, is active again,
#          and none is failed (#409). An agent removed while its user manager runs ExecStartPre (held 30 s) leaves no
#          failed user@ unit (#276). #209: a removal archives the workspace's undo leftover too, and a half-made agent's
#          root-owned stores, in its 1/N or in none, so a new agent of the name gets new ones; a later accounts run
#          leaves the new agent's linger file alone. With quotas turned off rootd fences and alerts once; reconcile
#          turns them back on and puts the stores, snapshots and undo leftovers back in 1/N with the limit the add asked
#          for, and the archives straight under 2/0; it keeps the Go module cache of an agent that took a removed
#          agent's name (#487); a subvolume in data/ that 2/0 doesn't count stops reconcile. A foreign /etc/subuid
#          entry inside the agentbox span stops reconcile. After a reboot reconcile rebuilds the same accounts,
#          brings back a deleted /etc/cron.allow and takes away a crontab the agent's user had (#917), and nothing failed.
# fence    #79, for shared memory and the clear (#965): with the fence up, each signature for a release, a purge and a clear that wait is
#          refused BUSY with the reason quota_fence, the row still waits, and the audit log has no INTENT of it. A new release, reject,
#          purge and review get the same reason. A loop in the slice of an agent writes a fact every two seconds before the fence and
#          after it, and none in 10 s of it. Then the same three signatures run. The VM's key makes them, and the tasks have no launch.
# apps     #746, m7-app-accounts: rootd's AGENTBOX_TEST_APPS hook makes three apps of two agents, as a first deploy's
#          Alloc does: rows in state stopped beside ids rows <owner>/<app>, then app-<M> with uid/gid 71000+M, nologin
#          and a root-owned empty home, its 65536-wide sub-id block at 0x74000000+M*65536, root-owned XDG dirs with
#          storage.conf, the user@ drop-in (an agent's, plus Wants= and After= the proxy), linger and a running user
#          manager, /srv/app-<M> and data/images/app-<M> as subvolumes in the owner's 1/N. No app name is in /etc/passwd,
#          /etc/group or the sub-id files. crontab refuses an app's user (#917). While an app is live the agents share
#          60% of RAM and the apps 15%. An app at
#          its owner's quota gets EDQUOT, and so do the owner's other stores; another owner's app writes on. The quota
#          fence freezes the apps' user managers. After a rootd restart in the fence none of them runs, nor those of an
#          agent and its app made meanwhile, and the thaw starts them all (#898). With fwcheck broken an app's user
#          manager can't start. After a reboot the accounts, sub-ids, rows and stores are the same. agent remove retires
#          the agent's apps: their accounts go, their stores move to /srv/.archive/app-<M> and
#          data/archive/app-<M>/images, still in the owner's 1/N, and another agent's app stays; with no app live the
#          agents share 75% again.
# PASS/FAIL lines go to .vm/accounts-gate.txt, command output to .vm/accounts-gate.log; exit 1 on any FAIL.
# AGENTBOX_VM_ID and AGENTBOX_ISO_DIR pass through to vm.sh and gate.sh. Test VMs only (password "x").
set -eu
ROOT=$(cd "$(dirname "$0")/.." && pwd)
cd "$ROOT"
VM="$ROOT/.vm"
[ $# -gt 0 ] || set -- install checks fence
OUT="$VM/accounts-gate.txt" LOG="$VM/accounts-gate.log"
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
settle() { echo '[ "$(timeout 600 systemctl is-system-running --wait)" = running ] || systemctl --failed --no-pager' | root >>"$LOG" 2>&1 || :; }
up() { running || { hack/vm.sh boot >>"$LOG" 2>&1 & }; wait_boot none 900 || die "no SSH (see $VM/boot-*.log)"; settle; }
reboot_vm() { old=$(bootid); echo 'systemctl reboot' | root >/dev/null 2>&1 || :; wait_boot "$old" 900 || die "no SSH after reboot"; settle; }
guest() {
  root >"$VM/guest.out" 2>>"$LOG" || :
  while IFS= read -r l; do case $l in PASS*|FAIL*) log "$l" ;; *) printf '%s\n' "$l" >>"$LOG" ;; esac; done <"$VM/guest.out"
  grep -q '^fails=' "$VM/guest.out" || log "FAIL the check block on the VM did not finish (see $LOG)"
}
# The guest-side helpers. ag runs the admin CLI and keeps its reply in /run/ag.json; f FIELD reads the reply's agent;
# qg ID FIELD reads one qgroup field; st/sg print a user's /etc/subuid and /etc/subgid lines; active UNIT waits up to
# 60 s for UNIT to run; nousers: no agent's or app's user manager runs, and PID 1 says so; nocron USER: crontab refuses
# USER a job, and it has no crontab.
PRELUDE='fails=0
check() { if (eval "$2") >>/tmp/gate-check.log 2>&1; then echo "PASS $1"; else echo "FAIL $1"; fails=$((fails+1)); fi; }
M=/var/lib/agentbox D=$M/data A=$M/current/bin/agentbox
ag() { $A agent "$@" > /run/ag.json; r=$?; cat /run/ag.json; return $r; }
f() { python3 -c "import json,sys; print(json.load(open(\"/run/ag.json\"))[\"agent\"][sys.argv[1]])" "$1"; }
qg() { btrfs --format=json qgroup show -p -r -e $M | python3 -c "import json,sys; r=[q for q in json.load(sys.stdin)[\"qgroup-show\"] if q[\"qgroupid\"]==sys.argv[1]]; v=r[0][sys.argv[2]] if r else \"absent\"; print(\",\".join(v) if isinstance(v,list) else v)" "$1" "$2"; }
qid() { echo "0/$(btrfs inspect-internal rootid "$1")"; }
st() { grep "^$1:" /etc/subuid; }
sg() { grep "^$1:" /etc/subgid; }
taint() { python3 -c "import sqlite3,sys; c=sqlite3.connect(\"file:$M/audit/taint.db?mode=ro\", uri=True); r=c.execute(\"select tainted from taint where subject=?\", (sys.argv[1],)).fetchone(); print(r[0] if r else \"\")" "$1"; }
users() { getent passwd | awk -F: "\$3 >= 70000 && \$3 < 71000 {print \$1, \$3}" | sort; }
# mem UID: user-UID.slice has what each of the n active agents gets (#218): MemoryMax an equal part of 75% of RAM, as
# systemd scales a percentage (whole pages, rounded down), no swap and no MemoryHigh; so does its cgroup, once it runs
mem() { n=$(users | wc -l) P=$(getconf _PHYS_PAGES) S=$(getconf PAGESIZE); m=$((P * (7500 / n) / 10000 * S)) c=/sys/fs/cgroup/user.slice/user-$1.slice
  echo "$n active agents: want MemoryMax $m"; systemctl show -p MemoryMax -p MemorySwapMax -p MemoryHigh user-$1.slice
  [ "$(systemctl show -P MemoryMax user-$1.slice)" = $m ] && [ "$(systemctl show -P MemorySwapMax user-$1.slice)" = 0 ] &&
  [ "$(systemctl show -P MemoryHigh user-$1.slice)" = infinity ] && { [ ! -e $c ] || [ "$(cat $c/memory.max $c/memory.swap.max $c/memory.high | tr "\n" " ")" = "$m 0 max " ]; }; }
active() { for i in $(seq 60); do systemctl is-active -q "$1" && return 0; sleep 1; done; return 1; }
nousers() { l=$(systemctl list-units --plain --no-legend --state=active,activating "user@7*.service") && echo "$l" && [ -z "$l" ]; }
nocron() { e=$(echo "* * * * * true" | runuser -u "$1" -- crontab - 2>&1) && return 1; echo "$e"; echo "$e" | grep -q "not allowed to use this program" && [ ! -e "/var/spool/cron/crontabs/$1" ]; }
failed() { systemctl --failed --no-legend --plain | while read -r u _; do echo "failed unit $u:"; journalctl -b -u "$u" -o short-precise --no-pager | tail -n 40; done; }
S=$(( $(stat -f -c %b $M) * $(stat -f -c %S $M) )); R=$((S / 10)); [ $R -ge 4294967296 ] || R=4294967296
# leaves: the 2/0 limit leaves the reserve R free: at most its bound (free space + what 2/0 references - R), and
# within 256 MiB of it (quota.Refresh sets it 64 MiB below and lets it drift 128 MiB more)
leaves() { l=$(qg 2/0 max_referenced) b=$(( $(stat -f -c %a $M) * $(stat -f -c %S $M) + $(qg 2/0 referenced) - R )); echo "2/0 limit $l, bound $b"
  [ "$l" -le $b ] && [ "$l" -ge $((b - (256 << 20))) ]; }
'
# The apps stage's helpers (#746). sq SQL ARGS... prints rootd.db's rows, read-only, one a line, its columns joined by
# |. part UID PARTS N: user-UID.slice holds an equal part of PARTS per 10000 of RAM for each of N, as systemd scales a
# percentage, with no swap and no MemoryHigh, in the unit and in its cgroup once it runs. appusers lists the app
# accounts. The stage sends them with printf: sh's echo would turn the \n in sq's Python into a line break.
APPS='sq() { python3 -c "import sqlite3,sys; c=sqlite3.connect(\"file:\"+sys.argv[1]+\"?mode=ro\", uri=True); print(\"\n\".join(\"|\".join(str(v) for v in r) for r in c.execute(sys.argv[2], sys.argv[3:])))" $M/rootd.db "$@"; }
part() { _m=$(( $(getconf _PHYS_PAGES) * ($2 / $3) / 10000 * $(getconf PAGESIZE) )) _c=/sys/fs/cgroup/user.slice/user-$1.slice
  echo "user-$1.slice: want MemoryMax $_m ($2 per 10000 / $3)"; systemctl show -p MemoryMax -p MemorySwapMax -p MemoryHigh user-$1.slice
  [ "$(systemctl show -P MemoryMax user-$1.slice)" = $_m ] && [ "$(systemctl show -P MemorySwapMax user-$1.slice)" = 0 ] &&
  [ "$(systemctl show -P MemoryHigh user-$1.slice)" = infinity ] && { [ ! -e $_c ] || [ "$(cat $_c/memory.max $_c/memory.swap.max $_c/memory.high | tr "\n" " ")" = "$_m 0 max " ]; }; }
appusers() { getent passwd | awk -F: "\$3 >= 71000 && \$3 < 72000 {print \$1, \$3, \$4, \$5, \$6, \$7}" | sort; }
'

for s; do case $s in
install)
  hack/gate.sh none >>"$LOG" 2>&1 || die "hack/gate.sh none failed; see $VM/gate-none.txt"
  log "PASS install: hack/gate.sh none (install, release pipeline, firstboot, no failed units)" ;;
checks)
  up
  GOOS=linux GOARCH="$(cat "$VM/arch" 2>/dev/null || echo arm64)" CGO_ENABLED=0 go build -o "$VM/sigpolicy" ./hack/accounts-gate/sigpolicy ||
    die "build hack/accounts-gate/sigpolicy"
  { echo x; cat "$VM/sigpolicy"; } | hack/vm.sh ssh 'sudo -S -p "" sh -c "mkdir -p /run/ag-gate && cat > /run/ag-gate/sigpolicy && chmod 0755 /run/ag-gate/sigpolicy"' ||
    die "copy sigpolicy to the VM"
  rm -f "$VM/sigpolicy"
  { printf '%s\n' "$PRELUDE"; cat <<'EOF'; } | guest
# names unique per run, so the checks also pass on a box that ran them before
X=$(date +%s | tail -c 6) QA=qa$X QB=qb$X QC=qc$X
check "agent add $QA --disk-bytes 64 MiB: rootd answers ok" 'ag add --name $QA --disk-bytes $((64 << 20)) && [ "$(f name)" = $QA ]'
NA=$(f n); UA=$((70000 + NA)); BA=$((0x70000000 + NA * 65536))
check "ag-$QA: uid and gid 70000+N ($UA), nologin" '[ "$(getent passwd ag-$QA | cut -d: -f3,4,7)" = "$UA:$UA:/usr/sbin/nologin" ] && [ "$(getent group ag-$QA | cut -d: -f3)" = $UA ]'
check "  ... its home is root-owned, 0755 and empty" 'h=$(getent passwd ag-$QA | cut -d: -f6) && [ "$h" = $D/agents/$QA/account ] && [ "$(stat -c "%U %a" $h)" = "root 755" ] && [ -z "$(ls -A $h)" ]'
check "  ... sub-ids: one 65536-wide block at 0x70000000+N*65536 in /etc/subuid and /etc/subgid" '[ "$(st ag-$QA)" = "ag-$QA:$BA:65536" ] && [ "$(sg ag-$QA)" = "ag-$QA:$BA:65536" ]'
check "  ... root-owned XDG_CONFIG_HOME and XDG_DATA_HOME the agent can read, storage.conf with graphroot in data/agents" 'x=$M/control/xdg/$QA &&
  [ "$(stat -c "%U %a" $x/config $x/config/containers $x/data)" = "$(printf "root 755\nroot 755\nroot 755")" ] && [ "$(stat -c "%U %a" $x/config/containers/storage.conf)" = "root 644" ] &&
  grep -qx "graphroot = \"$D/agents/$QA/storage\"" $x/config/containers/storage.conf && grep -qx "runroot = \"/run/user/$UA/containers\"" $x/config/containers/storage.conf &&
  [ "$(stat -c "%U %a" $M/control $M/control/xdg)" = "$(printf "root 711\nroot 711")" ] && runuser -u ag-$QA -- cat $x/config/containers/storage.conf >/dev/null'
check "  ... user@$UA: Requires= and After= firewall, reconcile and rootd; the XDG env; ExecStartPre=+fwcheck" 'u=user@$UA.service &&
  for p in Requires After; do for d in agentbox-firewall agentbox-reconcile agentbox-rootd; do systemctl show -P $p $u | grep -qw $d.service || exit 1; done; done &&
  systemctl show -P Environment $u | grep -q "XDG_CONFIG_HOME=$M/control/xdg/$QA/config" && systemctl show -P ExecStartPre $u | grep -q "agentbox fwcheck"'
# #139: podman's signature config, where the agent's podman reads it: /etc/containers, and the containers dirs of its
# HOME and of its user manager's XDG_CONFIG_HOME. What the check read and found goes to the gate log.
XC=$(systemctl show -P Environment user@$UA.service | tr " " "\n" | sed -n "s/^XDG_CONFIG_HOME=//p")
/run/ag-gate/sigpolicy /etc/containers "$(getent passwd ag-$QA | cut -d: -f6)/.config/containers" "$XC/containers" > /run/sp.out 2>&1
echo $? > /run/sp.rc; sed 's/^/sigpolicy: /' /run/sp.out
check "  ... podman's signature config, in /etc/containers and ag-$QA's HOME and XDG_CONFIG_HOME, sets no signedBy key, key path, key data or lookaside (#139)" '
  [ -n "$XC" ] && [ "$(cat /run/sp.rc)" = 0 ] && grep -qx "read /etc/containers/policy.json" /run/sp.out'
mkdir -p /run/sp-signed && printf '{"default": [{"type": "signedBy", "keyType": "GPGKeys", "keyPath": "/etc/gate.gpg"}]}\n' > /run/sp-signed/policy.json
check "  ... and that check fails on a policy.json with a signedBy key" '/run/ag-gate/sigpolicy /run/sp-signed > /run/sp-signed.out; [ $? = 1 ] &&
  grep -qxF "/run/sp-signed/policy.json: default[0] is a signedBy requirement" /run/sp-signed.out'
check "  ... slice drop-in: MemoryMax an equal part of 75% of RAM for each active agent, no swap, no MemoryHigh; TasksMax 4096 (#218)" 'mem $UA &&
  [ "$(systemctl show -P TasksMax user-$UA.slice)" = 4096 ]'
check "  ... linger on, and its user manager runs" '[ "$(loginctl show-user ag-$QA -P Linger)" = yes ] && for i in $(seq 30); do systemctl is-active -q user@$UA.service && exit 0; sleep 1; done; exit 1'
check "  ... its running slice's cgroup has those limits" '[ -e /sys/fs/cgroup/user.slice/user-$UA.slice/memory.max ] && mem $UA'
# #917: cron runs a job in its own unit, outside its user's slice, so crontab is for root alone
check "crontab refuses a job of ag-$QA, and one of any other user but root (#917)" 'nocron ag-$QA && nocron nobody'
check "  ... root is the one name in /etc/cron.allow and /etc/at.allow, and its own crontab works, as with sudo" 'for p in /etc/cron.allow /etc/at.allow; do
  [ "$(grep -v "^#" $p)" = root ] && [ "$(stat -c "%U %a" $p)" = "root 644" ] || exit 1; done; echo "* * * * * touch /run/ag-gate/cron" | crontab - && crontab -l | grep -q ag-gate/cron'
# #218: os health alerts on memory pressure. The health timer stops meanwhile, and the runs here read a PSI file that
# says 10%, bound over /proc/pressure/memory in their own mount namespace
systemctl stop agentbox-health.timer; for i in $(seq 60); do systemctl is-active -q agentbox-health.service || break; sleep 1; done
printf 'some avg10=0.00 avg60=12.00 avg300=0.00 total=1\nfull avg10=0.00 avg60=10.00 avg300=0.00 total=1\n' > /run/gate-psi
psi() { unshare -m sh -c "mount --bind /run/gate-psi /proc/pressure/memory && exec $A os health" 2>&1; }
check "os health with full avg60 at 10% in /proc/pressure/memory: one memory alert, sent or queued for rootd, also over two runs (#218)" '
  rm -f /run/agentbox-alerts/memory && psi > /run/oh1; psi > /run/oh2; cat /run/oh1 /run/oh2;
  grep -q "ALERT: memory pressure: every running task waited for memory 10.00% of the last minute" /run/oh1 &&
  [ "$(cat /run/oh1 /run/oh2 | grep -c "the box is short of memory")" = 1 ] && [ -e /run/agentbox-alerts/memory ]'
check "  ... the real file, under 5% on this idle box, ends the condition" 'cat /proc/pressure/memory; $A os health 2>&1; [ ! -e /run/agentbox-alerts/memory ]'
systemctl start agentbox-health.timer; rm -f /run/gate-psi
W=$D/workspaces/$QA ST=$D/agents/$QA/storage SH=$D/agents/$QA/session-home
check "  ... workspace, storage and session-home: subvolumes owned by ag-$QA, 0700, in qgroup 1/$NA" 'for p in $W $ST $SH; do
  [ "$(stat -c "%i %u %a" $p)" = "256 $UA 700" ] && qg "$(qid $p)" parents | tr , "\n" | grep -qx 1/$NA || exit 1; done'
check "  ... 1/$NA is under 2/0 with a 64 MiB exclusive limit; 2/0's limit still leaves the max(10%, 4 GiB) reserve" '
  qg 1/$NA parents | tr , "\n" | grep -qx 2/0 && [ "$(qg 1/$NA max_exclusive)" = $((64 << 20)) ] && leaves'
check "an agent at its 64 MiB quota gets EDQUOT" 'e=$(runuser -u ag-$QA -- dd if=/dev/urandom of=$W/fill bs=1M count=200 conv=fsync 2>&1); echo "$e" | grep -aq "Disk quota exceeded" && [ $(stat -c %s $W/fill) -le $((64 << 20)) ]'
check "  ... and its storage shares the quota: EDQUOT there too" '! runuser -u ag-$QA -- dd if=/dev/urandom of=$ST/more bs=1M count=8 conv=fsync'
check "  ... while system state (outside 2/0) still writes 100 MiB" 'mkdir -p $M/audit && dd if=/dev/urandom of=$M/audit/gate-fill bs=1M count=100 conv=fsync && [ $(stat -c %s $M/audit/gate-fill) = $((100 << 20)) ]'
rm -f $M/audit/gate-fill $W/fill $ST/more
# #741: every unit waits for reconcile at boot, so no quota may stop what it writes. An agent can go over its own: a delete
# writes metadata that no quota stops, and a snapshot keeps the copy it replaces. Btrfs then refuses even a chown that
# changes nothing.
check "#741 an agent goes over its own 64 MiB quota: a snapshot, then deletes; before, it opened its workspace to 0755" '
  (cd $W && runuser -u ag-$QA -- sh -c "chmod 0755 . && mkdir d && seq -f d/one-of-many-files-with-a-long-name-%g 8000 | xargs touch; dd if=/dev/urandom of=fill bs=64k" || :) &&
  btrfs subvolume snapshot -r -i 1/$NA $W $D/agents/$QA/gate-snap && sync && (cd $W && runuser -u ag-$QA -- sh -c "ls d | awk \"NR % 7 == 0\" | sed s,^,d/, | xargs rm") && sync &&
  qg 1/$NA exclusive && [ "$(qg 1/$NA exclusive)" -gt $((64 << 20)) ] && [ "$(stat -c "%u %a" $W)" = "$UA 755" ]'
check "  ... reconcile still passes and makes it 0700 again; then the quotas hold root and the agent as before" '$A reconcile &&
  [ "$(stat -c "%u %a" $W)" = "$UA 700" ] && grep -qx 0 /sys/fs/btrfs/*-*/quota_override && ! runuser -u ag-$QA -- touch $W/more'
echo 1 | tee /sys/fs/btrfs/*-*/quota_override >/dev/null; chmod 0755 $W; echo 0 | tee /sys/fs/btrfs/*-*/quota_override >/dev/null
check "  ... and so does agentbox-accounts.service, which every agent add, agent remove and app start waits for" '[ "$(stat -c "%u %a" $W)" = "$UA 755" ] &&
  systemctl start agentbox-accounts.service && [ "$(stat -c "%u %a" $W)" = "$UA 700" ] && grep -qx 0 /sys/fs/btrfs/*-*/quota_override && ! runuser -u ag-$QA -- touch $W/more'
rm -rf $W/d $W/fill && btrfs subvolume delete $D/agents/$QA/gate-snap >/dev/null && btrfs subvolume sync $D
# #79: a snapshot drop past qgroups/drop_subtree_threshold makes qgroups inconsistent; rootd fences the 2/0 writers until
# a rescan. The hold file keeps the fence up while the checks look; rootd restarts once to read its env, which also
# has task.start skip the launch (AGENTBOX_TEST_NO_LAUNCH), so a task of $QA's gives the fence check its gate socket.
# The proxy and agentbox-git run through it, so rootd's writes freeze and thaw two running system services (#436).
Q=/sys/fs/btrfs/$(btrfs filesystem show $M | sed -n "s/.* uuid: \([0-9a-f-]*\).*/\1/p")/qgroups CG=/sys/fs/cgroup/user.slice/user-$UA.slice/user@$UA.service
PC=/sys/fs/cgroup/system.slice/agentbox-proxy.service GC=/sys/fs/cgroup/system.slice/agentbox-git.service
fenced() { $A quota check > /run/qc.json; grep -q "\"fenced\":$1" /run/qc.json; }
# frozen V CG...: each cgroup's cgroup.events reads frozen V, polled for 30 s; svcs: both services are active, and
# their main PIDs
frozen() { _v=$1; shift; for i in $(seq 30); do _n=0; for c; do grep -qx "frozen $_v" "$c/cgroup.events" || _n=1; done; [ $_n = 0 ] && return; sleep 1; done; return 1; }
svcs() { systemctl is-active -q agentbox-proxy.service && systemctl is-active -q agentbox-git.service; }
pids() { systemctl show -P MainPID agentbox-proxy.service agentbox-git.service | tr "\n" " "; }
mkdir -p /run/systemd/system/agentbox-rootd.service.d
printf '[Service]\nEnvironment=AGENTBOX_TEST_QUOTA_HOLD=/run/agentbox-quota-hold AGENTBOX_TEST_NO_LAUNCH=1\n' > /run/systemd/system/agentbox-rootd.service.d/50-gate-hold.conf
systemctl daemon-reload && systemctl restart agentbox-rootd.service
for i in $(seq 60); do systemctl is-active -q user@$UA.service && fenced false && break; sleep 1; done
QT=$(echo "a gate task" | $A task new --agent $QA | sed -n 's/.*"task":"\(task_[0-9A-Z]*\)".*/\1/p')
check "task new starts a task of $QA's through task.start, with no launch: its gate socket is there" '[ -n "$QT" ] && [ -S /run/agentbox-gate/t/$QT/gate.sock ]'
systemctl start agentbox-proxy.service agentbox-git.service; SP=$(pids)
check "qgroups consistent and rootd's fence down before the snapshot drop; agentbox-proxy and agentbox-git run, not frozen (#436)" '
  [ "$(cat $Q/inconsistent)" = 0 ] && fenced false && grep -qx "frozen 0" $CG/cgroup.events && svcs && frozen 0 $PC $GC && echo "main PIDs $SP" &&
  ! echo " $SP" | grep -q " 0 "'
touch /run/agentbox-quota-hold
btrfs subvolume create $D/qg-gate >/dev/null
python3 -c "import os,sys; [open(os.path.join(sys.argv[1], 'f%d' % i), 'wb').write(os.urandom(2000)) for i in range(20000)]" $D/qg-gate
echo 1 > $Q/drop_subtree_threshold
btrfs subvolume snapshot $D/qg-gate $D/qg-snap >/dev/null && sync && btrfs subvolume delete $D/qg-snap >/dev/null && btrfs subvolume sync $D
check "drop_subtree_threshold 1, a snapshot deleted: qgroups/inconsistent reads 1" '[ "$(cat $Q/inconsistent)" = 1 ]'
( $A quota check > /run/qc-held.json 2>&1 & )
check "  ... rootd fences: quota check says fenced, ag-$QA's user manager is frozen" 'for i in $(seq 30); do grep -qx "frozen 1" $CG/cgroup.events && break; sleep 1; done &&
  grep -qx "frozen 1" $CG/cgroup.events && fenced true'
check "  ... and so are agentbox-proxy and agentbox-git (#436)" 'frozen 1 $PC $GC'
check "  ... a file.write through the task gate gets the typed denial BUSY by floor, with no reason (rootd logged floor.quota_fence for its id)" '
  setpriv --reuid ag-$QA --regid ag-$QA --init-groups $A gate call --socket /run/agentbox-gate/t/$QT/gate.sock "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"file.write\",\"params\":{\"path\":\"/srv/x/a\",\"content\":\"x\"}}" > /run/qf.json &&
  grep -qF "\"code\":-32010" /run/qf.json && grep -qF "\"code\":\"BUSY\"" /run/qf.json && grep -qF "\"by\":\"floor\"" /run/qf.json &&
  ! grep -qE "quota|\"rule\"" /run/qf.json && id=$(sed -n "s/.*\"id\":\"\(dn_[0-9A-Z]*\)\".*/\1/p" /run/qf.json) && [ -n "$id" ] &&
  for n in 1 2 3 4 5; do journalctl -b -u agentbox-rootd -o cat | grep -qF "rule=floor.quota_fence id=$id" && exit 0; sleep 1; done; exit 1'
check "  ... task new is refused with the same denial" '! echo hi | $A task new --agent $QA > /run/qt.json 2>&1; grep -qF "\"code\":\"BUSY\"" /run/qt.json'
check "  ... rootd sent the ALERT" 'journalctl -b -u agentbox-rootd -o cat | grep -q "ALERT quota: qgroups are inconsistent"'
rm -f /run/agentbox-quota-hold
check "hold released: the rescan runs, quota check says not fenced" 'for i in $(seq 120); do fenced false && exit 0; sleep 1; done; exit 1'
check "  ... qgroups/inconsistent reads 0 and the user manager is thawed" '[ "$(cat $Q/inconsistent)" = 0 ] && grep -qx "frozen 0" $CG/cgroup.events &&
  journalctl -b -u agentbox-rootd -o cat | grep -q "qgroups consistent, writers thawed"'
check "  ... agentbox-proxy and agentbox-git are thawed and still active, with the main PIDs they had before the fence, and no unit failed (#436)" '
  frozen 0 $PC $GC && svcs && [ "$(pids)" = "$SP" ] && [ -z "$(systemctl --failed --no-legend --plain)" ] || { echo "main PIDs $(pids), before $SP"; failed; exit 1; }'
check "  ... and 1/$NA limits again: a write past 64 MiB gets EDQUOT" 'e=$(runuser -u ag-$QA -- dd if=/dev/urandom of=$W/fill bs=1M count=200 conv=fsync 2>&1); echo "$e" | grep -aq "Disk quota exceeded" && [ $(stat -c %s $W/fill) -le $((64 << 20)) ]'
# the task's start activated the proxy, which stays up: each removal below purges the agent's store through it, and
# the purge closes the store, so btrfs can finish deleting the subvolume (#412)
$A task stop --task $QT >/dev/null; rm -f $W/fill
# #898: PID 1 hangs when it starts a process in a frozen cgroup, until the thaw or until the hardware watchdog resets
# the box. So rootd is killed with a fence up, and rootd and the firewall restart with the next one up. A loop asks PID 1
# for its version meanwhile, and the watchdog is off, so that a hang is a FAIL here. A process of ag-$QA's fights the fence:
# it moves out of its user manager's slices, thaws them and writes a line, again and again. A stand-in for the task image's
# build, with its properties, writes lines too. raise: qgroups inconsistent again, which task new finds at its start
# snapshot; a stop of rootd would wait 60 s for a quota check. still UID: UID has processes, and each is in a frozen
# cgroup. image NAME SCRIPT: the unit osbuild-image@NAME, with $IW at its /tmp/w
PM="org.freedesktop.systemd1 /org/freedesktop/systemd1 org.freedesktop.systemd1.Manager"
busctl set-property $PM RuntimeWatchdogUSec t 0
raise() { touch /run/agentbox-quota-hold; btrfs subvolume snapshot $D/qg-gate $D/qg-snap && sync && btrfs subvolume delete $D/qg-snap && btrfs subvolume sync $D
  ! echo hi | $A task new --agent $QA > /run/qt.json 2>&1 && grep -qF "\"code\":\"BUSY\"" /run/qt.json && fenced true; }
still() { p=$(pgrep -U $1) && for i in $p; do grep -qx "frozen 1" "/sys/fs/cgroup$(cut -d: -f3 /proc/$i/cgroup)/cgroup.events" || { ps -o pid,user,cgroup,args -p $i; return 1; }; done; }
lines() { wc -l < $W/gate-w; }
rootdpid() { systemctl show -P MainPID agentbox-rootd.service; }
IW=$D/images/gate-w; mkdir $IW; $A osbuild image build-task --props > /run/image-props
image() { _u=$1 _c=$2; set --; while IFS= read -r p; do set -- "$@" -p "$p"; done < /run/image-props
  systemd-run --unit=osbuild-image@$_u.service -q --collect --service-type=exec "$@" -p "BindPaths=$IW:/tmp/w" sh -c "$_c"; }
built() { wc -l < $IW/lines; }
( while [ ! -e /run/pid1-stop ]; do timeout 5 systemctl show -P Version >/dev/null 2>&1 && echo yes || echo "no answer in 5 s"; sleep 0.5; done > /run/pid1 ) &
systemd-run --user -M ag-$QA@ -q --collect --unit=gate-w.service sh -c "mkdir $CG/gate-w && echo 0 > $CG/gate-w/cgroup.procs || exit 1
  while :; do echo 0 > $CG/app.slice/cgroup.freeze; date +%s%N; sleep 0.01; done >> $W/gate-w"
image gate "while :; do date +%s%N; sleep 0.01; done >> /tmp/w/lines"; IC=/sys/fs/cgroup$(systemctl show -P ControlGroup osbuild-image@gate.service)
UP=$(systemctl show -P MainPID user@$UA.service) SP=$(pids)
check "task new finds qgroups inconsistent again: each process of ag-$QA is frozen, also the one that thaws its slices and writes (#898)" '
  for i in $(seq 10); do grep -q . $CG/gate-w/cgroup.procs && break; sleep 1; done
  raise && grep -q . $CG/gate-w/cgroup.procs && still $UA && n=$(lines) && [ $n -gt 0 ] && sleep 2 && [ $(lines) = $n ]'
check "  ... so is each process of a task image's build, and systemd starts no second build (#757)" 'frozen 1 "$IC" && n=$(built) && [ $n -gt 0 ] && sleep 1 && [ $(built) = $n ] &&
  ! image gate2 "touch /tmp/w/gate2" && [ ! -e $IW/gate2 ]'
check "  ... rootd killed: the next one keeps the fence up, with the same user manager and services frozen" 'p=$(rootdpid) && n=$(lines) && kill -KILL $p && sleep 1 &&
  active agentbox-rootd.service && [ $(rootdpid) != $p ] && fenced true && still $UA && frozen 1 $CG $PC $GC && [ $(lines) = $n ]'
check "  ... agentbox sockets check passes, also with the file there that keeps systemd from starting them (#898)" '
  [ "$(stat -c "%U %G %a %F" /run/agentbox-gate/quota-fence)" = "root root 600 regular empty file" ] && $A sockets check'
LN=$(lines); rm -f /run/agentbox-quota-hold
check "  ... and thaws what the dead one froze: the same processes run on, and that one writes again" 'for i in $(seq 120); do fenced false && break; sleep 1; done
  fenced false && frozen 0 $CG $PC $GC && sleep 1 && [ $(lines) -gt $LN ] && [ "$(systemctl show -P MainPID user@$UA.service)" = $UP ] && [ "$(pids)" = "$SP" ]'
check "rootd restarts with the fence up: its start keeps the fence, no user manager runs, and nothing of ag-$QA has written (#898)" 'raise && n=$(lines) &&
  timeout 120 systemctl restart agentbox-rootd.service && fenced true && sleep 5 && nousers && ! pgrep -U $UA && [ $(lines) = $n ]'
check "  ... the firewall restarts too, once the stop of the frozen services timed out: the same" 'n=$(lines) &&
  timeout 240 systemctl restart agentbox-firewall.service && fenced true && sleep 5 && nousers && ! pgrep -U $UA && [ $(lines) = $n ]'
rm -f /run/agentbox-quota-hold
check "  ... after the thaw each agent's user manager runs, both services too, the build goes on, nothing is frozen and no unit failed" 'for i in $(seq 120); do fenced false && break; sleep 1; done
  fenced false && for u in $(users | cut -d" " -f2); do active user@$u.service || exit 1; done && svcs && frozen 0 $CG $PC $GC "$IC" && n=$(built) && sleep 1 && [ $(built) -gt $n ] &&
  [ -z "$(systemctl --failed --no-legend --plain)" ] || { failed; exit 1; }'
touch /run/pid1-stop; wait; systemctl stop osbuild-image@gate.service; rm -rf /run/pid1-stop $W/gate-w $IW
busctl set-property $PM RuntimeWatchdogUSec t 18446744073709551615 # the configured one again
check "  ... and systemctl had an answer from PID 1 each time, in 5 s at most (#898)" 'sort /run/pid1 | uniq -c; [ $(grep -c yes /run/pid1) -gt 100 ] && ! grep -v yes /run/pid1'
rm -f /run/systemd/system/agentbox-rootd.service.d/50-gate-hold.conf
echo 3 > $Q/drop_subtree_threshold && btrfs subvolume delete $D/qg-gate >/dev/null && btrfs subvolume sync $D && systemctl daemon-reload
check "  ... threshold back to 3, the test subvolume gone, qgroups still consistent" '[ "$(cat $Q/drop_subtree_threshold)" = 3 ] && [ "$(cat $Q/inconsistent)" = 0 ]'
check "agent add $QB: the next N" 'ag add --name $QB && [ "$(f n)" = $((NA + 1)) ]'
NB=$(f n); UB=$((70000 + NB)); BB=$((0x70000000 + NB * 65536))
check "  ... one more active agent: $QA's running slice gets its smaller part at once, and all the parts together stay within 75% of RAM (#218)" '
  mem $UA && mem $UB && t=0 && for u in $(users | cut -d" " -f2); do t=$((t + $(systemctl show -P MemoryMax user-$u.slice))); done &&
  echo "together $t" && [ $t -le $(( $(getconf _PHYS_PAGES) * 7500 / 10000 * $(getconf PAGESIZE) )) ]'
# #363: $QB's own list and go.private patterns, and a repo dir in git/, which agentbox-git owns
EG=$M/control/egress GD=$M/git
install -d -m 0755 $EG # rootd makes it at the first egress edit, and this box has had none
printf 'pypi.org:443\n' > $EG/$QB.list && printf 'corp.example/*\n' > $EG/$QB.goprivate && install -d -o agentbox-git -g agentbox-git -m 0700 $GD/$QB $GD/$QB/app.git
# #209: an undo leftover beside $QB's workspace, as a rootd that died mid-undo leaves one (in 1/N)
btrfs subvolume snapshot -i 1/$NB $D/workspaces/$QB $D/workspaces/$QB.undo-gate >/dev/null
check "agent remove $QB (the newest): ok, retired" 'ag remove --name $QB && [ "$(f active)" = False ]'
check "  ... with the proxy running, btrfs finishes deleting its Go module cache: subvolume sync returns and lists none deleted (#412)" '
  systemctl is-active -q agentbox-proxy.service && [ ! -e $D/cache/$QB ] && timeout 120 btrfs subvolume sync $M && [ -z "$(btrfs subvolume list -d $M)" ]'
check "  ... ag-$QB, its group, sub-ids, linger, drop-ins and processes are gone" '! getent passwd ag-$QB && ! getent group ag-$QB &&
  ! grep -q "^ag-$QB:" /etc/subuid /etc/subgid && [ ! -e /var/lib/systemd/linger/ag-$QB ] && [ ! -e /etc/systemd/system/user@$UB.service.d ] &&
  ! systemctl is-active -q user@$UB.service && ! pgrep -U $UB'
check "  ... and $QA's running slice gets its larger part back (#218)" 'mem $UA'
check "  ... its subvolumes moved to data/archive/agent-$NB, still in 1/$NB under 2/0" 'a=$D/archive/agent-$NB &&
  [ "$(stat -c "%i %u" $a/workspace $a/agent/storage $a/agent/session-home)" = "$(printf "256 $UB\n256 $UB\n256 $UB")" ] && [ ! -e $D/workspaces/$QB ] && [ ! -e $D/agents/$QB ] &&
  qg "$(qid $a/workspace)" parents | tr , "\n" | grep -qx 1/$NB && qg 1/$NB parents | tr , "\n" | grep -qx 2/0 && [ ! -e $M/control/xdg/$QB ]'
check "  ... its ids row stays, retired" 'python3 -c "import sqlite3,sys; c=sqlite3.connect(\"file:$M/rootd.db?mode=ro\", uri=True); exit(0 if c.execute(\"select name, state from ids where kind=\x27agent\x27 and n=?\", (int(sys.argv[1]),)).fetchone() == (sys.argv[2], \"retired\") else 1)" $NB $QB'
check "  ... its list and go.private patterns moved to data/archive/agent-$NB/egress, and agentbox-git moved git/$QB to git/.retired/$QB#$NB" '
  [ ! -e $EG/$QB.list ] && [ ! -e $EG/$QB.goprivate ] && grep -qx pypi.org:443 $D/archive/agent-$NB/egress/$QB.list &&
  grep -qx "corp.example/\*" $D/archive/agent-$NB/egress/$QB.goprivate && [ ! -e $GD/$QB ] && [ -d "$GD/.retired/$QB#$NB/app.git" ]'
check "  ... and its workspace's undo leftover moved there too, still in 1/$NB (#209)" '[ ! -e $D/workspaces/$QB.undo-gate ] &&
  [ "$(stat -c "%i %u" $D/archive/agent-$NB/$QB.undo-gate)" = "256 $UB" ] && qg "$(qid $D/archive/agent-$NB/$QB.undo-gate)" parents | tr , "\n" | grep -qx 1/$NB'
printf 'pypi.org:443\n' > $EG/$QB.list # what a removal cut short after the retire leaves
check "agent add $QC after removing $QB: a new N, so neither the uid nor the sub-id range is reused" 'ag add --name $QC && NC=$(f n) &&
  [ $NC = $((NB + 1)) ] && [ "$(f uid)" = $((70000 + NC)) ] && [ "$(st ag-$QC)" = "ag-$QC:$((0x70000000 + NC * 65536)):65536" ] &&
  ! grep -q ":$BB:" /etc/subuid /etc/subgid && ! getent passwd $UB'
NC=$(f n)
check "agent add $QB again: its name comes back with a new N, not $NB" 'ag add --name $QB && [ "$(f n)" = $((NC + 1)) ] && [ "$(id -u ag-$QB)" != $UB ]'
check "  ... and with no list or repos of the old $QB: the add deleted the leftover list, and logged it" '[ ! -e $EG/$QB.list ] && [ ! -e $GD/$QB ] &&
  journalctl -b -u agentbox-rootd -o cat | grep -qF "agent.add $QB: deleted $EG/$QB.list, which the removal of agent $NB left"'
LI=$(stat -c %i /var/lib/systemd/linger/ag-$QB)
check "  ... a later accounts run keeps the new $QB's linger file: the removed $QB's teardown leaves it alone (#209)" '
  systemctl start agentbox-accounts.service && [ "$(stat -c %i /var/lib/systemd/linger/ag-$QB)" = "$LI" ]'
btrfs subvolume create $D/workspaces/$QC/nested >/dev/null
check "a nested subvolume in $QC's workspace: agent remove is refused NESTED_SUBVOLUME" '! ag remove --name $QC && grep -q "\"code\":\"NESTED_SUBVOLUME\"" /run/ag.json && grep -q "\"tainted\":true" /run/ag.json'
check "  ... $QC is untouched: user, workspace and the nested subvolume remain" 'getent passwd ag-$QC && [ -d $D/workspaces/$QC/nested ]'
check "  ... and taint.db has workspace:$QC#$NC tainted, keyed by N" 'taint "workspace:$QC#$NC" | grep -qx 1'
btrfs subvolume delete $D/workspaces/$QC/nested >/dev/null
check "  ... with it deleted by hand, agent remove $QC succeeds" 'ag remove --name $QC'
check "agent add $QC again: a new N" 'ag add --name $QC && [ "$(f n)" -gt $NC ]'
NC2=$(f n)
check "  ... its workspace subject workspace:$QC#$NC2 starts clean, while workspace:$QC#$NC stays tainted" '
  [ -z "$(taint "workspace:$QC#$NC2")" ] && [ "$(taint "workspace:$QC#$NC")" = 1 ] && [ -z "$(taint "workspace:$QC")" ]'
ag remove --name $QC >/dev/null
# #209: an add cut before the chown leaves root-owned stores, in its 1/N or (cut before the assign) in none; a removal
# archives them all the same
QF=qf$X
check "agent add $QF, its stores then made root's and its workspace taken out of 1/N, as such an add leaves them" 'ag add --name $QF &&
  chown 0:0 $D/workspaces/$QF $D/agents/$QF/storage $D/agents/$QF/session-home && btrfs qgroup remove "$(qid $D/workspaces/$QF)" 1/$(f n) $M'
NF=$(f n)
check "  ... agent remove $QF moves them to data/archive/agent-$NF" 'ag remove --name $QF && a=$D/archive/agent-$NF &&
  [ "$(stat -c "%i %u" $a/workspace $a/agent/storage $a/agent/session-home)" = "$(printf "256 0\n256 0\n256 0")" ] &&
  [ ! -e $D/workspaces/$QF ] && [ ! -e $D/agents/$QF ] && qg "$(qid $a/agent/storage)" parents | tr , "\n" | grep -qx 1/$NF'
check "  ... and agent add $QF again makes it new stores, in its new 1/N alone" 'ag add --name $QF && n=$(f n) && [ $n -gt $NF ] &&
  [ "$(qg "$(qid $D/workspaces/$QF)" parents)" = 1/$n ] && [ "$(stat -c %u $D/workspaces/$QF)" = $((70000 + n)) ]'
# the agents together can fill 2/0. Btrfs then refuses root too a new dir, a rename and the delete of a subvolume in data/,
# and agentbox-git, which no override helps, in git/. It frees a deleted subvolume only later, which would make room again:
# so first wait for that (subvolume sync)
QG=qg$X
nomore() { e=$(mkdir $D/gate-more 2>&1) && { rmdir $D/gate-more; return 1; }; echo "$e" | grep "Disk quota exceeded"; }
check "agent add $QG, which gets a list and a repo dir, and then 2/0 may hold no more than it does: root can make no dir in data/" 'ag add --name $QG &&
  printf "pypi.org:443\n" >$EG/$QG.list && install -d -o agentbox-git -g agentbox-git -m 0700 $GD/$QG $GD/$QG/app.git && btrfs subvolume sync $M && sync &&
  btrfs filesystem sync $M && btrfs qgroup limit $(qg 2/0 referenced) 2/0 $M && nomore'
NG=$(f n)
check "  ... agent remove $QG archives its stores and its list all the same, and agentbox-git moves its repo dir" 'ag remove --name $QG &&
  [ "$(stat -c "%i %u" $D/archive/agent-$NG/workspace $D/archive/agent-$NG/agent/storage)" = "$(printf "256 $((70000 + NG))\n256 $((70000 + NG))")" ] && [ ! -e $D/cache/$QG ] &&
  [ ! -e $EG/$QG.list ] && grep -qx pypi.org:443 $D/archive/agent-$NG/egress/$QG.list && [ ! -e $GD/$QG ] && [ -d "$GD/.retired/$QG#$NG/app.git" ]'
check "  ... then 2/0 is as full as before, and agent add $QG makes the stores of a new agent" 'nomore && ag add --name $QG &&
  [ "$(stat -c "%i %u" $D/workspaces/$QG)" = "256 $((70000 + $(f n)))" ] && nomore'
check "  ... and a quota check gives 2/0 its limit back" '$A quota check && leaves && ag remove --name $QG'
# #209: quotas lost, then turned back on by reconcile. $QA first gets a workspace snapshot and an undo leftover, made
# as rootd makes them (in 1/N)
SN=$D/agents/$QA/snapshots
install -d -m 0700 $SN && btrfs subvolume snapshot -r -i 1/$NA $W $SN/gate >/dev/null && btrfs subvolume snapshot -i 1/$NA $W $W.undo-gate >/dev/null
CQ=$(qid $D/cache/$QB) NQ=$(( $(id -u ag-$QB) - 70000 )) # #487: the Go module cache of $QB, a removed agent's name added again
t0=$(date +%s)
btrfs quota disable $M
check "quotas off: rootd's quota check fences, as for a set flag: $QA's user manager frozen, one ALERT" 'fenced true && fenced true &&
  for i in $(seq 30); do grep -qx "frozen 1" $CG/cgroup.events && break; sleep 1; done && grep -qx "frozen 1" $CG/cgroup.events &&
  [ "$(journalctl -b -u agentbox-rootd --since @$t0 -o cat | grep -c "ALERT quota: the qgroup flag can.t be read")" = 1 ]'
check "  ... reconcile turns quotas back on and passes" '$A reconcile'
check "  ... $QA's stores, snapshot and undo leftover are back in 1/$NA, under 2/0, with the 64 MiB its add asked for" '
  for p in $W $ST $SH $SN/gate $W.undo-gate; do qg "$(qid $p)" parents | tr , "\n" | grep -qx 1/$NA || exit 1; done &&
  qg 1/$NA parents | tr , "\n" | grep -qx 2/0 && [ "$(qg 1/$NA max_exclusive)" = $((64 << 20)) ]'
check "  ... the removed agents' archives are straight under 2/0, their 1/N gone" '[ "$(qg 1/$NB qgroupid)" = absent ] &&
  for p in $D/archive/agent-$NB/workspace $D/archive/agent-$NB/agent/storage $D/archive/agent-$NB/$QB.undo-gate $D/archive/agent-$NF/workspace; do
  qg "$(qid $p)" parents | tr , "\n" | grep -qx 2/0 || exit 1; done'
check "  ... $QB keeps its Go module cache, not deleted for the removed $QB: the same subvolume, back in 1/$NQ (#487)" '
  [ "$(qid $D/cache/$QB)" = "$CQ" ] && qg "$CQ" parents | tr , "\n" | grep -qx 1/$NQ'
check "  ... rootd's next check reads the flag 0 and thaws, and 2/0's limit leaves the reserve" 'for i in $(seq 30); do fenced false && break; sleep 1; done
  fenced false && grep -qx "frozen 0" $CG/cgroup.events && leaves'
btrfs subvolume create $D/gate-stray >/dev/null
check "a subvolume in data/ that 2/0 doesn't count stops reconcile, which names it" '! $A reconcile 2>/run/rec.err && cat /run/rec.err &&
  grep -q "gate-stray (0/[0-9]*) below $D is not under 2/0" /run/rec.err'
btrfs subvolume delete $D/gate-stray >/dev/null && btrfs subvolume sync $D
check "  ... deleted: reconcile passes" '$A reconcile'
# #273: a rootd stop waits for the agent add in flight, and SIGTERM reaches rootd alone (KillMode=mixed), so the
# systemctl start of agentbox-accounts.service it waits for, held here 20 s, keeps running
QD=qd$X DR=/run/systemd/system/agentbox-accounts.service.d
mkdir -p $DR && printf '[Service]\nExecStartPre=/bin/sleep 20\n' > $DR/50-gate-slow.conf && systemctl daemon-reload
( $A agent add --name $QD > /run/qd.json 2>&1; echo $? > /run/qd.rc ) &
for i in $(seq 100); do [ "$(systemctl show -P ActiveState agentbox-accounts.service)" = activating ] && break; sleep 0.1; done
t0=$(date +%s)
( systemctl restart agentbox-rootd.service; echo $? > /run/qd-restart.rc ) &
for i in $(seq 150); do journalctl -u agentbox-rootd --since "@$t0" -o cat | grep -qF "stop: new requests get stopping" && break; sleep 0.1; done
t1=$(date +%s%N); $A agent list > /run/qd-list.json 2>&1; echo $? > /run/qd-list.rc; t2=$(date +%s%N)
wait
check "a rootd restart while agent add $QD waits for agentbox-accounts.service: the add ends ok, ag-$QD exists" '
  cat /run/qd.json; [ "$(cat /run/qd.rc)" = 0 ] && grep -q "\"ok\":true" /run/qd.json && getent passwd ag-$QD'
check "  ... and its audit RESULT says executed" 'id=$(python3 -c "import json; print(json.load(open(\"/run/qd.json\"))[\"opId\"])") &&
  cat $M/audit/seg-*.jsonl | grep -F "\"opId\":\"$id\"" | grep -F "\"type\":\"RESULT\"" | grep -qF "\"status\":\"executed\""'
check "  ... a request during the drain is refused \"stopping\" at once, nothing run" 'cat /run/qd-list.json; [ "$(cat /run/qd-list.rc)" != 0 ] &&
  grep -qF "\"reason\":\"stopping\"" /run/qd-list.json && [ $(( (t2 - t1) / 1000000 )) -lt 2000 ]'
check "  ... and the restart ends with rootd active" '[ "$(cat /run/qd-restart.rc)" = 0 ] && systemctl is-active -q agentbox-rootd.service'
rm -f $DR/50-gate-slow.conf; systemctl daemon-reload
check "  ... and agent remove $QD then goes through" 'ag remove --name $QD'
# #409: each explicit rootd restart restarts every agent's user manager through Requires=. systemd's default start
# limit, 5 starts in 10 s, left it failed from the fifth restart in a row on; the drop-in sets no limit, as ntfy's does.
# restarts8 restarts rootd 8 times in a row, and after each waits up to 60 s for ag-$QA's user manager to settle: when the
# next restart comes within a few ms, systemd has not started the user manager yet, and one start serves both
restarts8() { s=$(date +%s) && t0=$(date +%s%N) && for i in $(seq 8); do systemctl restart agentbox-rootd.service || return 1
    for j in $(seq 600); do case $(systemctl show -P ActiveState user@$UA.service) in active|failed) break ;; esac; sleep 0.1; done; done &&
  echo "8 restarts in $(( ($(date +%s%N) - t0) / 1000000 )) ms"; }
check "8 rootd restarts in a row: ag-$QA's user manager has no start limit and runs again, and no user manager failed (#409)" '
  [ "$(systemctl show -P StartLimitIntervalUSec user@$UA.service)" = 0 ] && restarts8 && systemctl is-active -q user@$UA.service &&
  [ -z "$(systemctl list-units --failed --no-legend --plain "user@*")" ] &&
  ! journalctl -b -u user@$UA.service --since "@$s" -o cat | grep -q "Start request repeated too quickly"'
# the control: a start limit back, in a runtime drop-in for ag-$QA's user manager alone. 5 starts in 10 min, where
# systemd's default is 5 in 10 s: the 8 restarts trip it however long each one takes on a slow host, and none comes after
# its end, when rootd's own start of the user managers (#898) would bring this one back
UL=/run/systemd/system/user@$UA.service.d
mkdir -p $UL && printf '[Unit]\nStartLimitIntervalSec=10min\nStartLimitBurst=5\n' > $UL/90-gate-limit.conf && systemctl daemon-reload
check "  ... the control: with a start limit back for it alone, the same restarts leave it failed" '
  [ "$(systemctl show -P StartLimitIntervalUSec user@$UA.service)" = 10min ] && restarts8 &&
  systemctl list-units --failed --no-legend --plain "user@*" | grep -q "user@$UA.service" &&
  journalctl -b -u user@$UA.service --since "@$s" -o cat | grep -q "Start request repeated too quickly"'
rm -f $UL/90-gate-limit.conf; systemctl daemon-reload; systemctl reset-failed user@$UA.service; systemctl start user@$UA.service
check "  ... and with that drop-in gone, it runs again" 'systemctl is-active -q user@$UA.service'
# #276: an agent removed while its user manager is in ExecStartPre (held here 30 s): the stop fails user@ with result
# signal, and teardown resets that, so the box doesn't stay degraded
QE=qe$X UR=/run/systemd/system/user@.service.d
mkdir -p $UR && printf '[Service]\nExecStartPre=+/bin/sleep 30\n' > $UR/50-gate-slow.conf && systemctl daemon-reload
check "agent remove $QE while its user manager is in ExecStartPre: ok, and the user@ unit its stop failed is not left failed" '
  ag add --name $QE && u=user@$((70000 + $(f n))).service &&
  for i in $(seq 100); do [ "$(systemctl show -P SubState $u)" = start-pre ] && break; sleep 0.1; done &&
  [ "$(systemctl show -P SubState $u)" = start-pre ] && ag remove --name $QE &&
  journalctl -b -u $u -o cat | grep -q "Failed with result .signal." && ! systemctl is-failed -q $u'
rm -f $UR/50-gate-slow.conf; systemctl daemon-reload
check "agent list shows every row, retired ones included" 'ag list && for n in $QA $QB $QC; do grep -q "\"name\":\"$n\"" /run/ag.json || exit 1; done'
cp /etc/subuid /run/subuid.ok
echo "evil:$((0x70000000)):65536" >> /etc/subuid
check "a foreign /etc/subuid entry inside the agentbox span: reconcile refuses" '! $A reconcile 2>/run/rec.err && grep -q "overlaps the agentbox sub-id span" /run/rec.err'
cp /run/subuid.ok /etc/subuid
check "  ... removed: reconcile passes and changes no sub-id line" '$A reconcile && cmp /etc/subuid /run/subuid.ok'
check "root's cron job ran meanwhile" '[ -e /run/ag-gate/cron ] && crontab -r'
# a crontab from before #917, and the list deleted: the boot's reconcile takes away the one and brings back the other
echo '* * * * * echo gate-old-tab' > /run/ag-gate/tab && install -o ag-$QA -g crontab -m 600 /run/ag-gate/tab /var/spool/cron/crontabs/ag-$QA && rm /etc/cron.allow
# what the reboot must bring back (/var/tmp survives it)
users > /var/tmp/accounts-gate.users && cat /etc/subuid /etc/subgid > /var/tmp/accounts-gate.subids
echo $QA > /var/tmp/accounts-gate.qa
failed # names each failed unit, with its journal, in the gate log
check "no failed units" '[ -z "$(systemctl --failed --no-legend --plain)" ]'
echo "fails=$fails"
EOF
  reboot_vm
  { printf '%s\n' "$PRELUDE"; cat <<'EOF'; } | guest
QA=$(cat /var/tmp/accounts-gate.qa) && UA=$(id -u ag-$QA)
check "after a reboot, reconcile brings back the same agent users and uids" '[ -s /var/tmp/accounts-gate.users ] && [ "$(users)" = "$(cat /var/tmp/accounts-gate.users)" ]'
check "  ... and the same /etc/subuid and /etc/subgid" '[ "$(cat /etc/subuid /etc/subgid)" = "$(cat /var/tmp/accounts-gate.subids)" ]'
check "  ... and the user manager of ag-$QA runs again (linger)" 'for i in $(seq 60); do systemctl is-active -q user@$UA.service && exit 0; sleep 1; done; exit 1'
check "  ... and /etc/cron.allow, deleted before the reboot; the crontab ag-$QA had is gone, and the journal has its text (#917)" 'nocron ag-$QA &&
  journalctl -b -u agentbox-reconcile.service -o cat | grep -F "a crontab of uid $UA" | grep -qF gate-old-tab'
check "  ... a rerun of reconcile changes nothing" 'a=$(users; cat /etc/subuid /etc/subgid) && $A reconcile && [ "$(users; cat /etc/subuid /etc/subgid)" = "$a" ]'
failed
check "  ... no failed units" '[ -z "$(systemctl --failed --no-legend --plain)" ]'
rm -f /var/tmp/accounts-gate.*
echo "fails=$fails"
EOF
  ;;
fence)
  up
  # shellcheck disable=SC2034 # host.sh reads both
  S=fence LIB=/run/mg/lib.sh L=$(mktemp -d /tmp/agentbox-fence.XXXXXX)
  trap 'rm -rf "${L:?}"' EXIT
  . hack/clear-gate/host.sh
  halves '' pending:pg workspace:wg clear:cg gocache:gc bus:bus memory:mg
  [ -z "${AGENTBOX_FAULT:-}" ] || echo "rm -rf /run/agentbox-fault; mkdir -m 0755 /run/agentbox-fault; for f in $AGENTBOX_FAULT; do : > /run/agentbox-fault/\$f; done; ls -l /run/agentbox-fault" | root >>"$LOG" 2>&1
  vcheck "fence: two new agents. A task of fa writes three facts for a project, which wait. A task of fb taints its workspace, and ends" <<'EOF'
rm -f /run/mg/vars && mkdir -p $RS/agentbox-rootd.service.d && printf '[Service]\nEnvironment=AGENTBOX_TEST_QUOTA_HOLD=/run/agentbox-quota-hold\n' > $RS/agentbox-rootd.service.d/60-quota-hold.conf && setup && renew fa && renew fb || exit 1
keep W "$(wsub fb)" && keep PS "project/fence-$(date +%s)" && keep OLD "$(mq 'select coalesce(max(n), 0) from facts')" && keep U "$(id -u ag-fa)" && keep H "$(home fa)" && t=$(tnew fa) && keep T $t && u=$(tnew fb) && taintself fb $u && tdone fb $u && is 1 "$(taint "$W")" || exit 1
for i in one two three; do is MEMORY_QUARANTINED "$(writes fa $T "$PS" f-$i "fact $i")" || exit 1; done
EOF
  RELEASE=$(box 'adm memory review --id "$(factof f-one)" --release >&2; keep RELEASE "$(waiting)" && echo "$RELEASE"') || :
  PURGE=$(box 'adm memory purge --id "$(factof f-two)" >&2; keep PURGE "$(waiting)" && echo "$PURGE"') || :
  CLEAR=$(box 'review fb > $G/clear; keep CLEAR "$(cut -d " " -f 1 $G/clear)" && echo "$CLEAR"') || :
  for p in "$RELEASE" "$PURGE" "$CLEAR"; do hcheck "fence: the VM's key has signed the approval ${p:-(there is none)}, and nobody sends the signature yet" eval '[ -n "$p" ] && [ -n "$(box "h $p")" ] && sign "$p"'; done
  vcheck "fence: a loop in fa's slice writes a fact every two seconds. Then the delete of a snapshot makes the disk quotas inconsistent, and rootd freezes fa" <<'EOF'
D=$M/data && keep Q "/sys/fs/btrfs/$(btrfs filesystem show $M | sed -n 's/.* uuid: \([0-9a-f-]*\).*/\1/p')/qgroups" && within 300 fenced false && is 0 "$(cat $Q/inconsistent)" && touch /run/agentbox-quota-hold &&
  btrfs subvolume create $D/qg-gate && python3 -c "import os,sys; [open(os.path.join(sys.argv[1], 'f%d' % i), 'wb').write(os.urandom(2000)) for i in range(20000)]" $D/qg-gate &&
  echo 1 > $Q/drop_subtree_threshold && btrfs subvolume snapshot $D/qg-gate $D/qg-snap && sync && loops fa && some() { [ "$(looped)" -gt 1 ]; } && within 30 some || exit 1
btrfs subvolume delete $D/qg-snap && btrfs subvolume sync $D && is 1 "$(cat $Q/inconsistent)" && ( $B quota check > $G/held.json 2>&1 & ) &&
  within 60 frozen && fenced true
EOF
  busy() { echo "$1"; echo "$1" | grep -F '"code":"BUSY"' | grep -qF '"reason":"quota_fence"'; }
  hcheck "fence #79: the signature for the release of a fact is refused BUSY, with the reason quota_fence" busy "$(submit "$RELEASE")"
  hcheck "  ... so is the one for the purge of another" busy "$(submit "$PURGE")"
  hcheck "  ... and the one for the clear of fb's workspace" busy "$(submit "$CLEAR")"
  vcheck "fence #79: a new release, reject, purge and review get the same reason. They make no approval, and the fact still waits" <<'EOF'
n=$(sq 'select count(*) from pending') && i=$(factof f-three) || exit 1
for a in "memory review --id $i --release" "memory review --id $i --reject" "memory purge --id $i" "taint review fb"; do ! adm $a && grep -qF quota_fence $G/adm.out || exit 1; done
is "$n" "$(sq 'select count(*) from pending')" && is "quarantined 0 - -" "$(fact f-three)"
EOF
  vcheck "fence #79: for 10 seconds the loop writes no fact. In each of them the fence is up and fa's slice is frozen" <<'EOF'
n=$(looped) && [ "$n" -gt 1 ] && for i in 1 2 3 4 5 6 7 8 9 10; do frozen && fenced true && sleep 1 || exit 1; done && is "$n" "$(looped)"
EOF
  vcheck "fence #79: the three approvals still wait, and the audit log has no INTENT of one" <<'EOF'
for p in "$RELEASE" "$PURGE" "$CLEAR"; do is "pending 0" "$(rowst "$p") $(intents "$p")" || exit 1; done
EOF
  vcheck "fence: once the disk quotas are repaired, the loop writes again" <<'EOF'
n=$(looped) && rm -f /run/agentbox-quota-hold && within 300 fenced false && more() { [ "$(looped)" -gt "$n" ]; } && within 60 more; r=$?; echo "$n facts of the loop before, $(looped) now"; [ $r = 0 ]
EOF
  hcheck "fence: the same signature for the release is accepted" approved "$(submit "$RELEASE")"
  hcheck "  ... so is the one for the purge" approved "$(submit "$PURGE")"
  hcheck "  ... and the one for the clear" approved "$(submit "$CLEAR")"
  vcheck "  ... and all three run: the first fact is active, the second one is gone, and fb's workspace is clean" <<'EOF'
for p in "$RELEASE" "$PURGE" "$CLEAR"; do waits "$p" executed 240 || exit 1; done
is "active 0 - -" "$(fact f-one)" && two=$(fact f-two) && is "" "$two" && is 0 "$(taint "$W")"
EOF
  vcheck "fence: the loop, the snapshot's source and rootd's test settings are gone, and the disk quotas are consistent" <<'EOF'
r=0; systemctl --user -M ag-fa@ stop gate-loop.service || r=1; echo 3 > $Q/drop_subtree_threshold || r=1; rm -f $RS/agentbox-rootd.service.d/60-quota-hold.conf $RS/agentbox-rootd.service.d/50-workspace.conf $RS/agentboxd.service.d/50-workspace.conf || r=1
for d in $M/data/qg-snap $M/data/qg-gate; do [ ! -e $d ] || btrfs subvolume delete $d || r=1; done; btrfs subvolume sync $M/data || r=1
systemctl daemon-reload && systemctl restart agentbox-rootd.service agentboxd.service && [ $r = 0 ] && within 300 fenced false && is 0 "$(cat $Q/inconsistent)"
EOF
  stop
  vcheck "fence: its agents are gone" <<'EOF'
removes fa fb
EOF
  ;;
apps)
  up
  { printf '%s\n' "$PRELUDE" "$APPS"; cat <<'EOF'; } | guest
# #746: the AGENTBOX_TEST_APPS hook makes apps as a deploy's Alloc does: rows, stores in the owner's 1/N, then the
# accounts. Names are unique per run, so the checks also pass on a box that ran them before.
X=$(date +%s | tail -c 6) PA=pa$X PB=pb$X PC=pc$X PD=pd$X W=web$X AP=api$X
check "agent add $PA --disk-bytes 64 MiB, $PB and $PC" 'ag add --name $PA --disk-bytes $((64 << 20)) && ag add --name $PB && ag add --name $PC'
NA=$(( $(id -u ag-$PA) - 70000 )) NB=$(( $(id -u ag-$PB) - 70000 ))
RD=/run/systemd/system/agentbox-rootd.service.d
# $PD's app comes with $PD, in the quota fence below
mkdir -p $RD && printf '[Service]\nEnvironment=AGENTBOX_TEST_APPS=%s/%s,%s/%s,%s/%s,%s/%s AGENTBOX_TEST_QUOTA_HOLD=/run/agentbox-quota-hold\n' $PA $W $PA $AP $PB $W $PD $W > $RD/50-gate-apps.conf
systemctl daemon-reload && systemctl restart agentbox-rootd.service
M1=$(sq "select m from apps where owner_n=? and name=? and state!='retired'" $NA $W) M2=$(sq "select m from apps where owner_n=? and name=? and state!='retired'" $NA $AP)
M3=$(sq "select m from apps where owner_n=? and name=? and state!='retired'" $NB $W)
check "rootd's start with AGENTBOX_TEST_APPS=$PA/$W,$PA/$AP,$PB/$W: three apps of two agents, the next M each, each a stopped row and an active ids row <owner>/<app>" '
  [ -n "$M1" ] && [ "$M2" = $((M1 + 1)) ] && [ "$M3" = $((M1 + 2)) ] &&
  [ "$(sq "select owner, state, exposure from apps where m in (?,?,?) order by m" $M1 $M2 $M3 | tr "\n" ,)" = "$PA|stopped|none,$PA|stopped|none,$PB|stopped|none," ] &&
  [ "$(sq "select name, state from ids where kind=? and n in (?,?,?) order by n" app $M1 $M2 $M3 | tr "\n" ,)" = "$PA/$W|active,$PA/$AP|active,$PB/$W|active," ] &&
  journalctl -b -u agentbox-rootd -o cat | grep -qF "app $W is app-$M3"'
check "  ... no app name in /etc/passwd, /etc/group, /etc/subuid or /etc/subgid, and no app account names its owner" '
  ! grep -qE "$W|$AP" /etc/passwd /etc/group /etc/subuid /etc/subgid && ! getent passwd app-$M1 app-$M2 app-$M3 | grep -qE "$PA|$PB"'
I=/etc/systemd/system/agentbox-ingress SW=/etc/systemd/system/sockets.target.wants/agentbox-ingress
for m in $M1 $M2 $M3; do
  U=$((71000 + m)) B=$((0x74000000 + m * 65536)) N=$NA x=$M/control/xdg/app-$m
  [ $m != $M3 ] || N=$NB
  check "app-$m: uid and gid 71000+M ($U), nologin, comment agentbox app, its root-owned empty home in data/images/app-$m" '
    [ "$(getent passwd app-$m | cut -d: -f3-7)" = "$U:$U:agentbox app:$D/images/app-$m/account:/usr/sbin/nologin" ] && [ "$(getent group app-$m | cut -d: -f3)" = $U ] &&
    [ "$(stat -c "%U %a" $D/images/app-$m/account)" = "root 755" ] && [ -z "$(ls -A $D/images/app-$m/account)" ]'
  check "  ... sub-ids: one 65536-wide block at 0x74000000+M*65536 in /etc/subuid and /etc/subgid" '[ "$(st app-$m)" = "app-$m:$B:65536" ] && [ "$(sg app-$m)" = "app-$m:$B:65536" ]'
  check "  ... root-owned XDG dirs it can read, storage.conf with graphroot in data/images/app-$m/storage" '
    [ "$(stat -c "%U %a" $x/config $x/config/containers $x/data)" = "$(printf "root 755\nroot 755\nroot 755")" ] && [ "$(stat -c "%U %a" $x/config/containers/storage.conf)" = "root 644" ] &&
    grep -qx "graphroot = \"$D/images/app-$m/storage\"" $x/config/containers/storage.conf && grep -qx "runroot = \"/run/user/$U/containers\"" $x/config/containers/storage.conf &&
    runuser -u app-$m -- cat $x/config/containers/storage.conf >/dev/null'
  check "  ... user@$U: Requires= and After= firewall, reconcile and rootd, Wants= and After= the proxy, the XDG env, ExecStartPre=+fwcheck, no start limit" 'u=user@$U.service &&
    for p in Requires After; do for d in agentbox-firewall agentbox-reconcile agentbox-rootd; do systemctl show -P $p $u | grep -qw $d.service || exit 1; done; done &&
    systemctl show -P Wants $u | grep -qw agentbox-proxy.service && systemctl show -P After $u | grep -qw agentbox-proxy.service && ! systemctl show -P Requires $u | grep -qw agentbox-proxy.service &&
    systemctl show -P Environment $u | grep -q "XDG_CONFIG_HOME=$x/config" && systemctl show -P ExecStartPre $u | grep -q "agentbox fwcheck" &&
    [ "$(systemctl show -P StartLimitIntervalUSec $u)" = 0 ]'
  check "  ... linger on, and its user manager runs" '[ "$(loginctl show-user app-$m -P Linger)" = yes ] && active user@$U.service'
  check "  ... its ingress socket: PID 1 listens on 127.0.0.1:$((45000 + m)) from agentbox-ingress@$m.socket's drop-in, which sockets.target wants" '
    grep -qx "ListenStream=127.0.0.1:$((45000 + m))" $I@$m.socket.d/50-agentbox.conf && [ "$(readlink $SW@$m.socket)" = $I@.socket ] &&
    ss -Hltnp "sport = :$((45000 + m))" | grep "127.0.0.1:$((45000 + m)) " | grep -q pid=1,'
  check "  ... /srv/app-$m: a subvolume it owns, 0700; data/images/app-$m: a root-owned 0711 subvolume, storage/ its own 0700; both in its owner's qgroup 1/$N" '
    [ "$(stat -c "%i %u %a" /srv/app-$m)" = "256 $U 700" ] && [ "$(stat -c "%i %u %a" $D/images/app-$m)" = "256 0 711" ] &&
    [ "$(stat -c "%u %a" $D/images/app-$m/storage)" = "$U 700" ] && for p in /srv/app-$m $D/images/app-$m; do qg "$(qid $p)" parents | tr , "\n" | grep -qx 1/$N || exit 1; done'
done
check "slices: each of the 3 agents holds an equal part of 60% of RAM while an app is live, and each of the 3 apps one of 15%, no swap" 'n=$(users | wc -l) &&
  for a in $PA $PB $PC; do part $(id -u ag-$a) 6000 $n || exit 1; done && for m in $M1 $M2 $M3; do part $((71000 + m)) 1500 3 || exit 1; done'
check "$PA's app $W at its owner's 64 MiB quota gets EDQUOT" 'e=$(runuser -u app-$M1 -- dd if=/dev/urandom of=/srv/app-$M1/fill bs=1M count=200 conv=fsync 2>&1); echo "$e" | grep -aq "Disk quota exceeded" &&
  [ $(stat -c %s /srv/app-$M1/fill) -le $((64 << 20)) ]'
check "  ... and its owner shares that quota: EDQUOT in $PA's workspace too and in its other app's storage" '! runuser -u ag-$PA -- dd if=/dev/urandom of=$D/workspaces/$PA/more bs=1M count=8 conv=fsync &&
  ! runuser -u app-$M2 -- dd if=/dev/urandom of=$D/images/app-$M2/storage/more bs=1M count=8 conv=fsync'
check "  ... while $PB's app, in another 1/N, writes on" 'runuser -u app-$M3 -- dd if=/dev/urandom of=/srv/app-$M3/fill bs=1M count=8 conv=fsync && [ $(stat -c %s /srv/app-$M3/fill) = $((8 << 20)) ]'
check "crontab refuses a job of app-$M1 (#917)" 'nocron app-$M1'
rm -f /srv/app-$M1/fill /srv/app-$M3/fill $D/workspaces/$PA/more $D/images/app-$M2/storage/more
# #79, #746: inconsistent qgroups fence the 2/0 writers, the apps' user managers among them; the hold file keeps the
# fence up. task new raises it: a stop of rootd would wait 60 s for a quota check
Q=/sys/fs/btrfs/$(btrfs filesystem show $M | sed -n "s/.* uuid: \([0-9a-f-]*\).*/\1/p")/qgroups
fenced() { $A quota check > /run/qc.json; grep -q "\"fenced\":$1" /run/qc.json; }
frozen() { _v=$1; shift; for i in $(seq 30); do _n=0; for c; do grep -qx "frozen $_v" /sys/fs/cgroup/user.slice/user-$c.slice/user@$c.service/cgroup.events || _n=1; done; [ $_n = 0 ] && return; sleep 1; done; return 1; }
for i in $(seq 60); do fenced false && break; sleep 1; done
touch /run/agentbox-quota-hold
btrfs subvolume create $D/qg-apps >/dev/null
python3 -c "import os,sys; [open(os.path.join(sys.argv[1], 'f%d' % i), 'wb').write(os.urandom(2000)) for i in range(20000)]" $D/qg-apps
echo 1 > $Q/drop_subtree_threshold
btrfs subvolume snapshot $D/qg-apps $D/qg-apps-snap >/dev/null && sync && btrfs subvolume delete $D/qg-apps-snap >/dev/null && btrfs subvolume sync $D
check "quota fence: with qgroups inconsistent, rootd refuses a task new and freezes each app's user manager, as it does each agent's" '
  ! echo hi | $A task new --agent $PA > /run/qt.json 2>&1 && grep -qF "\"code\":\"BUSY\"" /run/qt.json &&
  frozen 1 $((71000 + M1)) $((71000 + M2)) $((71000 + M3)) $(id -u ag-$PA) && fenced true'
check "  ... rootd restarts with the fence up: no app's or agent's user manager runs, nor that of $PD or its app, both made now (#898)" '
  timeout 120 systemctl restart agentbox-rootd.service && fenced true && ag add --name $PD && sleep 5 && fenced true && nousers &&
  for u in $(f uid) $((71000 + $(sq "select m from apps where owner_n=?" $(f n)))); do [ "$(systemctl show -P AssertResult user@$u.service)" = no ] || exit 1; done'
rm -f /run/agentbox-quota-hold
check "  ... the rescan thaws them: each agent's and app's user manager runs, those two included, and none is frozen" '
  for i in $(seq 120); do fenced false && break; sleep 1; done; fenced false &&
  for u in $(users | cut -d" " -f2) $(appusers | cut -d" " -f2); do active user@$u.service && frozen 0 $u || exit 1; done'
ag remove --name $PD >/dev/null
echo 3 > $Q/drop_subtree_threshold && btrfs subvolume delete $D/qg-apps >/dev/null && btrfs subvolume sync $D
# with fwcheck broken, an app's user manager does not start, as an agent's doesn't
nft add element inet agentbox ntfy_dst4 "{ 1.1.1.1 . 443 timeout 10m }"
check "fwcheck broken (an ntfy_dst element rootd didn't add): user@$((71000 + M3)) can't start and stays inactive" '! $A fwcheck >/dev/null 2>&1 &&
  ! systemctl restart user@$((71000 + M3)).service && ! systemctl is-active -q user@$((71000 + M3)).service'
nft delete element inet agentbox ntfy_dst4 "{ 1.1.1.1 . 443 }"; systemctl reset-failed "user@$((71000 + M3)).service"
check "  ... the element gone, it starts" '$A fwcheck && systemctl start user@$((71000 + M3)).service && active user@$((71000 + M3)).service'
# what the reboot must bring back (/var/tmp survives it); the hook's drop-in is in /run, so the reboot drops it
appusers > /var/tmp/accounts-gate.appusers && cat /etc/subuid /etc/subgid > /var/tmp/accounts-gate.subids
sq "select m, owner, owner_n, name, state from apps order by m" > /var/tmp/accounts-gate.apps
echo "$PA $PB $PC $W $AP $M1 $M2 $M3 $NA $NB" > /var/tmp/accounts-gate.names
failed
check "no failed units" '[ -z "$(systemctl --failed --no-legend --plain)" ]'
echo "fails=$fails"
EOF
  reboot_vm
  { printf '%s\n' "$PRELUDE" "$APPS"; cat <<'EOF'; } | guest
read -r PA PB PC W AP M1 M2 M3 NA NB < /var/tmp/accounts-gate.names
check "after a reboot, reconcile brings back the same app users, uids and apps rows" '[ -s /var/tmp/accounts-gate.appusers ] && [ "$(appusers)" = "$(cat /var/tmp/accounts-gate.appusers)" ] &&
  [ "$(sq "select m, owner, owner_n, name, state from apps order by m")" = "$(cat /var/tmp/accounts-gate.apps)" ]'
check "  ... and the same /etc/subuid and /etc/subgid" '[ "$(cat /etc/subuid /etc/subgid)" = "$(cat /var/tmp/accounts-gate.subids)" ]'
check "  ... each app's user manager runs again (linger), its ingress socket listens, and its stores are where they were, in their owner's 1/N" 'for m in $M1 $M2 $M3; do
  [ -n "$(ss -Hltn "src 127.0.0.1:$((45000 + m))")" ] || exit 1
  N=$NA; [ $m != $M3 ] || N=$NB; active user@$((71000 + m)).service && [ "$(stat -c "%i %u" /srv/app-$m)" = "256 $((71000 + m))" ] &&
  qg "$(qid /srv/app-$m)" parents | tr , "\n" | grep -qx 1/$N && qg "$(qid $D/images/app-$m)" parents | tr , "\n" | grep -qx 1/$N || exit 1; done'
check "  ... a rerun of reconcile changes nothing" 'a=$(appusers; cat /etc/subuid /etc/subgid) && $A reconcile && [ "$(appusers; cat /etc/subuid /etc/subgid)" = "$a" ]'
UB=$((71000 + M3))
check "agent remove $PA: ok, and its two apps retire with it, rows and ids rows, while $PB's stays live" 'ag remove --name $PA &&
  [ "$(sq "select state from apps where m in (?,?,?) order by m" $M1 $M2 $M3 | tr "\n" ,)" = "retired,retired,stopped," ] &&
  [ "$(sq "select state from ids where kind=? and n in (?,?,?) order by n" app $M1 $M2 $M3 | tr "\n" ,)" = "retired,retired,active," ]'
I=/etc/systemd/system/agentbox-ingress SW=/etc/systemd/system/sockets.target.wants/agentbox-ingress
check "  ... app-$M1 and app-$M2: users, groups, sub-ids, linger, drop-ins, XDG dirs, processes and ingress sockets gone" 'for m in $M1 $M2; do u=$((71000 + m))
  [ ! -e $I@$m.socket.d ] && [ ! -L $SW@$m.socket ] && [ -z "$(ss -Hltn "sport = :$((45000 + m))")" ] || exit 1
  ! getent passwd app-$m && ! getent group app-$m && ! grep -q "^app-$m:" /etc/subuid /etc/subgid && [ ! -e /var/lib/systemd/linger/app-$m ] &&
  [ ! -e /etc/systemd/system/user@$u.service.d ] && [ ! -e /etc/systemd/system/user-$u.slice.d ] && [ ! -e $M/control/xdg/app-$m ] &&
  ! systemctl is-active -q user@$u.service && ! pgrep -U $u || exit 1; done'
check "  ... their stores archived: /srv/.archive/app-M and data/archive/app-M/images, still subvolumes of their uids in 1/$NA" 'for m in $M1 $M2; do
  [ ! -e /srv/app-$m ] && [ ! -e $D/images/app-$m ] && [ "$(stat -c "%i %u" /srv/.archive/app-$m)" = "256 $((71000 + m))" ] &&
  [ "$(stat -c "%i %u" $D/archive/app-$m/images)" = "256 0" ] && [ "$(stat -c %u $D/archive/app-$m/images/storage)" = $((71000 + m)) ] &&
  qg "$(qid /srv/.archive/app-$m)" parents | tr , "\n" | grep -qx 1/$NA && qg "$(qid $D/archive/app-$m/images)" parents | tr , "\n" | grep -qx 1/$NA || exit 1; done &&
  [ "$(stat -c "%U %a" /srv/.archive)" = "root 700" ]'
check "  ... and $PB's app is as it was: its user, store and running user manager" 'getent passwd app-$M3 && [ "$(stat -c "%i %u" /srv/app-$M3)" = "256 $UB" ] && active user@$UB.service'
check "  ... the agents still share 60% and $PB's app now holds the 15% alone" 'n=$(users | wc -l) && for a in $PB $PC; do part $(id -u ag-$a) 6000 $n || exit 1; done &&
  part $UB 1500 1'
check "agent remove $PB: its app retires, its account goes, its stores move to the archives" 'ag remove --name $PB && ! getent passwd app-$M3 &&
  [ "$(stat -c "%i %u" /srv/.archive/app-$M3)" = "256 $UB" ] && [ -d $D/archive/app-$M3/images ] && [ ! -e $M/control/xdg/app-$M3 ]'
check "  ... with no app live, the agents share 75% again" 'n=$(users | wc -l) && part $(id -u ag-$PC) 7500 $n'
check "  ... and no app sub-id line is left, the agents' kept" '! grep -q "^app-" /etc/subuid /etc/subgid && grep -q "^ag-$PC:" /etc/subuid'
ag remove --name $PC >/dev/null
failed
check "  ... no failed units" '[ -z "$(systemctl --failed --no-legend --plain)" ]'
rm -f /var/tmp/accounts-gate.*
echo "fails=$fails"
EOF
  ;;
*) die "unknown stage $s (install, checks, fence or apps)" ;;
esac; done
echo 'systemctl poweroff' | root >/dev/null 2>&1 || :
grep -q '^[0-9:]* FAIL' "$OUT" && { echo "accounts gate: FAIL; see $OUT"; exit 1; }
grep -q 'ABORT' "$OUT" && exit 1
echo "accounts gate: all checks passed"
