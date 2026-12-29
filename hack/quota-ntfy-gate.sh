#!/bin/sh
# Week 3 gates for the disk reserve and packaged ntfy (PLAN.md row 3, ARCHITECTURE.md §2, §2.1, §3.2, §4.1, §6.1) on
# the local QEMU VM, UEFI, none mode.
#   hack/quota-ntfy-gate.sh [uefi|bios] [install|quota|ntfy|cas ...]   default: install quota ntfy, in order
# uefi (default) is the host's arch, bios amd64 (hack/gate.sh's boot modes); only install uses it.
# install  hack/gate.sh none: the unattended install and the release pipeline; firstboot's install.sh puts in the
#          ntfy package and agentbox-reconcile sets up quotas and ntfy.
# quota    full-mode quotas, 2/0 over every fillable store, limited so that max(10%, 4 GiB) stays free when it is full;
#          control state and generations outside it, the CAS cap; reconcile is idempotent, and passes while root writes
#          outside 2/0 (#1082). 1 GiB written there lowers 2/0's limit by 1 GiB at the next reconcile, and removing it
#          gives the space back at rootd's next check (#209). An agent-data writer at its 1/N quota gets EDQUOT while
#          system state keeps writing; so does a writer that fills 2/0 itself (its limit lowered for the test), and the
#          next reconcile restores the limit. ntfy's
#          own subvolume is outside 2/0 with a 256 MiB limit of its own, and _ntfy filling it gets EDQUOT (#220). state/ and
#          memory/, agentboxd's databases, are outside it too, with 1 GiB each: put into it by hand, `agentbox quota check`
#          fails until the next reconcile takes them out (#950).
# ntfy     ntfy is up behind the release's agentbox-firewall.service. The gate enables the shipped agent stand-in
#          (agentbox-agent-stub.service: Requires= the firewall and rootd, ExecStartPre=+fwcheck, as an agent's user@
#          drop-in) and reboots: ntfy runs as _ntfy from the packaged unit with the drop-in, ss shows only its Unix
#          socket (no TCP or UDP listener), the socket dir is setgid _ntfy:agentbox-notify, topic ACLs hold, rootd fills
#          ntfy_dst4/6 with checked ntfy.sh answers and _ntfy reaches only those. ntfy starts after rootd's READY=1, so
#          its fwcheck passes the first time (#220). The stand-in starts; with ntfy's unit set to any other user, or a
#          ntfy_dst element rootd didn't add, fwcheck fails and it can't start. With ntfy stopped, the alert of a
#          `fwcheck --repair` waits in rootd.db's outbox, through the rootd restart the repair makes, and reaches ntfy
#          once ntfy is back (#220); no line of the failed send names the topic (#473). ntfy has no start limit: after 8 rootd restarts in a row, the first 6 within 10 s,
#          it is up, and an alert queued in rootd.db after them reaches it (#257). #473: with ntfy.sh dropped, ntfy's
#          warning for a failed poll request on the alert topic, which names it, never reaches the journal, while the
#          one for agentbox-gate does; with the drop-in's filter reset, it does. #220: alerts go to the box's own
#          topic, agentbox-alerts- and 26 random base32 characters, root-only beside the token; reconcile keeps both,
#          and replaces a token file that holds more than the token. The drop-in sandboxes ntfy: in its mount
#          namespace _ntfy can't write the pool outside its own dirs, /tmp and /var/tmp are a private tmpfs, and with
#          PrivateTmp=yes fwcheck fails. A publish reaches ntfy.sh as ntfy's own poll request, with the message id and
#          not the text, which a stream on ntfy.sh watches for; a box that can't open that stream logs ENV for it.
#          #865: until then, as on every gate's box, ntfy forwards nothing (hack/gate.sh): ntfy.sh takes 250 messages a
#          day from one address. With none left, the check logs ENV with the time ntfy.sh takes messages again.
#          #344: server.yml turns the web app off, and with no phone record its base URL names the hostname and ntfy
#          has no phone user. The ntfy front on 127.0.0.1:43200 relays to ntfy for root, whose /v1/health answers
#          through it while / is 404, and ntfy's ACLs hold through it; nobody can't connect; the front runs as a dynamic
#          user in agentbox-notify with only lo in its network namespace. #644: ntfy is behind-proxy, so a tailnet peer
#          that spends its rate-limit and auth-failure tokens through the front gets 429, and the box's own publish on
#          ntfy's socket still gets 200.
# cas      the content store (#738, milestone 7): rootd.db has STRICT cas, cas_refs and cas_reservations and the
#          pending_cas trigger beside the move table; cas/ is root:root 0700 with .stage, ctx, debs and files. os-25: cas/'s
#          limit is 10% of the pool, then 1 GiB after `agentbox budget set` with cas.max_bytes, and still 1 GiB after
#          reconcile. A root writer filling cas/.stage gets EDQUOT at that limit while control state outside 2/0 still
#          writes 100 MiB. Planted orphans (objects no row names in ctx/ and files/, a staging leftover, a pnd_ ref and
#          reservation with no row, a row with no object) go at rootd's start, and again, planted while rootd runs with
#          --sweep-interval 5s, at its next sweep tick; so does an untracked plan dir in debs/, where a root CLI from
#          before #739 left its plans.
# A run with ntfy first checks that ntfy.sh answers from here, before install, and the ntfy block checks it from the
# box after the reboot (hack/preflight.sh, #147); there each check that needs ntfy.sh prints ENV, not FAIL, when it
# doesn't answer. PREFLIGHT_NTFY=host:port (test only) points the first check elsewhere. PASS/FAIL/ENV lines go to
# .vm/quota-ntfy-gate.txt, command output to .vm/quota-ntfy-gate.log; exit 1 on any FAIL or ABORT, else 3 on an ENV
# line (ntfy.sh unreachable, or out of messages for this address: rerun when it answers or takes them again, #529, #865).
# AGENTBOX_VM_ID and AGENTBOX_ISO_DIR pass through to vm.sh and gate.sh. Test VMs only (password "x").
set -eu
ROOT=$(cd "$(dirname "$0")/.." && pwd)
cd "$ROOT"
VM="$ROOT/.vm"
BOOT=uefi; case ${1:-} in uefi|bios) BOOT=$1; shift ;; esac
G=none; [ "$BOOT" = uefi ] || G=none-bios # gate.sh writes .vm/gate-$G.txt
[ $# -gt 0 ] || set -- install quota ntfy
OUT="$VM/quota-ntfy-gate.txt" LOG="$VM/quota-ntfy-gate.log"
mkdir -p "$VM"
: > "$OUT"
! command -v caffeinate >/dev/null || { caffeinate -i -w $$ & }
log() { printf '%s %s\n' "$(date +%H:%M:%S)" "$*" | tee -a "$OUT"; }
die() { log "ABORT $*"; exit 1; }
NTFY=${PREFLIGHT_NTFY:-ntfy.sh:443}
# env3: an ENV line (ntfy.sh didn't answer, or took no message) and no FAIL: the checks that needed it printed ENV, so
# exit 3, rerun
env3() { if grep -q '^[0-9:]* ENV' "$OUT"; then echo "quota-ntfy gate: ENV (network): rerun when ${NTFY%:*} answers, or at the time an ENV line gives; see $OUT"; exit 3; fi; }
. hack/preflight.sh
root() { { echo x; cat; } | hack/vm.sh ssh 'sudo -S -p "" sh -s'; } # stdin: a script run as root on the VM
bootid() { hack/vm.sh ssh cat /proc/sys/kernel/random/boot_id 2>/dev/null || :; }
running() { [ -f "$VM/qemu.pid" ] && kill -0 "$(cat "$VM/qemu.pid")" 2>/dev/null; }
wait_boot() {
  end=$(( $(date +%s) + $2 ))
  while :; do b=$(bootid); [ -n "$b" ] && [ "$b" != "$1" ] && return 0; [ "$(date +%s)" -lt $end ] || return 1; sleep 5; done
}
up() { running || { hack/vm.sh boot >>"$LOG" 2>&1 & }; wait_boot none 900 || die "no SSH (see $VM/boot-*.log)"; }
reboot_vm() { old=$(bootid); echo 'systemctl reboot' | root >/dev/null 2>&1 || :; wait_boot "$old" 900 || die "no SSH after reboot"; }
# guest: run the check script on stdin as root; its PASS/FAIL/ENV lines land in OUT, a missing "fails=" counts as a FAIL
guest() {
  root >"$VM/guest.out" 2>>"$LOG" || :
  while IFS= read -r l; do case $l in PASS*|FAIL*|ENV*) log "$l" ;; *) printf '%s\n' "$l" >>"$LOG" ;; esac; done <"$VM/guest.out"
  grep -q '^fails=' "$VM/guest.out" || log "FAIL the check block on the VM did not finish (see $LOG)"
}
# The guest-side helpers every check block starts with. qg ID FIELD reads one qgroup field from btrfs's JSON.
PRELUDE='fails=0
check() { if (eval "$2") >>/tmp/gate-check.log 2>&1; then echo "PASS $1"; else echo "FAIL $1"; fails=$((fails+1)); fi; }
M=/var/lib/agentbox A=$M/current/bin/agentbox
qg() { btrfs --format=json qgroup show -p -r -e $M | python3 -c "import json,sys; r=[q for q in json.load(sys.stdin)[\"qgroup-show\"] if q[\"qgroupid\"]==sys.argv[1]]; v=r[0][sys.argv[2]] if r else \"absent\"; print(\",\".join(v) if isinstance(v,list) else v)" "$1" "$2"; }
qid() { echo "0/$(btrfs inspect-internal rootid "$1")"; }
S=$(( $(stat -f -c %b $M) * $(stat -f -c %S $M) )); R=$((S / 10)); [ $R -ge 4294967296 ] || R=4294967296
# leaves: the 2/0 limit leaves the reserve R free: at most its bound (free space + what 2/0 references - R), and
# within 256 MiB of it (quota.Refresh sets it 64 MiB below and lets it drift 128 MiB more)
leaves() { l=$(qg 2/0 max_referenced) b=$(( $(stat -f -c %a $M) * $(stat -f -c %S $M) + $(qg 2/0 referenced) - R )); echo "2/0 limit $l, bound $b"
  [ "$l" -le $b ] && [ "$l" -ge $((b - (256 << 20))) ]; }
limits() { btrfs --format=json qgroup show -p -r -e $M | python3 -c "import json,sys; [print(q[\"qgroupid\"], q[\"max_referenced\"], q[\"max_exclusive\"], sorted(q[\"parents\"])) for q in json.load(sys.stdin)[\"qgroup-show\"]]"; }
'

# the ntfy checks need ntfy.sh: stop in seconds, not after the install, when it doesn't answer
case " $* " in *" ntfy "*) l=$(preflight "${NTFY%:*}" "${NTFY##*:}" "https://$NTFY/v1/health") || log "$l"; env3 ;; esac
for s; do case $s in
install)
  hack/gate.sh none "$BOOT" >>"$LOG" 2>&1 || die "hack/gate.sh none failed; see $VM/gate-$G.txt"
  log "PASS install: hack/gate.sh none (install, release pipeline, firstboot, reconcile, no failed units)" ;;
quota)
  up
  { printf '%s\n' "$PRELUDE"; cat <<'EOF'; } | guest
check "btrfs quotas on, full (qgroup) mode, not simple" 'btrfs quota status $M | grep -Eq "^ *Mode: *qgroup "'
check "2/0 exists; its max referenced leaves max(10%, 4 GiB) = $R bytes free, whatever lives outside 2/0" 'leaves && [ "$(qg 2/0 max_referenced)" -lt $((S - R)) ]'
for p in cas git data data/images /srv; do case $p in /*) ;; *) p=$M/$p ;; esac
  check "$p is a subvolume under 2/0" '[ "$(stat -c %i $p)" = 256 ] && qg "$(qid $p)" parents | tr , "\n" | grep -qx 2/0'
done
for p in $M /; do check "$p (control state / the generation) is outside 2/0" '! qg "$(qid $p)" parents | tr , "\n" | grep -qx 2/0'; done
check "cas/ max exclusive = 10% of the pool ($((S / 10)))" '[ "$(qg "$(qid $M/cas)" max_exclusive)" = $((S / 10)) ]'
# #220: ntfy's own state stays outside 2/0, so alerts go out when 2/0 is full, and has an exclusive limit of its own
check "#220 /var/lib/ntfy (ntfy's own subvolume) is outside 2/0, with a 256 MiB exclusive limit" '[ "$(stat -c %i /var/lib/ntfy)" = 256 ] &&
  ! qg "$(qid /var/lib/ntfy)" parents | tr , "\n" | grep -qx 2/0 && [ "$(qg "$(qid /var/lib/ntfy)" max_exclusive)" = $((256 << 20)) ]'
check "  ... _ntfy writing 300 MiB there gets EDQUOT" 'e=$(runuser -u _ntfy -- dd if=/dev/urandom of=/var/lib/ntfy/gate-fill bs=1M count=300 conv=fsync 2>&1)
  echo "$e" | grep -aq "Disk quota exceeded" && [ $(stat -c %s /var/lib/ntfy/gate-fill) -le $((256 << 20)) ]'
rm -f /var/lib/ntfy/gate-fill && btrfs filesystem sync $M
# #950: agentboxd's databases stay outside 2/0 too, so agents that fill it stop no agentboxd
shared() { qg "$(qid $M/$1)" parents | tr , "\n" | grep -qx 2/0; }
own() { [ "$(stat -c "%i %U:%G %a" $M/$1)" = "256 agentbox:agentbox 700" ] && ! shared $1 && [ "$(qg "$(qid $M/$1)" max_exclusive)" = $((1 << 30)) ]; }
check "#950 state/ and memory/ (agentboxd's own subvolumes) are outside 2/0, each with a 1 GiB exclusive limit" 'own state && own memory'
check "  ... both put into 2/0 by hand, with no limit, as an older box has them: agentbox quota check fails and names agentbox reconcile" '
  for d in state memory; do btrfs qgroup assign --no-rescan "$(qid $M/$d)" 2/0 $M && btrfs qgroup limit -e none "$(qid $M/$d)" $M || exit 1; done; btrfs quota rescan -w $M
  for i in $(seq 60); do $A quota check > /tmp/gate-qc 2>&1; r=$?; ! grep -q "\"fenced\":false" /tmp/gate-qc || break; sleep 1; done; cat /tmp/gate-qc
  [ $r = 1 ] && grep -q "quota: $M/state .* is under 2/0.*: agentbox reconcile sets it right" /tmp/gate-qc && shared state && shared memory'
check "  ... the next agentbox reconcile takes both out and limits them again, and agentbox quota check passes" '$A reconcile && own state && own memory && $A quota check'
check "reconcile is idempotent: a rerun changes no limit or parent" 'a=$(limits) && $A reconcile && [ "$(limits)" = "$a" ]'
# #209: usage outside 2/0 comes out of 2/0's share, not out of the reserve
mkdir -p $M/audit && L0=$(qg 2/0 max_referenced) && dd if=/dev/urandom of=$M/audit/gate-out bs=1M count=1024 conv=fsync 2>/dev/null && btrfs filesystem sync $M
check "1 GiB written outside 2/0 (control state): the next reconcile lowers 2/0's limit by 1 GiB" '$A reconcile && leaves &&
  d=$((L0 - $(qg 2/0 max_referenced))) && echo "lowered by $d" && [ $d -ge $(((1024 - 256) << 20)) ] && [ $d -le $(((1024 + 256) << 20)) ]'
rm -f $M/audit/gate-out && btrfs filesystem sync $M
check "  ... removed: rootd's next qgroup check (quota check, as on its timer) gives 2/0 the space back" 'for i in $(seq 10); do $A quota check >/dev/null; [ "$(qg 2/0 max_referenced)" -ge $((L0 - (256 << 20))) ] && break; sleep 1; done; leaves &&
  [ "$(qg 2/0 max_referenced)" -ge $((L0 - (256 << 20))) ] && [ "$(qg 2/0 max_referenced)" -le $((L0 + (256 << 20))) ]'
# an agent-data writer at its quota: a workspace subvolume in a 1/N under 2/0, as agent.add will make it
W=$M/data/workspaces/gate
mkdir -p $M/data/workspaces && btrfs subvolume create $W >/dev/null && chown nobody $W
{ [ "$(qg 1/999 qgroupid)" = 1/999 ] || btrfs qgroup create 1/999 $M; } && btrfs qgroup assign "$(qid $W)" 1/999 $M && btrfs qgroup assign 1/999 2/0 $M &&
  btrfs qgroup limit -e 64M 1/999 $M && btrfs quota rescan -W $M
check "an agent writer (uid nobody) at its 64 MiB 1/N quota gets EDQUOT" 'e=$(runuser -u nobody -- dd if=/dev/urandom of=$W/fill bs=1M count=200 conv=fsync 2>&1); echo "$e" | grep -aq "Disk quota exceeded" && [ $(stat -c %s $W/fill) -le $((64 << 20)) ]'
check "  ... and keeps getting it" '! runuser -u nobody -- dd if=/dev/urandom of=$W/more bs=1M count=8 conv=fsync'
check "  ... while system state (outside 2/0) still writes 100 MiB" 'mkdir -p $M/audit && dd if=/dev/urandom of=$M/audit/gate-fill bs=1M count=100 conv=fsync && [ $(stat -c %s $M/audit/gate-fill) = $((100 << 20)) ]'
# the reserve itself: 2/0 lowered to 64 MiB above its current use, then filled by a store with no limit of its own.
# rootd is stopped meanwhile: its qgroup timer would give 2/0 its limit back (#209).
systemctl stop agentbox-rootd.service
r=$(qg 2/0 referenced); btrfs qgroup limit $((r + (64 << 20))) 2/0 $M
check "a writer into data/images (no own limit) that fills 2/0 gets EDQUOT" 'e=$(dd if=/dev/urandom of=$M/data/images/gate-fill bs=1M count=200 conv=fsync 2>&1); echo "$e" | grep -aq "Disk quota exceeded"'
check "  ... while system state still writes 128 MiB, more than 2/0 had left" 'dd if=/dev/urandom of=$M/audit/gate-fill2 bs=1M count=128 conv=fsync && [ $(stat -c %s $M/audit/gate-fill2) = $((128 << 20)) ]'
check "the next reconcile restores 2/0's limit" '$A reconcile && leaves'
# #1082: what root writes outside 2/0 takes the limit's slack. A reconcile that keeps a limit near its bound fails a moment later
late() { while :; do head -c 1048576 /dev/urandom >>$M/audit/gate-late; btrfs filesystem sync $M; done; }
check "#1082 while root writes outside 2/0 all the time, reconcile passes with 2/0's limit 4, 8, 12, 18, 27 and 40 MiB below its bound" 'for d in 4 8 12 18 27 40; do
  btrfs filesystem sync $M; leaves; btrfs qgroup limit $((b - (d << 20))) 2/0 $M || exit 1
  late & w=$!; $A reconcile; r=$?; kill $w; wait $w; echo "from $d MiB: exit $r, $(stat -c %s $M/audit/gate-late) bytes written meanwhile"
  rm $M/audit/gate-late && [ $r = 0 ] || exit 1; done'
systemctl start agentbox-rootd.service ntfy.service # ntfy stopped with rootd (Requires=, #220)
rm -f $M/audit/gate-fill $M/audit/gate-fill2 $M/data/images/gate-fill; rmdir $M/audit 2>/dev/null || :
btrfs subvolume delete $W >/dev/null && btrfs subvolume sync $M && btrfs qgroup destroy 1/999 $M && rmdir $M/data/workspaces
btrfs qgroup clear-stale $M >/dev/null 2>&1 || :
check "reconcile still passes after the cleanup" '$A reconcile'
echo "fails=$fails"
EOF
  ;;
ntfy)
  up
  { printf '%s\n' "$PRELUDE"; cat <<'EOF'; } | guest
check "ntfy 2.11 from the archive; _ntfy from its sysusers entry" 'dpkg -s ntfy | grep -q "^Version: 2\.11\." && getent passwd _ntfy && grep -Eq "^u\s+_ntfy\s" /usr/lib/sysusers.d/ntfy.conf'
check "ntfy enabled and up behind agentbox-firewall.service" '[ "$(systemctl is-enabled ntfy)" = enabled ] && systemctl is-active agentbox-firewall.service && systemctl is-active ntfy'
check "reconcile is ordered before ntfy" 'systemctl show -P Before agentbox-reconcile.service | grep -qw ntfy.service'
check "drop-in: Requires= and After= agentbox-firewall.service and agentbox-rootd.service, ExecStartPre=+fwcheck" 'for u in agentbox-firewall.service agentbox-rootd.service; do
  systemctl show -P Requires ntfy | grep -qw $u && systemctl show -P After ntfy | grep -qw $u || exit 1; done && systemctl show -P ExecStartPre ntfy | grep -q "agentbox fwcheck"'
for f in /etc/ntfy/server.yml /etc/tmpfiles.d/agentbox-ntfy.conf /etc/systemd/system/ntfy.service.d/50-agentbox.conf; do
  check "$f is root:root 0644" '[ "$(stat -c "%U:%G %a" $f)" = "root:root 644" ]'; done
check "server.yml: no HTTP listener, Unix socket 0660, deny-all with an auth-file, upstream with a base-url" 'f=/etc/ntfy/server.yml; grep -qx "listen-http: \"-\"" $f && grep -qx "listen-unix: /run/ntfy/ntfy.sock" $f && grep -qx "listen-unix-mode: 0660" $f && grep -qx "auth-default-access: deny-all" $f && grep -qx "auth-file: /var/lib/ntfy/user.db" $f && grep -qx "upstream-base-url: \"https://ntfy.sh\"" $f && grep -q "^base-url: \"https://" $f'
check "#344 server.yml: the web app off (web-root: disable); with no phone record, the base URL names the hostname" 'grep -qx "web-root: disable" /etc/ntfy/server.yml &&
  [ ! -e $M/control/phone.json ] && grep -qx "base-url: \"https://$(hostname):8443\"" /etc/ntfy/server.yml'
check "#344 no phone user before phone setup: ntfy lists agentbox-notify and not agentbox-phone" 'l=$(runuser -u _ntfy -- ntfy user --config=/etc/ntfy/server.yml list 2>&1) &&
  echo "$l" | grep -q "^user agentbox-notify " && ! echo "$l" | grep -q "^user agentbox-phone "'
check "agentbox-notify group; notify token root-only" 'getent group agentbox-notify && [ "$(stat -c "%U %a" $M/control/ntfy/notify.token)" = "root 600" ]'
check "#220 the alert topic is agentbox-alerts- and 26 random base32 characters, root-only beside the token" '[ "$(stat -c "%U %a" $M/control/ntfy)" = "root 700" ] &&
  [ "$(stat -c "%U %a" $M/control/ntfy/alerts.topic)" = "root 600" ] && grep -Eqx "agentbox-alerts-[A-Z2-7]{26}" $M/control/ntfy/alerts.topic'
check "  ... reconcile keeps the topic and the token" 'a=$(cat $M/control/ntfy/alerts.topic $M/control/ntfy/notify.token) && $A reconcile &&
  [ "$(cat $M/control/ntfy/alerts.topic $M/control/ntfy/notify.token)" = "$a" ]'
check "#220 a token file that holds a token list line, not just the token, gets a new token at the next reconcile" 'T0=$(cat $M/control/ntfy/notify.token) &&
  echo "- $T0, never expires" > $M/control/ntfy/notify.token && $A reconcile && T1=$(cat $M/control/ntfy/notify.token) &&
  [ "$T1" != "$T0" ] && echo "$T1" | grep -Eqx "tk_[0-9A-Za-z]{29}"'
check "#220 the drop-in sandboxes ntfy: ProtectSystem=strict, ReadWritePaths=/var/lib/ntfy /run/ntfy, PrivateTmp=disconnected, ProtectHome, NoNewPrivileges" '
  [ "$(systemctl show -P ProtectSystem ntfy)" = strict ] && [ "$(systemctl show -P ReadWritePaths ntfy)" = "/var/lib/ntfy /run/ntfy" ] &&
  [ "$(systemctl show -P PrivateTmpEx ntfy)" = disconnected ] && [ "$(systemctl show -P ProtectHome ntfy)" = yes ] && [ "$(systemctl show -P NoNewPrivileges ntfy)" = yes ]'
echo "fails=$fails"
EOF
  # the shipped agent stand-in starts at boot, like an agent's user manager
  echo 'ln -sf ../agentbox-agent-stub.service /etc/systemd/system/multi-user.target.wants/agentbox-agent-stub.service && systemctl daemon-reload' | root >>"$LOG" 2>&1
  reboot_vm
  { printf '%s\n' "$PRELUDE"; cat hack/preflight.sh; cat <<'EOF'; } | guest
check "boot finishes with ntfy and the stub agent unit up" '[ "$(timeout 600 systemctl is-system-running --wait)" = running ] && systemctl is-active ntfy && systemctl is-active agentbox-agent-stub'
# the ntfy.sh checks below need it from the box too: without it they print ENV (ncheck), not FAIL (#529)
net=; if preflight ntfy.sh 443 https://ntfy.sh/v1/health; then net=1; fi
ncheck() { if [ -n "$net" ]; then check "$@"; else echo "ENV $1 (needs ntfy.sh, which the box did not reach)"; fi; }
check "#220 ntfy's start began after rootd's READY=1 (its refill), and its fwcheck passed the first time" 'r=$(systemctl show -P ActiveEnterTimestampMonotonic agentbox-rootd) n=$(systemctl show -P InactiveExitTimestampMonotonic ntfy) && echo "rootd ready $r, ntfy start $n" &&
  [ "$r" -gt 0 ] && [ "$n" -ge "$r" ] && [ "$(systemctl show -P NRestarts ntfy)" = 0 ]'
check "ntfy's unit runs as _ntfy, and so does its process (all four uids)" '[ "$(systemctl show -P User ntfy)" = _ntfy ] && u=$(id -u _ntfy) && grep -Eq "^Uid:\s+$u\s+$u\s+$u\s+$u$" /proc/$(systemctl show -P MainPID ntfy)/status'
check "ss: ntfy has no TCP or UDP listener" '! ss -Htulnp | grep -q "\"ntfy\""'
check "ss: ntfy's only listener is /run/ntfy/ntfy.sock" '[ "$(ss -Hxlp | grep "\"ntfy\"" | awk "{print \$5}")" = /run/ntfy/ntfy.sock ]'
check "socket dir _ntfy:agentbox-notify 2750, socket 0660 with the dir's group" '[ "$(stat -c "%U:%G %a" /run/ntfy)" = "_ntfy:agentbox-notify 2750" ] && [ "$(stat -c "%U:%G %a %F" /run/ntfy/ntfy.sock)" = "_ntfy:agentbox-notify 660 socket" ]'
check "/var/lib/ntfy _ntfy:_ntfy 0750, user.db owned by _ntfy" '[ "$(stat -c "%U:%G %a" /var/lib/ntfy)" = "_ntfy:_ntfy 750" ] && [ "$(stat -c %U /var/lib/ntfy/user.db)" = _ntfy ]'
# #220: ns runs a command as _ntfy in ntfy's mount namespace. $M/gate-rw is a 1777 dir on the pool, which _ntfy can
# write outside that namespace, as it can the host's /var/tmp. The namespace's mounts go to the log.
p=$(systemctl show -P MainPID ntfy) u=$(id -u _ntfy) g=$(id -g _ntfy)
ns() { nsenter -t $p -m -S $u -G $g -- "$@"; }
mkdir -m 1777 $M/gate-rw; nsenter -t $p -m cat /proc/self/mountinfo | sed "s/^/ntfy mountinfo: /"
check "#220 in ntfy's mount namespace the pool is read-only: _ntfy can't write a 1777 dir there that it writes outside" '[ "$p" -gt 0 ] &&
  runuser -u _ntfy -- touch $M/gate-rw/host && ! ns touch $M/gate-rw/ns 2>/tmp/gate-ns.err && grep -q "Read-only file system" /tmp/gate-ns.err && [ ! -e $M/gate-rw/ns ]'
check "  ... it writes its own state dir, and /tmp and /var/tmp are a private tmpfs, not the host's" 'ns touch /var/lib/ntfy/gate-ns /tmp/gate-ns /var/tmp/gate-ns 2>>/tmp/gate-ns.err &&
  [ ! -e /tmp/gate-ns ] && [ ! -e /var/tmp/gate-ns ] && [ "$(nsenter -t $p -m stat -f -c %T /tmp)" = tmpfs ] && [ "$(nsenter -t $p -m stat -f -c %T /var/tmp)" = tmpfs ]'
sed "s/^/ntfy namespace touch: /" /tmp/gate-ns.err; rm -rf $M/gate-rw /var/lib/ntfy/gate-ns
check "a uid outside agentbox-notify can't connect to the socket" '! runuser -u nobody -- curl -s -m 5 --unix-socket /run/ntfy/ntfy.sock http://localhost/v1/health'
T=$(cat $M/control/ntfy/notify.token)
c() { curl -s -o /dev/null -w "%{http_code}" -m 10 --unix-socket /run/ntfy/ntfy.sock "$@"; }
check "ACL: anonymous publish refused (deny-all)" '[ "$(c -d gate http://localhost/agentbox-gate)" = 403 ]'
check "ACL: agentbox-notify publishes to agentbox-*" '[ "$(c -H "Authorization: Bearer $T" -d gate http://localhost/agentbox-gate)" = 200 ]'
check "ACL: agentbox-notify can't publish outside agentbox-*" '[ "$(c -H "Authorization: Bearer $T" -d gate http://localhost/other)" = 403 ]'
check "ACL: agentbox-notify is write-only (no read)" '[ "$(c -H "Authorization: Bearer $T" "http://localhost/agentbox-gate/json?poll=1")" = 403 ]'
# #344: the ntfy front, tailscale serve's 127.0.0.1:43200 for the phone, relays to the same ntfy, for root alone
f() { curl -s -o /dev/null -w "%{http_code}" -m 10 "$@"; }
check "#344 the ntfy front relays 127.0.0.1:43200 to ntfy for root: /v1/health answers healthy through it" 'curl -s -m 10 http://127.0.0.1:43200/v1/health | grep -q "\"healthy\":true"'
check "#344   ... the web app is off: / and the app page are 404 through it" '[ "$(f http://127.0.0.1:43200/)" = 404 ] && [ "$(f http://127.0.0.1:43200/app.html)" = 404 ]'
check "#344   ... ntfy's ACLs hold through it: anonymous publish and read get 403" '[ "$(f -d gate http://127.0.0.1:43200/agentbox-gate)" = 403 ] && [ "$(f "http://127.0.0.1:43200/agentbox-gate/json?poll=1")" = 403 ]'
check "#344   ... nobody can't connect to it (the firewall's port_allow names uid 0 alone)" '! runuser -u nobody -- curl -s -m 5 -o /dev/null http://127.0.0.1:43200/v1/health'
check "#344   ... it runs as a dynamic user in agentbox-notify, with only lo in its network namespace" 'p=$(systemctl show -P MainPID agentbox-ntfy-front.service) && [ "$p" -gt 0 ] &&
  u=$(awk "/^Uid:/ {print \$2}" /proc/$p/status) && [ "$u" -ge 61184 ] && [ "$u" -le 65519 ] && awk "/^Groups:/" /proc/$p/status | grep -qw "$(getent group agentbox-notify | cut -d: -f3)" &&
  [ "$(nsenter -t $p -n ip -o link | awk "{print \$2}")" = "lo:" ]'
# #644: each of the front's clients is its own ntfy visitor. tailscale serve sets X-Forwarded-For to the peer's address
# and ntfy takes it (behind-proxy), so a peer that spends its request tokens (burst 60) and its auth-failure tokens
# (burst 30) leaves the box's own publishers, on the Unix socket with no X-Forwarded-For, theirs
check "#644 server.yml has behind-proxy on" 'grep -qx "behind-proxy: true" /etc/ntfy/server.yml'
check "#644   ... 61 anonymous and 31 bad-token reads through the front, as one tailnet peer, get it 429, and the box's own publish still gets 200" '
  bad=$(printf "Bearer tk_bogus" | base64 | tr "+/" "-_" | tr -d "=") &&
  for i in $(seq 61); do f -H "X-Forwarded-For: 100.64.0.7" "http://127.0.0.1:43200/agentbox-gate/json?poll=1" >/dev/null; done &&
  [ "$(f -H "X-Forwarded-For: 100.64.0.7" "http://127.0.0.1:43200/agentbox-gate/json?poll=1")" = 429 ] &&
  for i in $(seq 31); do f -H "X-Forwarded-For: 100.64.0.7" "http://127.0.0.1:43200/agentbox-gate/json?poll=1&auth=$bad" >/dev/null; done &&
  [ "$(c -H "Authorization: Bearer $T" -d gate-after-a-peer http://localhost/agentbox-gate)" = 200 ]'
# ntfyup: wait until the restarted ntfy answers on its socket
ntfyup() { for i in $(seq 50); do curl -s -m 2 --unix-socket /run/ntfy/ntfy.sock http://localhost/v1/health | grep -q '"healthy":true' && return 0; sleep 0.2; done; return 1; }
# #865: a drop-in of hack/gate.sh keeps ntfy on a gate's box from forwarding to ntfy.sh, which takes 250 messages a day
# from one address. The checks from here on need the shipped ntfy, so this runtime drop-in undoes it until the power-off.
check "#865 a gate's box forwards nothing to ntfy.sh: ntfy has no TCP connection after the publishes above" '! ss -Htnp | grep "\"ntfy\""'
mkdir -p /run/systemd/system/ntfy.service.d && printf "[Service]\nUnsetEnvironment=NTFY_UPSTREAM_BASE_URL\n" > /run/systemd/system/ntfy.service.d/60-gate-upstream.conf
systemctl daemon-reload; systemctl restart ntfy; ntfyup
# qcheck: a check that needs ntfy.sh to take a message. When it fails and ntfy_spent finds the day's 250 used up, it is
# ENV, with the time ntfy.sh takes messages again; else it is a FAIL. Used up means that ntfy logged ntfy.sh's 429 and
# that ntfy.sh's count has none left for this address. It counts IPv4 and IPv6 apart, and curl may pick the one ntfy
# didn't, so ntfy_spent asks for both.
ntfy_spent() {
  journalctl -u ntfy --since @$tu -o cat | grep -q "responded with HTTP 429" || return 1
  for v in -4 -6; do curl $v -sS -m 10 https://ntfy.sh/v1/account; done | python3 -c 'import json, sys, time
s = [json.loads(l)["stats"] for l in sys.stdin]
print(time.strftime("%F %T UTC", time.gmtime(max(c["reset_at"] for c in s if c["messages_remaining"] <= 0))))' 2>/dev/null
}
qcheck() { if (eval "$2") >>/tmp/gate-check.log 2>&1; then echo "PASS $1"; elif q=$(ntfy_spent); then echo "ENV $1 (ntfy.sh takes no more messages from this address until $q)"; else echo "FAIL $1"; fails=$((fails+1)); fi; }
# #220: ntfy forwards each publish to ntfy.sh as a poll request (the iOS push relay), on the topic SHA-256(base-url/
# topic), with the message id and not the text. ntfy.sh keeps no copy, so a stream that opened first watches for it.
U=/tmp/gate-upstream; : > $U.json; tu=$(date +%s)
H=$(printf %s "$(sed -n 's/^base-url: "\(.*\)"$/\1/p' /etc/ntfy/server.yml)/agentbox-gate" | sha256sum | cut -c1-64)
curl -sSN -m 120 "https://ntfy.sh/$H/json" > $U.json 2> $U.err & up=$!
for i in $(seq 75); do grep -q '"event":"open"' $U.json && break; sleep 0.2; done
if grep -q '"event":"open"' $U.json; then
  id=$(curl -s -m 10 --unix-socket /run/ntfy/ntfy.sock -H "Authorization: Bearer $T" -d gate-upstream http://localhost/agentbox-gate |
    python3 -c 'import json,sys; print(json.load(sys.stdin)["id"])')
  for i in $(seq 100); do grep -qF "\"poll_id\":\"$id\"" $U.json && break; sleep 0.2; done
  qcheck "#220 a publish reaches ntfy.sh as ntfy's own poll request on SHA-256(base-url/topic), with the message id and not the text" '[ -n "$id" ] &&
    grep -F "\"poll_id\":\"$id\"" $U.json | grep -qF "\"event\":\"poll_request\"" && ! grep -q gate-upstream $U.json'
  qcheck "  ... and ntfy logged no failed poll request" '! journalctl -u ntfy --since @$tu -o cat | grep -q "Unable to publish poll request"'
else
  echo "ENV ntfy.sh:443 unreachable from the box: no stream opened in 15 s: $(head -c 300 $U.err | tr '\n' ' ')"
fi
kill $up 2>/dev/null; wait $up 2>/dev/null
ncheck "rootd recorded its ntfy.sh:443 answers in rootd.db (set_answers)" 'python3 -c "import sqlite3; c=sqlite3.connect(\"file:$M/rootd.db?mode=ro\", uri=True); exit(0 if c.execute(\"select count(*) from set_answers where entry=\x27ntfy ntfy.sh:443\x27\").fetchone()[0] else 1)"'
ncheck "ntfy_dst4/6 hold exactly resolved's ntfy.sh A (and with an IPv6 default route, AAAA) answers on :443, each with a 10 min timeout" 'systemctl restart agentbox-rootd.service && sleep 5 &&
  want=$({ resolvectl query --legend=no -t A ntfy.sh; resolvectl query --legend=no -t AAAA ntfy.sh; } | awk -v v6="$(ip -6 route show default)" "\$2 == \"IN\" && (v6 != \"\" || \$3 == \"A\") {print \$4}" | sort) && [ -n "$want" ] &&
  got=$(nft -j list set inet agentbox ntfy_dst4; nft -j list set inet agentbox ntfy_dst6) &&
  [ "$(echo "$got" | python3 -c "import json,sys; d=sys.stdin.read().replace(\"}{\",\"}\n{\"); print(\"\n\".join(sorted(e[\"elem\"][\"val\"][\"concat\"][0] for l in d.splitlines() for o in json.loads(l)[\"nftables\"] if \"set\" in o for e in o[\"set\"].get(\"elem\",[]) if e[\"elem\"][\"val\"][\"concat\"][1]==443 and e[\"elem\"][\"timeout\"]==600)))")" = "$want" ]'
ncheck "_ntfy reaches ntfy.sh:443 through ntfy_dst" 'runuser -u _ntfy -- curl -s -m 10 -o /dev/null https://ntfy.sh/v1/health'
check "_ntfy can't reach any other host (1.1.1.1:443)" '! runuser -u _ntfy -- curl -s -m 5 -o /dev/null https://1.1.1.1/'
check "fwcheck passes" '$A fwcheck'
nft add element inet agentbox ntfy_dst4 "{ 1.1.1.1 . 443 timeout 10m }"
check "a ntfy_dst element rootd didn't add: fwcheck fails" '! $A fwcheck 2>&1 && $A fwcheck 2>&1 | grep -q "set ntfy_dst4: element 1.1.1.1 . 443 is not an unexpired rootd answer"'
check "  ... and the agent unit can't start" '! systemctl restart agentbox-agent-stub'
nft delete element inet agentbox ntfy_dst4 "{ 1.1.1.1 . 443 }"; systemctl reset-failed
check "  ... removed: the agent unit starts" 'systemctl restart agentbox-agent-stub'
mkdir -p /run/systemd/system/ntfy.service.d && printf "[Service]\nUser=nobody\n" > /run/systemd/system/ntfy.service.d/90-gate.conf && systemctl daemon-reload
check "ntfy's unit as uid nobody: fwcheck fails" '$A fwcheck 2>&1 | grep -q "ntfy.service runs as user \"nobody\", not _ntfy"'
check "  ... and the agent unit can't start" '! systemctl restart agentbox-agent-stub'
check "  ... and ntfy itself can't start" '! systemctl restart ntfy && [ "$(systemctl show -P MainPID ntfy)" = 0 ]'
rm /run/systemd/system/ntfy.service.d/90-gate.conf; systemctl daemon-reload; systemctl reset-failed
check "  ... back to _ntfy: ntfy and the agent unit start" 'systemctl restart ntfy && systemctl restart agentbox-agent-stub'
# #220: Debian's later unit sets PrivateTmp=yes, the host's /var/tmp on the pool; a package upgrade must not bring it in
printf "[Service]\nPrivateTmp=yes\n" > /run/systemd/system/ntfy.service.d/90-gate.conf && systemctl daemon-reload
check "#220 ntfy's unit with PrivateTmp=yes: fwcheck fails" '$A fwcheck 2>&1 | grep -q "ntfy.service has PrivateTmpEx=.*, not disconnected"'
check "  ... and the agent unit can't start" '! systemctl restart agentbox-agent-stub'
check "  ... and ntfy itself can't start" '! systemctl restart ntfy && [ "$(systemctl show -P MainPID ntfy)" = 0 ]'
rm /run/systemd/system/ntfy.service.d/90-gate.conf; systemctl daemon-reload; systemctl reset-failed
check "  ... back to disconnected: ntfy and the agent unit start" 'systemctl restart ntfy && systemctl restart agentbox-agent-stub'
# #220: an alert ntfy can't take waits in rootd.db's outbox. The health timer stays off, so only this repair alerts.
systemctl stop agentbox-health.timer
for i in $(seq 120); do [ "$(systemctl show -P ActiveState agentbox-health.service)" != activating ] && break; sleep 1; done
systemctl stop ntfy.service; t0=$(date +%s); sleep 1
outbox() { python3 -c "import sqlite3; print(sqlite3.connect(\"file:$M/rootd.db?mode=ro\", uri=True).execute(\"select count(*) from alert_outbox\").fetchone()[0])"; }
fwalerts() { python3 -c "import sqlite3; print(sqlite3.connect(\"file:/var/lib/ntfy/cache.db?mode=ro\", uri=True).execute(\"select count(*) from messages where topic=\x27$(cat $M/control/ntfy/alerts.topic)\x27 and title=\x27agentbox: firewall\x27 and time >= $t0\").fetchone()[0])"; }
check "#220 ntfy stopped, the ruleset flushed: fwcheck --repair can't send its alert, so it queues it in rootd.db" 'nft flush ruleset && $A fwcheck --repair > /tmp/gate-q.log 2>&1; cat /tmp/gate-q.log;
  grep -q "agentbox: alert not sent: .*; queued for rootd to send: the firewall was altered at runtime" /tmp/gate-q.log && grep -q "agentbox: firewall restored" /tmp/gate-q.log'
check "  ... the repair restarted rootd and started ntfy, and rootd sent the alert: once in ntfy's cache, the outbox empty" 'systemctl is-active -q ntfy &&
  for i in $(seq 30); do [ "$(fwalerts)" = 1 ] && [ "$(outbox)" = 0 ] && break; sleep 1; done; echo "ntfy has $(fwalerts), the outbox $(outbox)";
  [ "$(fwalerts)" = 1 ] && [ "$(outbox)" = 0 ] && journalctl -u agentbox-rootd -o cat --since @$t0 | grep -q "alert sent: the firewall was altered at runtime"'
# #473: the topic is the secret half of the hash ntfy.sh publishes for each alert, so no failed send's line names it
check "#473 fwcheck's failed send, and rootd's and agentbox-health's journals since ntfy stopped, hold no part of the alert topic" 'tp=$(cut -c17- $M/control/ntfy/alerts.topic) &&
  [ ${#tp} = 26 ] && grep -q "alert not sent: " /tmp/gate-q.log && ! grep -qF "$tp" /tmp/gate-q.log && ! journalctl -u agentbox-rootd -u agentbox-health --since @$t0 -o cat | grep -qF "$tp"'
# #257: each rootd restart restarts ntfy (Requires=). systemd's default start limit, 5 starts in 10 s, left ntfy failed
# at the 6th, and alerts waited in rootd.db until a reboot. reset-failed starts ntfy's count from 0. The stand-in keeps
# that limit, which an agent's user@ drop-in no longer has (#409), so it sits the restarts out.
check "#257 ntfy has no start limit, and restarts 2 s after a failure" '[ "$(systemctl show -P StartLimitIntervalUSec ntfy)" = 0 ] && [ "$(systemctl show -P RestartUSec ntfy)" = 2s ]'
systemctl stop agentbox-agent-stub; systemctl reset-failed ntfy
check "  ... 8 rootd restarts in a row, the first 6 within 10 s: ntfy is up after them" 't1=$(date +%s%N); for i in $(seq 8); do
  systemctl restart agentbox-rootd.service || exit 1; [ $i != 6 ] || t6=$(date +%s%N); done; echo "6 restarts in $(( (t6 - t1) / 1000000 )) ms"
  for i in $(seq 50); do systemctl is-active -q ntfy && break; sleep 0.2; done; systemctl show -p ActiveState -p Result ntfy
  [ $((t6 - t1)) -lt 10000000000 ] && systemctl is-active -q ntfy'
# an alert in rootd.db's outbox, as fwcheck or agentbox os leave one that ntfy didn't take (rootd.QueueAlert)
queue_alert() { python3 -c "import sqlite3,time; c=sqlite3.connect(\"$M/rootd.db\", timeout=10); c.execute(\"insert into alert_outbox(title, msg, queued_at) values (?, ?, ?)\", (\"agentbox: gate\", \"queued after 8 rootd restarts\", int(time.time() * 1000))); c.commit()"; }
gatealerts() { python3 -c "import sqlite3; print(sqlite3.connect(\"file:/var/lib/ntfy/cache.db?mode=ro\", uri=True).execute(\"select count(*) from messages where topic=\x27$(cat $M/control/ntfy/alerts.topic)\x27 and title=\x27agentbox: gate\x27 and time >= $t0\").fetchone()[0])"; }
check "  ... and rootd sends an alert queued in rootd.db after them: once in ntfy's cache, the outbox empty" 'queue_alert &&
  for i in $(seq 30); do [ "$(gatealerts)" = 1 ] && [ "$(outbox)" = 0 ] && break; sleep 1; done; echo "ntfy has $(gatealerts), the outbox $(outbox)"
  [ "$(gatealerts)" = 1 ] && [ "$(outbox)" = 0 ]'
# #473: ntfy names the alert topic in its warning for a poll request that fails (topic=), and more users read the
# journal than the topic file. The drop-in has journald discard each ntfy line that names an alert topic; ntfy's lines
# on other topics stay. ntfy.sh in /etc/hosts as 192.0.2.1, which nft drops for _ntfy, fails each poll request after
# ntfy's 10 s client timeout; rootd's refresh never reads /etc/hosts. A restart first drops ntfy's kept-alive
# connection to ntfy.sh, which a poll request would reuse.
tp=$(cat $M/control/ntfy/alerts.topic)
pollwarn() { journalctl -u ntfy --since "@$1" -o cat | grep -F "Unable to publish poll request"; }
check "#473 the drop-in has journald discard ntfy's lines that name an alert topic" 'systemctl show -P LogFilterPatterns ntfy | grep -qF "agentbox-alerts-[A-Z2-7]{26}"'
echo "192.0.2.1 ntfy.sh # gate-473" >> /etc/hosts; systemctl restart ntfy; ntfyup; t4=$(date +%s); sleep 1
check "  ... with ntfy.sh dropped, publishes on the alert topic and on agentbox-gate both fail their poll request: ntfy logs the warning for agentbox-gate, and no line with the alert topic" '
  [ "$(c -H "Authorization: Bearer $T" -d gate-473 http://localhost/$tp)" = 200 ] && [ "$(c -H "Authorization: Bearer $T" -d gate-473 http://localhost/agentbox-gate)" = 200 ] &&
  for i in $(seq 30); do pollwarn $t4 | grep -qF "topic=agentbox-gate" && break; sleep 1; done; sleep 2; pollwarn $t4; pollwarn $t4 | grep -qF "topic=agentbox-gate" &&
  ! journalctl -u ntfy --since "@$t4" -o cat | grep -qF "${tp#agentbox-alerts-}"'
mkdir -p /run/systemd/system/ntfy.service.d && printf "[Service]\nLogFilterPatterns=\n" > /run/systemd/system/ntfy.service.d/90-gate.conf
systemctl daemon-reload; systemctl restart ntfy; ntfyup; t5=$(date +%s); sleep 1
check "  ... with that filter reset by a runtime drop-in, the same publish on the alert topic logs a warning that names the topic" '[ -z "$(systemctl show -P LogFilterPatterns ntfy)" ] &&
  [ "$(c -H "Authorization: Bearer $T" -d gate-473 http://localhost/$tp)" = 200 ] &&
  for i in $(seq 30); do pollwarn $t5 | grep -qF "topic=$tp" && break; sleep 1; done; pollwarn $t5 | grep -qF "topic=$tp"'
rm /run/systemd/system/ntfy.service.d/90-gate.conf; sed -i "/ # gate-473$/d" /etc/hosts; systemctl daemon-reload; systemctl restart ntfy
check "  ... the drop-in's filter back, ntfy runs and fwcheck passes" 'ntfyup && systemctl show -P LogFilterPatterns ntfy | grep -qF "agentbox-alerts-" && systemctl is-active -q ntfy && $A fwcheck'
systemctl start agentbox-agent-stub
systemctl start agentbox-health.timer
check "no failed units" '[ -z "$(systemctl --failed --no-legend --plain)" ]'
echo "fails=$fails"
EOF
  ;;
cas)
  up
  { printf '%s\n' "$PRELUDE"; cat <<'EOF'; } | guest
sql() { python3 - "$@" <<'PY'
import sqlite3, sys
c = sqlite3.connect("/var/lib/agentbox/rootd.db", timeout=30)
r = c.execute(sys.argv[1], sys.argv[2:]).fetchall()
c.commit()
for row in r:
    print(*row)
PY
}
check "#738 rootd.db has STRICT cas, cas_refs and cas_reservations, and the pending_cas trigger on pending" '
  [ "$(sql "select count(*) from sqlite_master where type=? and name in (?, ?, ?) and sql like ?" table cas cas_refs cas_reservations "%STRICT")" = 3 ] &&
  [ "$(sql "select tbl_name from sqlite_master where type=? and name=?" trigger pending_cas)" = pending ]'
check "#738 cas/ is root:root 0700, with .stage, ctx, debs and files" '[ "$(stat -c "%U:%G %a" $M/cas)" = "root:root 700" ] &&
  for d in .stage ctx debs files; do [ -d $M/cas/$d ] || exit 1; done'
C=$(qid $M/cas)
check "#738 os-25: cas/'s limit is 10% of the pool ($((S / 10)))" '[ "$(qg $C max_exclusive)" = $((S / 10)) ]'
printf 'cas.max_bytes = 1073741824\n' > /tmp/gate-cas.toml
check "  ... 1 GiB after agentbox budget set with cas.max_bytes" '$A budget set --file /tmp/gate-cas.toml && [ "$(qg $C max_exclusive)" = 1073741824 ]'
check "  ... and still 1 GiB after reconcile" '$A reconcile && [ "$(qg $C max_exclusive)" = 1073741824 ]'
check "#738 a root writer filling cas/.stage gets EDQUOT at the 1 GiB limit" 'e=$(dd if=/dev/urandom of=$M/cas/.stage/gate-fill bs=1M count=1300 conv=fsync 2>&1)
  echo "$e" | grep -aq "Disk quota exceeded" && [ $(stat -c %s $M/cas/.stage/gate-fill) -le $((1 << 30)) ]'
check "  ... while control state outside 2/0 still writes 100 MiB" 'mkdir -p $M/audit && dd if=/dev/urandom of=$M/audit/gate-cas bs=1M count=100 conv=fsync &&
  [ $(stat -c %s $M/audit/gate-cas) = $((100 << 20)) ]'
rm -f $M/cas/.stage/gate-fill $M/audit/gate-cas; btrfs filesystem sync $M
# orphans: each kind the sweep drops, an untracked plan dir in debs/ among them (#739)
D1=$(printf o1 | sha256sum | cut -c1-64) D2=$(printf o2 | sha256sum | cut -c1-64) D3=$(printf o3 | sha256sum | cut -c1-64)
D4=$(printf o4 | sha256sum | cut -c1-64) DP=$(printf plan | sha256sum | cut -c1-64) H=pnd_0GATE000000000000000000000
# plant: each orphan is made whole in cas/gate-plant, a name the sweep leaves alone, then renamed into place, so a sweep
# tick between two steps can't make a step fail; the rows go in after their objects
plant() {
  T=$M/cas/gate-plant && rm -rf $T && mkdir -p $T/d1/d $T/d3 $T/st/x && echo x > $T/d1/d/f && echo y > $T/d2 && echo z > $T/d3/f &&
  mkdir -p $M/cas/debs/$DP/debs && echo "{}" > $M/cas/debs/$DP/plan.json &&
  mv $T/d1 $M/cas/ctx/$D1 && mv $T/d2 $M/cas/files/$D2 && mv $T/st $M/cas/.stage/${H}.t && mv $T/d3 $M/cas/ctx/$D3 && rmdir $T &&
  sql "insert or ignore into cas values(?, ?, 2, 1)" ctx $D3 >/dev/null && sql "insert or ignore into cas_refs values(?, ?, ?)" ctx $D3 $H >/dev/null &&
  sql "insert or ignore into cas_reservations values(?, ?, ?, 5, 1)" $H debs gate >/dev/null &&
  sql "insert or ignore into cas values(?, ?, 3, 1)" file $D4 >/dev/null
}
# gone: no orphan, staging leftover, untracked plan dir, dangling ref or reservation, or object of either is left
gone() { [ ! -e $M/cas/ctx/$D1 ] && [ ! -e $M/cas/files/$D2 ] && [ ! -e $M/cas/.stage/${H}.t ] && [ ! -e $M/cas/ctx/$D3 ] &&
  [ "$(sql "select (select count(*) from cas_refs where holder=?) + (select count(*) from cas_reservations where holder=?) + (select count(*) from cas where digest in (?, ?))" $H $H $D3 $D4)" = 0 ] &&
  [ ! -e $M/cas/debs/$DP ]; }
check "#738 planted orphans: an object no row names in ctx/ and files/, a staging leftover, a pnd_ ref and reservation with no row, a row with no object, and an untracked plan dir in debs/ (#739)" 'plant'
check "  ... rootd's start sweeps them, the plan dir in debs/ too" 'systemctl restart agentbox-rootd.service && systemctl is-active -q agentbox-rootd && gone'
RS=/run/systemd/system/agentbox-rootd.service.d
mkdir -p $RS && printf '[Service]\nExecStart=\nExecStart=%s rootd --sweep-interval 5s\n' $A > $RS/50-gate-cas.conf && systemctl daemon-reload
check "  ... rootd with a 5 s sweep" 'systemctl restart agentbox-rootd.service && systemctl is-active -q agentbox-rootd && systemctl show -P ExecStart agentbox-rootd.service | grep -q "sweep-interval 5s"'
check "  ... orphans planted while it runs go at its next sweep tick, the plan dir too" 'plant || exit 1; for i in $(seq 30); do gone && break; sleep 1; done; gone'
rm -f $RS/50-gate-cas.conf; systemctl daemon-reload; systemctl restart agentbox-rootd.service ntfy.service
rm -rf $M/cas/debs/$DP
printf '' > /tmp/gate-cas.toml
check "the budgets back to their defaults: cas/ at 10% of the pool again" '$A budget set --file /tmp/gate-cas.toml && [ "$(qg $C max_exclusive)" = $((S / 10)) ]'
check "no failed units" '[ -z "$(systemctl --failed --no-legend --plain)" ]'
echo "fails=$fails"
EOF
  ;;
*) die "unknown scenario $s (install, quota, ntfy or cas)" ;;
esac; done
# the stand-in goes back off at boot, as shipped: a gate run next on this disk crashes rootd on purpose
echo 'rm -f /etc/systemd/system/multi-user.target.wants/agentbox-agent-stub.service; systemctl poweroff' | root >/dev/null 2>&1 || :
while running; do sleep 2; done # a gate run next on this disk must not find the box still shutting down
# a FAIL first: the checks that need ntfy.sh print ENV without it, so every FAIL is the code's (#529)
grep -q '^[0-9:]* FAIL' "$OUT" && { echo "quota-ntfy gate: FAIL; see $OUT"; exit 1; }
grep -q 'ABORT' "$OUT" && exit 1
env3
echo "quota-ntfy gate: all checks passed"
