#!/bin/sh
# Task image integrity and config lint gate (issues #102 and #109; ARCHITECTURE.md §4.2), and the image bases gate
# (#173, §5.3), on the local QEMU VM, UEFI, none mode, through the real rootd, agentboxd and auditd and podman.
#   hack/image-gate.sh [install|checks|bases|hub ...]   default: install checks, in order
# install  hack/gate.sh none: the unattended install and the release pipeline, so the task image and SHA256SUMS
#          reach the box inside the signed release (install.sh).
# checks   The release's task image is the one SHA256SUMS names, the same bytes the fixture tool rebuilds; a task
#          loads it into the agent's podman under its config digest, and the agent's user manager has podman
#          auto-update masked. A running task's container was created with --user=<uid>:<gid>, as podman's create
#          command shows. Then the release's image is swapped, by bind mounts over the release's file and its
#          SHA256SUMS, for each fixture of hack/image-fixtures, each in a fresh agent podman after a rootd restart:
#          - a byte appended, SHA256SUMS kept: refused IMAGE_RELEASE_SHA256;
#          - the release's index, manifest and config with other layer bytes under the pinned layer digest (the
#            GHSA-pggw-qqjf-6cxw shape): refused IMAGE_BLOB_MISMATCH;
#          - an Env entry with no '=', an io.containers.autoupdate label, a WORKDIR through a symlink, a WORKDIR
#            that is a hard link to a symlink, a USER (tasks run keep-id) and a checkpoint label: refused IMAGE_ENV,
#            IMAGE_AUTOUPDATE_LABEL, IMAGE_WORKDIR (both), IMAGE_USER and IMAGE_CHECKPOINT.
#          Each refusal is the typed task.start reply (reason image_refused, the code), the task never runs, and the
#          agent's podman holds no image afterwards: nothing reached podman load. With the release's image back, a
#          task runs again under the same image ID.
# bases    hack/image-gate/registry on the VM's loopback (its certificate added to the VM's roots) and rootd with
#          AGENTBOX_TEST_REGISTRY admitting it. app base add of its good base pulls in an osbuild-pull@ unit, which runs
#          as agentbox-pull in a pull dir only it owns; rootd keeps data/images/bases/<hex>.tar root 0444 with its config
#          digest beside it, and podman loads the archive under that digest. The #173 gate: other bytes under a pinned
#          layer digest and layers that miss the config's diff_ids are refused IMAGE_BLOB_MISMATCH, an ONBUILD
#          IMAGE_CONFIG and a label podman acts on IMAGE_LABEL, the last two before any layer is asked for, and a layer
#          whose whiteout names no entry (etc/.wh., CVE-2026-79699, #816) or whose root is a file (/., #873)
#          IMAGE_LAYER_NAME once fetched; a Docker v2
#          manifest, a zstd layer and an index over 1 MiB are refused before any blob; a layer redirected to http:// or
#          to 127.0.0.2, and a token realm over http:// or on 127.0.0.2, fail with the registry on 127.0.0.2 never
#          asked. None of them leaves an archive, a list line or a pull dir. A rootd restart mid-pull stops the unit and
#          leaves nothing. From inside a unit with the pull's properties, rootd-admin.sock and /run/systemd/private
#          refuse it, agentbox's state is out of view, and 127.0.0.2 and approvald's port are unreachable while the gate
#          registry answers; an io_uring_setup call ends with SIGSYS there, as io_uring makes sockets that the unit's
#          limit on socket() never sees (#876), and returns outside it. With the gate registry stopped, 20 pulls of the
#          good base fail, and systemctl --failed, asked all the while, never lists a unit, while it lists at least one
#          of 20 units that fail; app base add, app base list and the unit's journal each say why (#919). The release's
#          own base can't be removed; the good one can, and its archive goes.
# hub      within 5 min of the boot after install, the release's own base, pulled from Docker Hub, is ready, its
#          config the pinned index's for the box's architecture, and podman loads it; with its archive gone, a rootd restart
#          pulls it again within 5 min. Needs the internet.
# PASS/FAIL lines go to .vm/image-gate.txt, command output to .vm/image-gate.log; exit 1 on any FAIL.
# AGENTBOX_VM_ID and AGENTBOX_ISO_DIR pass through to vm.sh and gate.sh. Test VMs only (password "x").
set -eu
ROOT=$(cd "$(dirname "$0")/.." && pwd)
cd "$ROOT"
VM="$ROOT/.vm"
[ $# -gt 0 ] || set -- install checks
OUT="$VM/image-gate.txt" LOG="$VM/image-gate.log"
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

for s; do case $s in
install)
  hack/gate.sh none >>"$LOG" 2>&1 || die "hack/gate.sh none failed; see $VM/gate-none.txt"
  log "PASS install: hack/gate.sh none (install, release pipeline, firstboot, no failed units)" ;;
checks)
  rm -rf "$VM/image-fixtures"
  go run ./hack/image-fixtures -arch "$(cat "$VM/arch")" -out "$VM/image-fixtures" >>"$LOG" 2>&1 || die "hack/image-fixtures failed"
  up
  tar -C "$VM/image-fixtures" -cf - . | hack/vm.sh ssh 'rm -rf /tmp/ig-fx && mkdir /tmp/ig-fx && tar -C /tmp/ig-fx -xf -' ||
    die "copying the fixtures to the VM failed"
  guest <<'EOF'
fails=0
cd /
check() { if (eval "$2") >>/tmp/ig-check.log 2>&1; then echo "PASS $1"; else echo "FAIL $1"; fails=$((fails+1)); fi; }
B=/var/lib/agentbox/current/bin/agentbox
REL=$(readlink -f /var/lib/agentbox/current)
IMG=$REL/image/task.oci.tar SUMS=$REL/SHA256SUMS NAME=image/linux-$(dpkg --print-architecture)/task.oci.tar
F=/tmp/ig-fx
W=/var/lib/agentbox/data/workspaces/gi
upod() { systemd-run --user -M ag-gi@ --wait --pipe --quiet --collect podman "$@" </dev/null; }
# cfgid ARCHIVE: its config digest, which podman uses as the image ID
cfgid() { python3 -c 'import json,sys,tarfile
t=tarfile.open(sys.argv[1]); r=lambda n: t.extractfile(n).read()
print(json.loads(r("blobs/sha256/"+json.loads(r("index.json"))["manifests"][0]["digest"][7:]))["config"]["digest"][7:])' "$1"; }
sum() { sha256sum < "$1" | cut -d" " -f1; }
field() { $B task list | python3 -c 'import json,sys; t=[x for x in json.load(sys.stdin)["tasks"] if x["task"]==sys.argv[1]]; print(t[0].get(sys.argv[2],"") if t else "")' "$1" "$2"; }
wait_end() { i=0; while [ -z "$(field "$1" end_reason)" ]; do i=$((i+1)); [ $i -lt 300 ] || return 1; sleep 0.2; done; }
# A rootd restart restarts the agent's user manager too (Requires=). The start waits until the user manager is back.
# The 2.5 s pause dates from when the user manager kept systemd's default start limit of 5 starts in 10 s; it has none
# since #409.
restart_rootd() { sleep 2.5; systemctl restart agentbox-rootd.service && systemctl is-active -q agentbox-rootd.service &&
  systemctl start "user@$(id -u ag-gi).service"; }
# empty: the agent's podman answers, and holds no image
empty() { ims=$(upod images -q) && [ -z "$ims" ]; }
# fresh: the agent's podman with no image, and a rootd that has loaded nothing yet
fresh() { upod rmi -a -f >/dev/null 2>&1 || :; empty && restart_rootd; }
# runs: a task completes, as the agent uid, and the agent's podman holds only the image with ID $1
runs() { rm -f $W/ig.uid; echo 'id -u > /workspace/ig.uid' | $B task new --agent gi --cli sh --deadline 2m > /tmp/ig-new &&
  T=$(sed -n 's/.*"task":"\(task_[0-9A-Z]*\)".*/\1/p' /tmp/ig-new) && wait_end $T && [ "$(field $T end_reason)" = completed ] &&
  [ "$(cat $W/ig.uid)" = "$(id -u ag-gi)" ] && [ "$(upod images -q --no-trunc | sed 's/^sha256://' | sort -u)" = "$1" ]; }
# created: a task that waits, its container's create command in /tmp/ig-cmd, then the task stopped. Under keep-id,
# .Config.User reads <uid>:<gid> with or without --user, so only the create command shows the flag (#217).
created() { rm -f $W/ig.up; echo 'touch /workspace/ig.up; sleep 600' | $B task new --agent gi --cli sh --deadline 2m > /tmp/ig-new &&
  T=$(sed -n 's/.*"task":"\(task_[0-9A-Z]*\)".*/\1/p' /tmp/ig-new) && i=0 && until [ -e $W/ig.up ]; do i=$((i+1)); [ $i -lt 300 ] || return 1; sleep 0.2; done &&
  { upod container inspect --format '{{.Config.CreateCommand}}' task-$T > /tmp/ig-cmd; r=$?; $B task stop --task $T && wait_end $T && return $r; }; }
# swap FILE: FILE in place of the release's task image, and SHA256SUMS naming it unless $2 = keep
swap() { cp $SUMS /tmp/ig-sums; [ "${2:-}" = keep ] || awk -v n=$NAME -v s=$(sum "$1") '$2 == n {$1 = s} {print $1 "  " $2}' $SUMS > /tmp/ig-sums
  mount --bind "$1" $IMG && mount --bind /tmp/ig-sums $SUMS; }
unswap() { umount $SUMS 2>/dev/null; umount $IMG 2>/dev/null; :; }
# refused CODE: task.start's reply is image_refused with CODE, no task runs, and nothing reached podman load
refused() { rm -f $W/ig.uid; echo 'id -u > /workspace/ig.uid' | $B task new --agent gi --cli sh --deadline 2m > /tmp/ig-new 2>&1; cat /tmp/ig-new
  grep -q '"reason":"image_refused"' /tmp/ig-new && grep -q "\"code\":\"$1\"" /tmp/ig-new && sleep 1 && [ ! -e $W/ig.uid ] &&
  empty && journalctl -u agentbox-rootd.service --since "-60s" | grep -q "$1"; }

mkdir -p /run/systemd/system/agentboxd.service.d && printf '[Service]\nEnvironment=AGENTBOX_TEST_CLI=sh\n' > /run/systemd/system/agentboxd.service.d/50-ig.conf
systemctl daemon-reload && systemctl restart agentboxd.service
check "agent add gi, and its user manager runs" '{ $B agent add --name gi || $B agent list | grep -q "\"name\":\"gi\""; } && U=$(id -u ag-gi) &&
  i=0; until systemctl is-active -q user@$U.service; do i=$((i+1)); [ $i -lt 50 ] || exit 1; sleep 0.2; done'
find $W -mindepth 1 -delete 2>/dev/null || :
GOOD=$(cfgid $IMG)
check "the release ships the task image under the sha256 its SHA256SUMS names (#102)" '[ -n "$GOOD" ] && [ "$(sum $IMG)" = "$(awk -v n=$NAME "\$2 == n {print \$1}" $SUMS)" ]'
check "  ... the same bytes hack/image-fixtures rebuilds from the source (task.Archive)" 'cmp $IMG $F/good.oci.tar'
check "podman auto-update is masked in the agent's user manager (#109)" '[ "$(systemctl --user -M ag-gi@ is-enabled podman-auto-update.timer)" = masked ] &&
  [ "$(systemctl --user -M ag-gi@ is-enabled podman-auto-update.service)" = masked ]'
check "a task loads the release's image and runs as the agent uid; its podman image ID is the archive's config digest" 'fresh && runs $GOOD'
check "  ... named localhost/agentbox-task:<tag> on that ID" '[ "$(upod image inspect --format "{{.Id}}" "$(upod images --format "{{.Repository}}:{{.Tag}}" | grep agentbox-task)")" = $GOOD ]'
check "a task's container is created with --user=<the agent's uid>:<gid>, so no image USER applies under keep-id (#217)" 'created &&
  grep -q -- " --user=$(id -u ag-gi):$(id -g ag-gi) " /tmp/ig-cmd'

cp $IMG /tmp/ig-plus1 && printf x >> /tmp/ig-plus1
check "a byte appended to the release's task image, SHA256SUMS unchanged: refused IMAGE_RELEASE_SHA256" 'fresh && swap /tmp/ig-plus1 keep && refused IMAGE_RELEASE_SHA256'
unswap
for f in blob:IMAGE_BLOB_MISMATCH env:IMAGE_ENV autoupdate:IMAGE_AUTOUPDATE_LABEL workdir:IMAGE_WORKDIR hardlink:IMAGE_WORKDIR user:IMAGE_USER checkpoint:IMAGE_CHECKPOINT; do
  n=${f%%:*} c=${f#*:}
  check "fixture $n, SHA256SUMS naming it: refused $c before podman load" 'fresh && swap $F/$n.oci.tar && refused $c'
  unswap
done
check "the release's image back: a task runs again under the same image ID" 'mountpoint -q $IMG && exit 1; fresh && runs $GOOD'
rm -f /run/systemd/system/agentboxd.service.d/50-ig.conf && systemctl daemon-reload
check "no failed units" '[ -z "$(systemctl --failed --no-legend --plain)" ]'
echo "fails=$fails"
EOF
  ;;
bases)
  GOOS=linux GOARCH="$(cat "$VM/arch")" CGO_ENABLED=0 go build -o "$VM/ig-registry" ./hack/image-gate/registry >>"$LOG" 2>&1 || die "building the gate registry failed"
  up
  hack/vm.sh ssh 'cat > /tmp/ig-registry && chmod 0755 /tmp/ig-registry' < "$VM/ig-registry" || die "copying the gate registry to the VM failed"
  guest <<'EOF'
fails=0
cd /
check() { if (eval "$2") >>/tmp/ig-check.log 2>&1; then echo "PASS $1"; else echo "FAIL $1"; fails=$((fails+1)); fi; }
B=/var/lib/agentbox/current/bin/agentbox
IMG=/var/lib/agentbox/data/images LIST=/var/lib/agentbox/control/apps/bases.list
REG=127.0.0.1:5443 R=/run/ig-reg P=/run/ig-probe.py
REL=docker.io/library/ubuntu:26.04@sha256:d66b366dac61b575bee2aef07e9c26e8070096fbe84a3d4d3eb0da069b5d76db
ref() { awk -v n="$1" '$1 == n {print $2}' $R/refs; }
hexof() { ref "$1" | sed 's/.*@sha256://'; }
# blobs N: the registry's blob requests for repo N; layer N: those for its layer
blobs() { grep -c "^/v2/gate/$1/blobs/" $R/requests || :; }
layer() { grep -c "^/v2/gate/$1/blobs/$(awk -v n="$1-layer" '$1 == n {print $2}' $R/refs)\$" $R/requests || :; }
# state REF [KEY]: its state in app base list, or what the list gives for KEY
state() { $B app base list | python3 -c 'import json,sys
b=[x for x in json.load(sys.stdin)["bases"] if x["ref"]==sys.argv[1]]; print(b[0].get(sys.argv[2],"") if b else "unlisted")' "$1" "${2:-state}"; }
add() { $B app base add "$(ref "$1")" > /tmp/ig-add 2>&1; r=$?; cat /tmp/ig-add; return $r; }
# none N: no archive or list line of repo N, no pull dir and no half-written archive left
none() { [ ! -e "$IMG/bases/$(hexof "$1").tar" ] && [ ! -e "$IMG/bases/$(hexof "$1").config" ] && ! grep -qF "gate/$1:" $LIST &&
  [ -z "$(ls -A $IMG/pull)" ] && ! ls -A $IMG/bases | grep -q '^\.new-'; }
# refused N CODE: app base add of repo N fails with CODE, and leaves nothing
refused() { ! add "$1" && grep -q "\"code\":\"$2\"" /tmp/ig-add && none "$1"; }
# unitlog SINCE: the pull units' journal since then, where a pull's own error goes
unitlog() { journalctl -q -u 'osbuild-pull@*' --since "$1"; }
# fail20 CMD: 20 runs of CMD, each of which fails; /tmp/ig-listed gets what systemctl --failed, run over and over, listed
fail20() { touch /run/ig-loop; while [ -e /run/ig-loop ]; do systemctl --failed --no-legend --plain; done > /tmp/ig-listed & l=$! k=0
  for i in $(seq 20); do "$@" || k=$((k+1)); done; rm /run/ig-loop; wait $l; echo "$k failed, listed: $(sort /tmp/ig-listed | uniq -c)"; [ $k = 20 ]; }
# inpull: the probe below in a unit with an osbuild-pull@ unit's properties, the gate registry admitted
inpull() { $B osbuild pull --props --test-registry $REG > /tmp/ig-props || return 1
  set --; while IFS= read -r p; do set -- "$@" -p "$p"; done < /tmp/ig-props
  systemd-run --wait --pipe --quiet --collect "$@" /usr/bin/python3 -I $P; }
cat > $P <<'PY'
import ctypes, os, pwd, signal, socket
print("user", pwd.getpwuid(os.getuid()).pw_name)
for p in ["/run/agentbox-rootd/rootd-admin.sock", "/run/systemd/private"]:
    try:
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM); s.connect(p); print("connected", p)
    except OSError as e:
        print("refused", p, e.errno)
for d in ["/var/lib/agentbox/control", "/run/agentbox-rootd"]:
    try:
        os.listdir(d); print("listed", d)
    except OSError as e:
        print("refused", d, e.errno)
for h, port in [("127.0.0.2", 5443), ("127.0.0.1", 43100), ("127.0.0.1", 5443)]:
    try:
        socket.create_connection((h, port), timeout=3).close(); print("connected", h, port)
    except OSError:
        print("refused", h, port)
pid = os.fork()
if pid == 0:
    ctypes.CDLL(None).syscall(425, 1, None)  # io_uring_setup, on arm64 and amd64
    os._exit(0)
st = os.waitpid(pid, 0)[1]
print("io_uring", "SIGSYS" if os.WIFSIGNALED(st) and os.WTERMSIG(st) == signal.SIGSYS else "status %d" % st)
PY
chmod 0644 $P
# the gate registry, its certificate in the VM's roots
systemctl stop ig-registry.service 2>/dev/null
rm -rf $R
systemd-run --unit=ig-registry --collect /tmp/ig-registry -addr $REG -dir $R -arch "$(dpkg --print-architecture)"
i=0; until [ -s $R/refs ]; do i=$((i+1)); [ $i -lt 150 ] || break; sleep 0.2; done
cp $R/ca.pem /usr/local/share/ca-certificates/ig-gate.crt && update-ca-certificates >/dev/null 2>&1
# rootd admits it. rootd pulls the release's base from Docker Hub at each start, under the lock an add takes, so the
# checks start once that pull has ended.
mkdir -p /run/systemd/system/agentbox-rootd.service.d
printf '[Service]\nEnvironment=AGENTBOX_TEST_REGISTRY=%s\n' $REG > /run/systemd/system/agentbox-rootd.service.d/50-ig.conf
systemctl daemon-reload && systemctl restart agentbox-rootd.service
i=0; until s=$(state "$REL") && [ "$s" != pulling ] && [ "$s" != missing ]; do i=$((i+1)); [ $i -lt 600 ] || break; sleep 1; done
echo "the release's base: $(state "$REL") after $i s"
check "the gate registry answers over TLS from the VM's roots, and rootd runs with AGENTBOX_TEST_REGISTRY=$REG" '
  [ -s $R/refs ] && curl -sf https://$REG/token >/dev/null && systemctl show -p Environment agentbox-rootd.service | grep -q "AGENTBOX_TEST_REGISTRY=$REG"'
check "a good base from the gate registry: app base add pulls it in an osbuild-pull@ unit, and it is ready" '
  add good && grep -q "\"state\":\"ready\"" /tmp/ig-add && [ "$(state "$(ref good)")" = ready ]'
G=$(hexof good)
check "  ... rootd wrote data/images/bases/<hex>.tar and its config digest beside it, root 0444, and bases.list names it" '
  [ "$(stat -c "%U %a %F" $IMG/bases/$G.tar)" = "root 444 regular file" ] && [ "$(stat -c "%U %a" $IMG/bases/$G.config)" = "root 444" ] &&
  grep -qx "sha256:[0-9a-f]\{64\}" $IMG/bases/$G.config && grep -qxF "$(ref good)" $LIST && [ -z "$(ls -A $IMG/pull)" ] &&
  [ "$(stat -c "%U %a" $IMG/bases $IMG/pull | sort -u)" = "root 700" ]'
check "  ... podman loads the archive under that config digest" 'rm -rf /tmp/ig-store /tmp/ig-run
  p="podman --root /tmp/ig-store --runroot /tmp/ig-run"; $p load -q -i $IMG/bases/$G.tar &&
  [ "sha256:$($p image inspect --format "{{.Id}}" localhost/agentbox-base:$(echo $G | cut -c1-16))" = "$(cat $IMG/bases/$G.config)" ]'
check "  ... the pull took an anonymous token from the registry's realm and named every manifest and blob by digest, never the tag" '
  grep -qx /token $R/requests && ! grep "^/v2/" $R/requests | grep -qv "/sha256:[0-9a-f]\{64\}\$"'
for f in swapped:IMAGE_BLOB_MISMATCH diffids:IMAGE_BLOB_MISMATCH onbuild:IMAGE_CONFIG label:IMAGE_LABEL; do
  n=${f%%:*} c=${f#*:}
  check "$n: refused $c, with no archive, list line or pull dir left (#173)" 'refused $n $c'
done
check "  ... onbuild and label: refused before any layer was asked for" '[ "$(layer onbuild)" = 0 ] && [ "$(layer label)" = 0 ]'
check "whiteout: a layer whose whiteout names no entry is refused IMAGE_LAYER_NAME once fetched, with nothing left (#816)" '
  refused whiteout IMAGE_LAYER_NAME && [ "$(layer whiteout)" -gt 0 ]'
check "rootfile: a layer with a file at its root is refused IMAGE_LAYER_NAME once fetched, with nothing left (#873)" '
  refused rootfile IMAGE_LAYER_NAME && [ "$(layer rootfile)" -gt 0 ]'
for n in dockerv2 zstd big; do
  check "$n: refused IMAGE_BAD_ARCHIVE before any blob was asked for" 'refused $n IMAGE_BAD_ARCHIVE && [ "$(blobs $n)" = 0 ]'
done
for f in "httpredir:https only" "privredir:private range" "realmhttp:not an https URL" "realmpriv:private range"; do
  n=${f%%:*} w=${f#*:}
  check "$n: fails ($w), with nothing kept, and the registry on 127.0.0.2 never asked" 'T0=$(date "+%Y-%m-%d %H:%M:%S"); sleep 1
    ! add $n && none $n && unitlog "$T0" | grep -q "$w" && ! grep -qx /elsewhere $R/requests'
done
check "a restart mid-pull: the slow base's unit runs as agentbox-pull, in a pull dir only that user owns" '
  ( $B app base add "$(ref slow)" > /tmp/ig-slow 2>&1 & ); i=0
  until [ "$(layer slow)" -gt 0 ]; do i=$((i+1)); [ $i -lt 600 ] || exit 1; sleep 0.2; done
  u=$(systemctl list-units --plain --no-legend --state=active "osbuild-pull@*" | awk "{print \$1}") && [ "$(echo "$u" | wc -w)" = 1 ] &&
  [ "$(systemctl show -p User --value "$u")" = agentbox-pull ] && [ "$(stat -c "%U %a" $IMG/pull/*)" = "agentbox-pull 700" ]'
check "  ... rootd restarts: the unit is stopped, its dir and any half-written archive go, and nothing is kept or listed" '
  systemctl restart agentbox-rootd.service && i=0
  until [ -z "$(systemctl list-units --plain --no-legend "osbuild-pull@*")" ] && [ -z "$(ls -A $IMG/pull)" ]; do i=$((i+1)); [ $i -lt 600 ] || exit 1; sleep 0.2; done
  none slow && journalctl -q -u agentbox-rootd.service --since "-5min" | grep -q "half-written archives that an earlier rootd left"'
check "from inside a unit with osbuild-pull@'s properties, as agentbox-pull: rootd-admin.sock and /run/systemd/private refuse it, agentbox's state is out of view, 127.0.0.2 and approvald's port are unreachable, and the gate registry answers" '
  inpull > /tmp/ig-probe.out; cat /tmp/ig-probe.out; grep -qx "user agentbox-pull" /tmp/ig-probe.out &&
  grep -q "^refused /run/agentbox-rootd/rootd-admin.sock" /tmp/ig-probe.out && grep -q "^refused /run/systemd/private" /tmp/ig-probe.out &&
  grep -q "^refused /var/lib/agentbox/control" /tmp/ig-probe.out && grep -q "^refused /run/agentbox-rootd " /tmp/ig-probe.out &&
  grep -qx "refused 127.0.0.2 5443" /tmp/ig-probe.out && grep -qx "refused 127.0.0.1 43100" /tmp/ig-probe.out && grep -qx "connected 127.0.0.1 5443" /tmp/ig-probe.out'
check "  ... an io_uring_setup call ends with SIGSYS there, and returns outside the unit" 'grep -qx "io_uring SIGSYS" /tmp/ig-probe.out && /usr/bin/python3 -I $P | grep -qx "io_uring status 0"'
# #919: the good base's archive goes aside, so that it is pulled again and app base list says how that ended
mkdir -p /run/ig-aside && mv $IMG/bases/$G.tar $IMG/bases/$G.config /run/ig-aside/
systemctl stop ig-registry.service; T0=$(date "+%Y-%m-%d %H:%M:%S"); sleep 1
check "a registry that refuses the connection: app base add fails 20 times, and systemctl --failed, asked all the while, lists no unit (#919)" '
  fail20 add good && [ ! -s /tmp/ig-listed ] && [ -z "$(ls -A $IMG/pull)" ]'
check "  ... it lists at least one of 20 units that fail under systemd-run --wait --collect" 'fail20 systemd-run --wait --quiet --collect false && grep -q "^run-" /tmp/ig-listed'
check "  ... app base add, app base list and the unit's journal each say why the pull failed, and that journal holds no failed unit" '
  w="connection refused"; grep -q "$w" /tmp/ig-add && [ "$(state "$(ref good)")" = failed ] && state "$(ref good)" error | grep "$w" &&
  unitlog "$T0" | grep -q "$w" && ! unitlog "$T0" | grep "Failed with result" && journalctl -q -u "run-*" --since "$T0" | grep -q "Failed with result"'
mv /run/ig-aside/$G.tar /run/ig-aside/$G.config $IMG/bases/ && rmdir /run/ig-aside
check "app base remove keeps the release's own base" '! $B app base remove "$REL" && grep -qxF "$REL" $LIST'
check "app base remove of the good base unlists it, and its archive goes" '$B app base remove "$(ref good)" && ! grep -qF "gate/good:" $LIST &&
  [ ! -e $IMG/bases/$G.tar ] && [ ! -e $IMG/bases/$G.config ]'
rm -f /run/systemd/system/agentbox-rootd.service.d/50-ig.conf /usr/local/share/ca-certificates/ig-gate.crt && update-ca-certificates >/dev/null 2>&1
systemctl daemon-reload && systemctl restart agentbox-rootd.service; systemctl stop ig-registry.service 2>/dev/null
check "no failed units" '[ -z "$(systemctl --failed --no-legend --plain)" ]'
echo "fails=$fails"
EOF
  ;;
hub)
  up
  guest <<'EOF'
fails=0
cd /
check() { if (eval "$2") >>/tmp/ig-check.log 2>&1; then echo "PASS $1"; else echo "FAIL $1"; fails=$((fails+1)); fi; }
B=/var/lib/agentbox/current/bin/agentbox IMG=/var/lib/agentbox/data/images
REL=docker.io/library/ubuntu:26.04@sha256:d66b366dac61b575bee2aef07e9c26e8070096fbe84a3d4d3eb0da069b5d76db
H=d66b366dac61b575bee2aef07e9c26e8070096fbe84a3d4d3eb0da069b5d76db
case $(dpkg --print-architecture) in # the pinned index's config for the box's architecture
arm64) CFG=sha256:bbf0c3acf77c22871590aa7e904b993b20c780696ecf5aa7c04ca1fc0ed1496d ;;
amd64) CFG=sha256:a8acf325a119cb4859b1ceb593341dd917bfdad2114561165e91a607ea2ba0c3 ;;
esac
state() { $B app base list | python3 -c 'import json,sys
b=[x for x in json.load(sys.stdin)["bases"] if x["ref"]==sys.argv[1]]; print(b[0]["state"] if b else "unlisted")' "$1"; }
ready() { i=0; until [ "$(state "$REL")" = ready ]; do i=$((i+1)); [ $i -lt 300 ] || return 1; sleep 1; done; echo "ready after $i s"; }
check "within 5 min of this boot, the release's own base, pulled from Docker Hub, is ready" 'ready'
check "  ... its config digest is the pinned index's config's for the box's architecture, and podman loads it under that digest" '
  [ "$(cat $IMG/bases/$H.config)" = $CFG ] && rm -rf /tmp/ig-store /tmp/ig-run && p="podman --root /tmp/ig-store --runroot /tmp/ig-run" &&
  $p load -q -i $IMG/bases/$H.tar && [ "sha256:$($p image inspect --format "{{.Id}}" localhost/agentbox-base:$(echo $H | cut -c1-16))" = $CFG ]'
check "  ... with its archive gone, a rootd restart pulls it again from Docker Hub within 5 min" '
  rm -f $IMG/bases/$H.tar $IMG/bases/$H.config && systemctl restart agentbox-rootd.service && ready && [ "$(cat $IMG/bases/$H.config)" = $CFG ]'
check "no failed units" '[ -z "$(systemctl --failed --no-legend --plain)" ]'
echo "fails=$fails"
EOF
  ;;
*) die "unknown scenario $s (install, checks, bases or hub)" ;;
esac; done
echo 'systemctl poweroff' | root >/dev/null 2>&1 || :
grep -q '^[0-9:]* FAIL' "$OUT" && { echo "image gate: FAIL; see $OUT"; exit 1; }
grep -q 'ABORT' "$OUT" && exit 1
echo "image gate: all checks passed"
