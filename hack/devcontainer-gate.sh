#!/bin/sh
# Devcontainer gate (#132; ARCHITECTURE.md §4.2) on the local QEMU VM, UEFI, none mode, through the real rootd,
# agentboxd and auditd: an admin imports a devcontainer.json of agent dc's workspace, approver #1, the VM key, signs the
# packages' H on the Mac with ssh-keygen -Y sign, the box adds them to dc's image, and workbench setup runs the commands.
# No test hook is set, so tasks and the setup run as on any box. It needs the internet and takes about 40 minutes.
#   hack/devcontainer-gate.sh [uefi|bios] [install|release|devcontainer ...]   default: install devcontainer
# uefi (default) is the host's arch, bios amd64 (hack/gate.sh's boot modes); only install uses it.
# install       hack/gate.sh none: the unattended install and the release pipeline.
# release       installs this checkout as a new release on the running VM with its own install.sh, for iterating on a box
#               that install made.
# devcontainer  While the box builds its first task image: a file behind a linked .devcontainer or a linked file, one of
#               65 KiB and one with a repeated key are refused, and leave no import and no request; each has a control
#               that is taken. The parse command reads nothing on the host, where it sees a network. Then an import
#               prints the image, the packages, the commands and the pointer of each part it refuses, and nothing of the
#               file ran. The unit that read it was a throwaway user's, with no capability, no network device but lo and
#               no file but its binary. A second import, and a setup, before the signature are import_pending. Signed,
#               the box builds dc's image once; meanwhile a setup is busy. The setup runs the commands that the import
#               printed, though the file is another by then, in a task whose first taint is workbench.setup's, that has
#               no asks and finds the packages. A file whose packages the image has needs no signature, and a command
#               that fails ends its setup. task new still takes no shell. An attach names .devcontainer.json among the
#               changed control paths. agent remove takes the import with it.
# PASS/FAIL lines go to .vm/devcontainer-gate.txt, command output to .vm/devcontainer-gate.log; exit 1 on any FAIL or ABORT.
# AGENTBOX_VM_ID and AGENTBOX_ISO_DIR pass through to vm.sh and gate.sh. Test VMs only (password "x").
set -eu
ROOT=$(cd "$(dirname "$0")/.." && pwd)
cd "$ROOT"
VM="$ROOT/.vm"
BOOT=uefi; case ${1:-} in uefi|bios) BOOT=$1; shift ;; esac
G=none; [ "$BOOT" = uefi ] || G=none-bios # gate.sh writes .vm/gate-$G.txt
[ $# -gt 0 ] || set -- install devcontainer
OUT="$VM/devcontainer-gate.txt" LOG="$VM/devcontainer-gate.log"
N=/var/lib/agentbox/devcontainer-gate # the box half's dir
mkdir -p "$VM"
: > "$OUT"
! command -v caffeinate >/dev/null || { caffeinate -i -w $$ & }
log() { printf '%s %s\n' "$(date +%H:%M:%S)" "$*" | tee -a "$OUT"; }
die() { log "ABORT $*"; exit 1; }
root() { { echo x; cat; } | hack/vm.sh ssh 'sudo -S -p "" sh -s'; } # stdin: a script run as root on the VM
running() { [ -f "$VM/qemu.pid" ] && kill -0 "$(cat "$VM/qemu.pid")" 2>/dev/null; }
# box CMD: CMD as root on the VM, after the box half's helpers; its stdout
box() { printf '%s\n' ". $N/lib.sh" "$1" | root 2>>"$LOG"; }
# vcheck NAME: stdin runs as root on the VM, after the helpers; PASS if it exits 0
vcheck() {
  echo "== $1" >>"$LOG"
  if { echo ". $N/lib.sh"; cat; } | root >>"$LOG" 2>&1; then log "PASS $1"; else log "FAIL $1"; fi
}
# approve: the request that the box noted, signed here and approved through pending approve's stdin
approve() {
  id=$(box "cat \$N/pnd")
  printf %s "$(box "sq 'select h from pending where id=?' $id")" | ssh-keygen -q -Y sign -n agentbox-approve-v1 -f "$VM/id_vm" > "$VM/devcontainer.sig"
  r=$(hack/vm.sh ssh "/var/lib/agentbox/current/bin/agentbox pending approve --id $id" < "$VM/devcontainer.sig" 2>>"$LOG" || :)
  if [ "$r" = '{"ok":true,"state":"approved"}' ]; then log "PASS   ... $id is approved"; else log "FAIL   ... $id is approved: $r"; fi
}

# up: the VM, booted if it is off, with the helpers. rootd builds the task image, which hack/gate.sh keeps it from. dc's
# limit has room for the build of its own image, which a quarter of the VM's disk, the default, has not.
up() {
  running || { hack/vm.sh boot >>"$LOG" 2>&1 & }
  end=$(( $(date +%s) + 900 ))
  until hack/vm.sh ssh true 2>/dev/null; do [ "$(date +%s)" -lt $end ] || die "no SSH (see $VM/boot-*.log)"; sleep 5; done
  root >>"$LOG" 2>&1 <<'EOF' || die "setup failed (see $LOG)"
set -e
timeout 600 systemctl is-system-running --wait || systemctl --failed --no-pager
N=/var/lib/agentbox/devcontainer-gate
mkdir -p $N && chmod 0700 $N
cat > $N/lib.sh <<'LIB'
M=/var/lib/agentbox B=$M/current/bin/agentbox N=$M/devcontainer-gate W=$M/data/workspaces/dc
# db FILE SQL ARGS: the first row of that database's answer, its columns joined by a space
db() { python3 -c "import sqlite3,sys; r=sqlite3.connect(\"file:\"+sys.argv[1]+\"?mode=ro\",uri=True).execute(sys.argv[2],sys.argv[3:]).fetchone(); print(*(r or ()))" "$@"; }
sq() { db $M/rootd.db "$@"; }
# img KEY: that line of agentbox status's image section
img() { $B status 2>/dev/null | awk -v k="  $1: " '/^[^ ]/ {s = $0} s == "image" && index($0, k) == 1 {print substr($0, length(k) + 1)}'; }
# within SECONDS CMD ARGS: until CMD succeeds, for at most SECONDS
within() { e=$(( $(date +%s) + $1 )); shift; until "$@"; do [ "$(date +%s)" -lt $e ] || return 1; sleep 1; done; }
# put PATH: stdin as that file of dc's workspace, written by dc
put() { runuser -u ag-dc -- sh -c 'mkdir -p "$(dirname "$1")" && cat > "$1"' sh "$W/$1"; }
# imp NAME PATH: an import of that file, again every 10 s while it is BUSY: the box reads dc's image or fetches the package
# lists. What it prints lands in $N/NAME.
imp() { i=0; while $B workbench import dc "$2" > $N/$1 2>&1; r=$?; [ $r != 0 ] && grep -q BUSY $N/$1 && [ $i -lt 60 ]; do i=$((i+1)); sleep 10; done; cat $N/$1; return $r; }
# has: how many imports and requests there are; none PATH TEXT: an import of that file is refused with TEXT, and leaves both
has() { sq 'select (select count(*) from workbench_imports), (select count(*) from pending)'; }
none() { was=$(has); ! imp no "$1" && grep -qF "$2" $N/no && [ "$(has)" = "$was" ]; }
row() { sq "select state || ' ' || coalesce(reason, '') || ' ' || coalesce(result, '') from pending where id=?" "$(cat $N/pnd)"; }
over() { case $(row) in pending*|approved*|executing*) return 1 ;; esac; }
# setup: it starts, and its task's id lands in $N/task
setup() { $B workbench setup dc > $N/setup 2>&1; r=$?; cat $N/setup; [ $r = 0 ] && sed -n 's/.*"task":"\(task_[0-9A-Z]*\)".*/\1/p' $N/setup > $N/task && [ -s $N/task ]; }
# held REASON: a setup is refused with it, and starts no task
held() { was=$(sq 'select count(*) from task_registry'); $B workbench setup dc > $N/setup 2>&1; r=$?; cat $N/setup; [ $r != 0 ] && grep -q "\"reason\":\"$1\"" $N/setup && [ "$(sq 'select count(*) from task_registry')" = "$was" ]; }
end() { sq "select coalesce(end_reason, '') from task_registry where task=?" "$(cat $N/task)"; }
ended() { [ -n "$(end)" ]; }
# said: agentbox task result of the setup's task, in $N/said: how it ended, who wrote the rest, an empty line, what it printed
said() { $B task result --task "$(cat $N/task)" > $N/said; r=$?; cat $N/said; return $r; }
# ran UNITS: a unit whose name matches started this boot, as systemd says
ran() { journalctl -b -o cat --no-pager | grep -E "^Started osbuild-($1)"; }
taint() { db $M/audit/taint.db 'select tainted, source from taint where subject=?' "$1"; }
LIB
# watch.py FILE: the unit of the next devcontainer parse, as /proc shows its process, in FILE
cat > $N/watch.py <<'PY'
import os, sys, time
read = lambda *p: open(os.path.join('/proc', *p)).read()
end = time.time() + 900
while time.time() < end:
    for p in filter(str.isdigit, os.listdir('/proc')):
        try:
            if read(p, 'cmdline') != '/agentbox\0devcontainer\0parse\0':
                continue
            root = f'/proc/{p}/root' # its files first: what follows fails once the process is gone
            files = [os.path.join(d, f)[len(root):] for top in ('etc', 'home', 'root', 'srv', 'tmp', 'usr', 'var') for d, _, fs in os.walk(f'{root}/{top}') for f in fs]
            st = dict(l.split(':\t', 1) for l in read(p, 'status').splitlines() if ':\t' in l)
            cg = '/sys/fs/cgroup' + read(p, 'cgroup').strip()[3:]
            out = [f"uid {st['Uid'].split()[0]}", f"bounding {st['CapBnd']}", f"effective {st['CapEff']}", f"nnp {st['NoNewPrivs']}",
                   'devices ' + ' '.join(l.split(':')[0].strip() for l in read(p, 'net/dev').splitlines()[2:]),
                   'root ' + ' '.join(sorted(os.listdir(root))), 'files ' + ' '.join(files), 'memory ' + open(cg + '/memory.max').read().strip()]
        except (OSError, KeyError):
            continue
        open(sys.argv[1], 'w').write('\n'.join(out) + '\n')
        sys.exit()
    time.sleep(0.01)
PY
. $N/lib.sh
rm -f /etc/systemd/system/agentbox-rootd.service.d/50-gate.conf
systemctl daemon-reload
systemctl restart agentbox-rootd.service
$B agent list | grep -q '"name":"dc","active":true' || $B agent add --name dc --disk-bytes 20000000000
EOF
}

for s; do case $s in
install)
  hack/gate.sh none "$BOOT" >>"$LOG" 2>&1 || die "hack/gate.sh none failed; see $VM/gate-$G.txt"
  log "PASS install: hack/gate.sh none (install, release pipeline, firstboot, no failed units)" ;;
release)
  up
  V=0.0.2-dev$(date +%s)
  R=$(mktemp -d "$VM/rel.XXXXXX")
  make -s release VERSION="$V" MINISIGN_KEY="$VM/keys/minisign.key" DIST="$R" >/dev/null
  hack/vm.sh ssh 'rm -rf /tmp/rel && mkdir /tmp/rel && tar -xz -C /tmp/rel' < "$R/agentbox-$V.tgz"
  rm -rf "${R:?}"
  echo "sh /tmp/rel/install.sh --from-firstboot && systemctl restart agentbox-rootd.service agentboxd.service" |
    root >>"$LOG" 2>&1 || die "install.sh $V failed; see $LOG"
  log "installed release $V" ;;
devcontainer)
  up
  vcheck "a .devcontainer that is a link to a dir with a good file, and a .devcontainer.json that is a link to one: refused, with no import and no request" <<'EOF'
echo '{"image":"ubuntu:26.04"}' | put real/.devcontainer/devcontainer.json; echo '{}' | put linked/x
runuser -u ag-dc -- ln -sfn ../real/.devcontainer $W/linked/.devcontainer; runuser -u ag-dc -- ln -sfn ../real/.devcontainer/devcontainer.json $W/linked/.devcontainer.json; ls -la $W/linked
none linked/.devcontainer/devcontainer.json "a link is on its way" && none linked/.devcontainer.json "a link is on its way"
EOF
  vcheck "  ... and the file itself is taken (control)" <<'EOF'
imp real real/.devcontainer/devcontainer.json && grep -qx '  ubuntu:26.04' $N/real && [ "$(has)" = "1 0" ]
EOF
  vcheck "a file of 65 KiB: refused, with no import and no request" <<'EOF'
size() { python3 -c 'import sys; s = "{} //"; sys.stdout.write(s + "x" * (int(sys.argv[1]) - len(s)))' $1 | put size/.devcontainer.json; stat -c '%s bytes' $W/size/.devcontainer.json; }
size 66560; none size/.devcontainer.json "it is over 65536 bytes"; r=$?; size 65536; exit $r
EOF
  vcheck "  ... and one of 64 KiB is taken (control)" <<'EOF'
imp size size/.devcontainer.json && [ "$(sq 'select path from workbench_imports')" = size/.devcontainer.json ]
EOF
  vcheck "a file that gives a key twice: refused, naming the line, with no import and no request" <<'EOF'
printf '{\n  "image": "ubuntu:26.04",\n  "image": "ubuntu:26.04"\n}\n' | put twice/.devcontainer.json; none twice/.devcontainer.json "refused: a repeated key, at line 3"
EOF
  vcheck "  ... and with the key once it is taken (control)" <<'EOF'
printf '{\n  "image": "ubuntu:26.04"\n}\n' | put twice/.devcontainer.json; imp twice twice/.devcontainer.json && [ "$(has)" = "1 0" ]
EOF
  vcheck "agentbox devcontainer parse, run on the host, sees the box's network and reads nothing" <<'EOF'
! echo '{}' | $B devcontainer parse > $N/no 2>&1; r=$?; cat $N/no; [ $r = 0 ] && grep -q 'it sees network interface' $N/no && ! grep -q '"v"' $N/no
EOF
  vcheck "the box builds its task image, and dc's podman gets it" <<'EOF'
ready() { [ "$(img state)" = ready ] && [ "$(img agents)" = '["dc"]' ]; }
within 7200 ready; r=$?; $B status; exit $r
EOF
  # the parse has 2 ms of CPU in each 100 ms here, so that watch.py sees its process
  vcheck "an import prints the image, the packages, the commands and the pointer of each part it refuses" <<'EOF'
put app/.devcontainer/devcontainer.json <<'DC'
// Comments, a comma after a last entry and keys for the host, as real files have them.
{
	"name": "gate",
	"image": "mcr.microsoft.com/devcontainers/base:resolute",
	"features": {
		"ghcr.io/rocker-org/devcontainer-features/apt-packages:1": { "packages": "tree, hello" },
		"ghcr.io/devcontainers/features/node:1": { "version": "lts" }, /* the image has one */
		"ghcr.io/devcontainers/features/docker-in-docker:2": {}
	},
	"initializeCommand": "touch /tmp/dc-host", // for the host
	"runArgs": ["--privileged"],
	"mounts": ["source=/,target=/host,type=bind"],
	"containerEnv": { "OF_THE_HOST": "${localEnv:HOME}" },
	"postCreateCommand": {
		"tools": "echo postCreate >> order\nhello > hi && tree --version > tree",
		"where": "echo ${containerWorkspaceFolder} >> order",
		"ask": ["sh", "tools/ask.sh"],
	},
	"onCreateCommand": "echo onCreate >> order && pwd > dir && echo out && echo err >&2",
	"updateContentCommand": ["sh", "-c", "echo update >> order; printf '%s\\n' \"$@\" > args", "x", "it's", "a \"b\" $(id) `id`", ""],
	"postStartCommand": "echo postStart >> order",
}
DC
put app/tools/ask.sh <<'SH'
agentbox gate call --socket /run/agentbox/gate/gate.sock '{"jsonrpc":"2.0","id":1,"method":"ask.status","params":{}}' '{"jsonrpc":"2.0","id":2,"method":"net.allow_domain","params":{"host":"example.org","port":443,"reason":"the gate"}}' > ask 2>&1 || :
SH
cat > $N/want <<'WANT'
image:
  mcr.microsoft.com/devcontainers/base:resolute
packages:
  hello
  tree
commands:
  /onCreateCommand
    echo onCreate >> order && pwd > dir && echo out && echo err >&2
  /updateContentCommand
    ["sh","-c","echo update >> order; printf '%s\\n' \"$@\" > args","x","it's","a \"b\" $(id) `id`",""]
  /postCreateCommand/tools
    echo postCreate >> order
    hello > hi && tree --version > tree
  /postCreateCommand/ask
    ["sh","tools/ask.sh"]
not taken:
  /name
  /features/ghcr.io~1devcontainers~1features~1node:1/version
  /features/ghcr.io~1devcontainers~1features~1docker-in-docker:2
  /initializeCommand
  /runArgs
  /mounts
  /containerEnv
  /postCreateCommand/where
  /postStartCommand
PND waits for an approver's signature: on the laptop, run agentbox approve PND
agentbox workbench setup dc runs the commands, once the packages are installed, in a task that is tainted from its start
WANT
mkdir -p /run/systemd/system/run-.service.d && printf '[Service]\nCPUQuota=2%%\n' > /run/systemd/system/run-.service.d/50-gate.conf && systemctl daemon-reload
rm -f $N/unit; python3 $N/watch.py $N/unit & imp app app/.devcontainer/devcontainer.json; r=$?
rm -r /run/systemd/system/run-.service.d && systemctl daemon-reload
grep -o 'pnd_[0-9A-Z]*' $N/app | head -n 1 > $N/pnd; [ $r = 0 ] && [ -s $N/pnd ] && sed 's/pnd_[0-9A-Z]*/PND/g' $N/app | diff $N/want -
EOF
  vcheck "  ... nothing of the file ran, no task started, no .deb was downloaded and nothing was built" <<'EOF'
ls -A $W/app; [ "$(ls -A $W/app | xargs)" = ".devcontainer tools" ] && [ ! -e /tmp/dc-host ] && [ "$(sq 'select count(*) from task_registry')" = 0 ] &&
  ! find $M/cas -name '*.deb' | grep . && ! ran 'fetch@debs|image@pnd'
EOF
  vcheck "  ... the unit that read it had a throwaway uid, no capability, no network device but lo, 256 MiB and a root with no workspace and no file of the box but its binary" <<'EOF'
within 60 test -s $N/unit; cat $N/unit; u=$(sed -n 's/^uid //p' $N/unit); [ "$u" -ge 61184 ] && [ "$u" -le 65519 ] && grep -qx 'bounding 0*' $N/unit && grep -qx 'effective 0*' $N/unit &&
  grep -qx 'nnp 1' $N/unit && grep -qx 'devices lo' $N/unit && grep -qx 'memory 268435456' $N/unit && grep -qx 'files ' $N/unit && # systemd makes empty dirs to mount on
  [ -z "$(sed -n 's/^root //p' $N/unit | tr ' ' '\n' | grep -vxE 'agentbox|dev|etc|proc|root|run|sys|tmp|usr|var')" ]
EOF
  vcheck "a second import before the signature is import_pending, and leaves the first one's request alone" <<'EOF'
none app/.devcontainer/devcontainer.json '"reason":"import_pending"' && none twice/.devcontainer.json '"reason":"import_pending"' && [ "$(sq 'select pending from workbench_imports')" = "$(cat $N/pnd)" ] && row | grep '^pending '
EOF
  vcheck "  ... and so is a setup, which starts no task" <<'EOF'
held import_pending
EOF
  approve
  vcheck "  ... while the box adds the packages, a setup is busy" <<'EOF'
building() { systemctl is-active -q "osbuild-image@$(cat $N/pnd).service"; }; within 900 building && held busy
EOF
  vcheck "  ... it builds dc's image once, and the request ends executed" <<'EOF'
within 1800 over; r=$?; row; [ $r = 0 ] && row | grep -qE '^executed  \{"image":"[0-9a-f]{64}"\}$' && [ "$(ran image@ | grep -c "$(cat $N/pnd)")" = 1 ] && [ "$(sq 'select count(*) from workbench_images')" = 1 ]
EOF
  vcheck "a setup starts a task that rootd says is tainted, in a workspace that was not" <<'EOF'
ws=workspace:dc#$(( $(id -u ag-dc) - 70000 )); was=$(taint $ws); echo "before: [$was]"; case $was in 1*) exit 1 ;; esac
echo '{"postCreateCommand":"echo another >> order"}' | put app/.devcontainer/devcontainer.json; setup && grep -q '"tainted":true' $N/setup
EOF
  vcheck "  ... it completes, and ran the commands that the import printed, in their order, in the project's dir and with the packages: not the ones that the file has now" <<'EOF'
within 1800 ended; echo "$(cat $N/task): $(end)"; said; cd $W/app; head -n 20 order dir hi tree args; [ "$(end)" = completed ] && [ "$(xargs < order)" = "onCreate update postCreate" ] &&
  [ "$(cat dir)" = /workspace/app ] && grep -qx 'Hello, world!' hi && grep -q '^tree v' tree && printf '%s\n' "it's" 'a "b" $(id) `id`' '' | cmp - args && [ ! -e /tmp/dc-host ]
EOF
  vcheck "  ... agentbox task result shows what they printed, each below its pointer" <<'EOF'
said && grep -q "^$(cat $N/task): completed, exit 0, " $N/said && [ "$(sed 1,3d $N/said | xargs)" = "/onCreateCommand out err /updateContentCommand /postCreateCommand/tools /postCreateCommand/ask" ]
EOF
  vcheck "  ... the audit log has its taint, of source workbench.setup, before anything else of the task but its writer row, and dc's workspace is tainted now" <<'EOF'
cat $M/audit/seg-*.jsonl | python3 -c '
import json, sys
rs = [json.loads(l) for l in sys.stdin if sys.argv[1] in l][:3]
print(*map(json.dumps, rs), sep="\n")
sys.exit([r["type"] for r in rs[:2]] != ["WRITER_ADD", "TAINT"] or rs[1]["body"]["subject"] != "task:" + sys.argv[1] or rs[1]["body"]["source"] != "workbench.setup")' "$(cat $N/task)" &&
  t=$(taint "workspace:dc#$(( $(id -u ag-dc) - 70000 ))") && echo "now: [$t]" && [ "${t%% *}" = 1 ]
EOF
  vcheck "  ... it has no asks: its budget is 0, and one it makes is ASK_CAP{task_budget} and leaves no request" <<'EOF'
cat $W/app/ask; grep -q '"asks":{"max":0,"used":0,' $W/app/ask && grep -q '"code":"ASK_CAP"' $W/app/ask && grep -q '"what":"task_budget"' $W/app/ask && [ "$(has)" = "1 1" ] && [ "$(sq 'select asks_budget from task_registry where task=?' "$(cat $N/task)")" = 0 ]
EOF
  vcheck "a file whose packages dc's image has: there is nothing to sign, and no request" <<'EOF'
printf '{"features":{"ghcr.io/rocker-org/devcontainer-features/apt-packages:1":{"packages":"hello"}},"onCreateCommand":"echo one > out","updateContentCommand":["false"],"postCreateCommand":"echo two > out"}' | put fails/.devcontainer.json
imp fails fails/.devcontainer.json && grep -qx "agent dc's image has these packages: there is nothing to sign" $N/fails && [ "$(has)" = "1 1" ] && [ -z "$(sq 'select pending from workbench_imports')" ]
EOF
  vcheck "  ... its second command fails: the setup's task fails there, and the third one never runs" <<'EOF'
setup && within 1800 ended; echo "$(cat $N/task): $(end)"; said; cat $W/fails/out; [ "$(end)" = failed ] && [ "$(cat $W/fails/out)" = one ] &&
  grep -q "^$(cat $N/task): failed, exit 1, " $N/said && [ "$(sed 1,3d $N/said | xargs)" = "/onCreateCommand /updateContentCommand" ]
EOF
  vcheck "task new takes no shell on this box, as on any that is not a test box" <<'EOF'
was=$(sq 'select count(*) from task_registry'); ! echo true | $B task new --agent dc --cli sh > $N/no 2>&1; r=$?; cat $N/no; [ $r = 0 ] && [ "$(sq 'select count(*) from task_registry')" = "$was" ]
EOF
  vcheck "an attach is refused until its admin takes the changed control paths, and names each .devcontainer.json" <<'EOF'
timeout 120 $B attach --agent dc --cli bash </dev/null > $N/at 2>&1; r=$?; cat $N/at; [ $r = 1 ] && grep -q 'control paths changed' $N/at && grep -q 'fails/\.devcontainer\.json' $N/at && grep -q 'twice/\.devcontainer\.json' $N/at
EOF
  vcheck "agent remove dc takes its import with it, and no unit failed" <<'EOF'
$B agent remove --name dc && [ "$(sq 'select count(*) from workbench_imports')" = 0 ] && systemctl --failed --no-pager && [ -z "$(systemctl --failed --no-legend --plain)" ]
EOF
  ;;
*) die "unknown stage $s (install, release or devcontainer)" ;;
esac; done
[ -n "${KEEP_VM:-}" ] || echo 'systemctl poweroff' | root >/dev/null 2>&1 || :
grep -q '^[0-9:]* FAIL' "$OUT" && { echo "devcontainer gate: FAIL; see $OUT"; exit 1; }
grep -q 'ABORT' "$OUT" && exit 1
echo "devcontainer gate: all checks passed"
