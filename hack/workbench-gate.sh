#!/bin/sh
# Workbench gate (#758; ARCHITECTURE.md §3.3, §4.2) on the local QEMU VM, UEFI, none mode, through the real rootd,
# agentboxd and auditd: tasks of agent wb and a human ask for packages, approver #1, the VM key, signs each H on the Mac
# with ssh-keygen -Y sign, and the box builds wb's image from the task image it built itself. It needs the internet and
# takes about 40 minutes.
#   hack/workbench-gate.sh [uefi|bios] [install|release|checks|rebase ...]   default: install checks rebase
# uefi (default) is the host's arch, bios amd64 (hack/gate.sh's boot modes); only install uses it.
# install  hack/gate.sh none: the unattended install and the release pipeline.
# release  installs this checkout as a new release on the running VM with its own install.sh, for iterating on a box
#          that install made.
# checks   While the box builds its first task image, workbench plan is BUSY. Then a task's ask for hello gets
#          NEEDS_SIGNATURE with nothing downloaded and nothing built. Signed, the build's RUN step runs on host uids from
#          0x7E000000 up with no network device but lo, and wb's disk limit counts no more for it than rootd made sure
#          was free. wb's next task and its attach session have hello; another agent's task doesn't. sudo, ssh and
#          mariadb-server are FLOOR_NEVER{protected_package}. Two signed asks on one base, the first one's build held: the
#          second ends refused STALE{stale_base} with no INTENT and no build. The first one brought PostgreSQL, MariaDB and
#          Redis: a task starts each and reaches it on 127.0.0.1, and they end with the task. rootd killed while a build
#          runs: its next start fails the row, nothing builds again, and wb keeps its image. workbench rollback brings back
#          the image before.
# rebase   Needs checks' wb. The release's image/task becomes a smaller one, of the same Ubuntu snapshot, so the box builds
#          a new task image, as after an upgrade: it takes wb's workbench away, rows, archives and images, and an ask
#          signed for the old image is STALE{stale_base}. On the new image hello is added again. Back to the task image by
#          workbench rollback --task-image; and agent remove leaves no workbench.
# PASS/FAIL lines go to .vm/workbench-gate.txt, command output to .vm/workbench-gate.log; exit 1 on any FAIL or ABORT.
# AGENTBOX_VM_ID and AGENTBOX_ISO_DIR pass through to vm.sh and gate.sh. Test VMs only (password "x").
set -eu
ROOT=$(cd "$(dirname "$0")/.." && pwd)
cd "$ROOT"
VM="$ROOT/.vm"
BOOT=uefi; case ${1:-} in uefi|bios) BOOT=$1; shift ;; esac
G=none; [ "$BOOT" = uefi ] || G=none-bios # gate.sh writes .vm/gate-$G.txt
[ $# -gt 0 ] || set -- install checks rebase
OUT="$VM/workbench-gate.txt" LOG="$VM/workbench-gate.log"
N=/var/lib/agentbox/workbench-gate # the box half's dir: rootd, which /home and /run/user are hidden from, reads its hold/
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
# approve NAME: the ask that the box noted as NAME, signed here and approved through pending approve's stdin
approve() {
  id=$(box "cat \$N/$1")
  printf %s "$(box "sq 'select h from pending where id=?' $id")" | ssh-keygen -q -Y sign -n agentbox-approve-v1 -f "$VM/id_vm" > "$VM/workbench.sig"
  r=$(hack/vm.sh ssh "/var/lib/agentbox/current/bin/agentbox pending approve --id $id" < "$VM/workbench.sig" 2>>"$LOG" || :)
  if [ "$r" = '{"ok":true,"state":"approved"}' ]; then log "PASS   ... $id is approved"; else log "FAIL   ... $id is approved: $r"; fi
}

# up: the VM, booted if it is off, with the hooks and the helpers. rootd builds the task image, which hack/gate.sh keeps it
# from, and waits before a step of a workbench's build while that step's file in hold/ stands. Tasks and attach sessions
# run in the box's own images; the tasks' CLI is sh. wb's limit has room for a build, which a quarter of the VM's disk, the
# default, has not.
up() {
  running || { hack/vm.sh boot >>"$LOG" 2>&1 & }
  end=$(( $(date +%s) + 900 ))
  until hack/vm.sh ssh true 2>/dev/null; do [ "$(date +%s)" -lt $end ] || die "no SSH (see $VM/boot-*.log)"; sleep 5; done
  root >>"$LOG" 2>&1 <<'EOF' || die "setup failed (see $LOG)"
set -e
timeout 600 systemctl is-system-running --wait || systemctl --failed --no-pager
N=/var/lib/agentbox/workbench-gate
mkdir -p $N/hold && chmod 0700 $N
cat > $N/lib.sh <<'LIB'
M=/var/lib/agentbox B=$M/current/bin/agentbox N=$M/workbench-gate W=$M/data/workspaces I=$M/data/images/workbench
# sq SQL ARGS: the first row of rootd.db's answer, its columns joined by a space
sq() { python3 -c "import sqlite3,sys; r=sqlite3.connect(\"file:\"+sys.argv[1]+\"?mode=ro\",uri=True).execute(sys.argv[2],sys.argv[3:]).fetchone(); print(*(r or ()))" $M/rootd.db "$@"; }
# img KEY: that line of agentbox status's image section
img() { $B status 2>/dev/null | awk -v k="  $1: " '/^[^ ]/ {s = $0} s == "image" && index($0, k) == 1 {print substr($0, length(k) + 1)}'; }
# within SECONDS CMD ARGS: until CMD succeeds, for at most SECONDS
within() { e=$(( $(date +%s) + $1 )); shift; until "$@"; do [ "$(date +%s)" -lt $e ] || return 1; sleep 1; done; }
row() { sq "select state || ' ' || coalesce(reason, '') || ' ' || coalesce(result, '') from pending where id=?" "$(cat $N/$1)"; }
over() { case $(row $1) in pending*|approved*|executing*) return 1 ;; esac; }
# ends NAME SECONDS ROW: NAME's row ends as ROW within SECONDS
ends() { within $2 over $1; echo "$1: $(row $1)"; [ "$(row $1)" = "$3" ]; }
# built NAME SECONDS: NAME's row ends executed within SECONDS, by one build; its image's digest goes to $N/NAME.img. If it
# has none, the end of the build's own journal is printed, which alone says why
built() { within $2 over $1; echo "$1: $(row $1)"; rlog $1
  row $1 | sed -n 's/^executed  {"image":"\([0-9a-f]\{64\}\)"}$/\1/p' > $N/$1.img
  [ -s $N/$1.img ] || { journalctl -b -o cat --no-pager -u "osbuild-image@$(cat $N/$1).service" | tail -n 40; return 1; }
  [ "$(builds $1)" = 1 ]; }
rlog() { journalctl -b -o cat --no-pager -u agentbox-rootd.service | grep "$(cat $N/$1)"; }
# builds NAME: how many builds rootd started for NAME's row
builds() { rlog $1 | grep -c "workbench: osbuild-image@$(cat $N/$1).service builds closure" || :; }
intents() { cat $M/audit/*.jsonl | grep '"type":"INTENT"' | grep -c "\"opId\":\"$(cat $N/$1)\"" || :; }
intent() { [ "$(intents $1)" = 1 ]; }
building() { systemctl is-active -q "osbuild-image@$(cat $N/$1).service"; }
nodeb() { ! find $M/cas -name '*.deb' | grep .; }
# ran UNITS: a unit whose name matches started this boot, as systemd says
ran() { journalctl -b -o cat --no-pager | grep -E "^Started osbuild-($1)"; }
# rows: wb's workbench images, the current one last; files: what its workbench dir holds
rows() { python3 -c "import sqlite3,sys; print(*(r[0][7:] for r in sqlite3.connect(\"file:\"+sys.argv[1]+\"?mode=ro\",uri=True).execute(\"select config_digest from workbench_images order by created_at\")))" $M/rootd.db; }
files() { ls -A $I/wb | sort | xargs; }
# tars IMAGE ...: those images' archives, as files lists them
tars() { for i; do echo "$i.tar"; done | sort | xargs; }
# room NAME: what rootd makes sure is free before NAME's row builds on the task image, and what the build took at its peak
room() { b=$(cat $N/before) p=$(cat $N/peak) a=$(stat -c %s "$M/data/images/task/$(sq 'select id from task_images order by built_at desc').tar")
  d=$(sq 'select sum(json_extract(d.value, "$.size")) from pending p, json_each(p.bound, "$.debs") d where p.id=?' "$(cat $N/$1)")
  echo "before $b, peak $p: $((p - b)); now $(used); the base's archive $a, the .debs $d: rootd asks for $((8 * a + 12 * d))"; [ $((p - b)) -gt $a ] && [ $((p - b)) -le $((8 * a + 12 * d)) ]; }
# upod AGENT ARGS: podman as that agent, in its user manager
upod() { a=$1; shift; systemctl start "user@$(id -u "ag-$a").service" && systemd-run --user -M "ag-$a@" --wait --pipe --quiet --collect podman "$@" </dev/null; }
# podman's images of AGENT, by rootd's names, with no more of a digest than those have
images() { upod $1 images --format '{{.Repository}}:{{.Tag}}' | sort | xargs; }
name() { echo "localhost/agentbox-$1:$(echo "${2#sha256:}" | cut -c1-12)"; }
# field TASK KEY: that field of agentbox task list
field() { $B task list | python3 -c 'import json,sys; t=[x for x in json.load(sys.stdin)["tasks"] if x["task"]==sys.argv[1]]; print(t[0].get(sys.argv[2],"") if t else "")' "$1" "$2"; }
stopped() { [ -n "$(field $1 end_reason)" ]; }
# runs AGENT SCRIPT: a new sh task of AGENT's runs it, and completes
runs() { echo "$2" | $B task new --agent $1 --cli sh --deadline 30m > $N/new 2>&1 || { cat $N/new; return 1; }
  t=$(sed -n 's/.*"task":"\(task_[0-9A-Z]*\)".*/\1/p' $N/new); within 1800 stopped $t; r=$(field $t end_reason); echo "$1's $t: $r"; [ "$r" = completed ]; }
# has AGENT PACKAGES: the ones of hello, tree, sl and figlet that a new task of AGENT's finds installed
has() { rm -f $W/$1/has; runs $1 "dpkg-query -W -f '\${Package} ' hello tree sl figlet > /workspace/has 2>/dev/null; true" && echo "$1 has: $(cat $W/$1/has)" && [ "$(xargs < $W/$1/has)" = "$2" ]; }
# ask NAME PACKAGES: a task of wb's asks for them; its last reply lands in $N/ask.out, and its pending id, if it has one, in $N/NAME
ask() { n=$1; shift; rm -f $N/ask.out $W/wb/ask $W/wb/asks; : > $N/$n; cp $N/ask.sh $W/wb/ask.sh; chmod 0644 $W/wb/ask.sh; runs wb "sh /workspace/ask.sh $*" || return 1
  cat $W/wb/asks; cp $W/wb/ask $N/ask.out; grep -q '"code":"NEEDS_SIGNATURE"' $N/ask.out && pnd $n; }
# plan NAME PACKAGE: a human's ask for wb, the same way
plan() { : > $N/$1; i=0; while $B workbench plan --agent wb --install $2 > $N/ask.out 2>&1; r=$?; cat $N/ask.out; [ $r != 0 ] && grep -q BUSY $N/ask.out && [ $i -lt 60 ]; do i=$((i+1)); sleep 10; done
  [ $r = 0 ] && pnd $1; }
pnd() { grep -o 'pnd_[0-9A-Z]*' $N/ask.out | head -n 1 > $N/$1 && [ -s $N/$1 ]; }
never() { cat $N/ask.out; grep -q '"code":"FLOOR_NEVER"' $N/ask.out && grep -q '"what":"protected_package"' $N/ask.out; }
npend() { sq "select count(*) from pending"; }
# step NAME: one process of the RUN step of NAME's build, in $N/step: its ids, its privileges and its network devices
step() { c="/sys/fs/cgroup/system.slice/system-osbuild\\x2dimage.slice/osbuild-image@$(cat $N/$1).service"; rm -f $N/step $N/step.stop; end=$(( $(date +%s) + 1800 ))
  while [ "$(date +%s)" -lt $end ] && [ ! -e $N/step.stop ]; do
    for p in $(find "$c" -path '*/build/*' -name cgroup.procs -exec cat {} + 2>/dev/null); do
      u=$(stat -c %u /proc/$p 2>/dev/null) && [ "${u:-0}" -ge 2113929216 ] || continue
      { grep -E '^(Name|Uid|NoNewPrivs|Seccomp):' /proc/$p/status && echo "uid_map $(cat /proc/$p/uid_map)" && echo "devices $(awk -F: 'NR > 2 {print $1}' /proc/$p/net/dev | xargs)"; } > $N/step.new 2>/dev/null &&
        grep -q '^devices .' $N/step.new && mv $N/step.new $N/step && return
    done; sleep 0.1
  done; }
# used: the bytes that wb's disk limit counts; peak: the most of them, in $N/peak, until $N/peak.stop
used() { btrfs qgroup show --sync --raw -F $I/wb >/dev/null; btrfs qgroup show --raw $M | awk -v g="1/$(( $(id -u ag-wb) - 70000 ))" '$1 == g {print $3}'; }
peak() { rm -f $N/peak.stop; m=0; while [ ! -e $N/peak.stop ]; do u=$(used); [ "${u:-0}" -le $m ] || { m=$u; echo $m > $N/peak; }; sleep 2; done; }
LIB
cat > $N/ask.sh <<'SH'
# ask.sh PACKAGE ...: workbench.add_package through the task's gate, again every 10 s while it is BUSY: the box reads the
# image or fetches the lists. The last reply lands in /workspace/ask, and each in /workspace/asks.
p=$(printf ',"%s"' "$@"); i=0
while
  agentbox gate call --socket /run/agentbox/gate/gate.sock "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"workbench.add_package\",\"params\":{\"packages\":[${p#,}]}}" > /workspace/ask 2>&1
  { date +%T; cat /workspace/ask; } >> /workspace/asks
  grep -q '"code":"BUSY"' /workspace/ask && [ $i -lt 60 ]
do i=$((i+1)); sleep 10; done
SH
. $N/lib.sh
env_() { d=/etc/systemd/system/$1.d; mkdir -p $d; printf '[Service]\nEnvironment=%s\n' "$2" > $d/50-workbench.conf; }
env_ agentbox-rootd.service AGENTBOX_TEST_OS_HOLD=$N/hold
env_ agentboxd.service AGENTBOX_TEST_CLI=sh
rm -f /etc/systemd/system/agentbox-rootd.service.d/50-gate.conf
systemctl daemon-reload
systemctl restart agentbox-rootd.service agentboxd.service
$B agent list | grep -q '"name":"wb","active":true' || $B agent add --name wb --disk-bytes 20000000000
$B agent list | grep -q '"name":"wc","active":true' || $B agent add --name wc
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
checks)
  up
  if box 'rm -f $N/hold/*; [ "$(img state)" = ready ]'; then log "skipped: the box has its first task image already, so workbench plan is not BUSY"
  else vcheck "before the box's first task image, workbench plan is BUSY, and makes no pending row" <<'EOF'
$B workbench plan --agent wb --install hello > $N/ask.out 2>&1; r=$?; cat $N/ask.out; [ $r != 0 ] && grep -q BUSY $N/ask.out && [ "$(npend)" = 0 ]
EOF
  fi
  vcheck "the box builds its task image, and wb's and wc's podman get it" <<'EOF'
ready() { [ "$(img state)" = ready ] && [ "$(img agents)" = '["wb","wc"]' ]; }
within 7200 ready; r=$?; $B status; img image > $N/task.img; [ $r = 0 ] && [ -s $N/task.img ]
EOF
  vcheck "a task of wb's asks for hello: NEEDS_SIGNATURE" <<'EOF'
used > $N/before; ask hello hello
EOF
  vcheck "  ... with no .deb downloaded and nothing built: only its lists and its plan were units" <<'EOF'
nodeb && ! ran 'fetch@debs|image@pnd' && [ -z "$(rows)" ] && [ -z "$(files)" ] && ran 'fetch@(lists|plan)'
EOF
  # step and peak go on in the box while approve runs here
  box "(step hello & peak & wait) </dev/null >/dev/null 2>&1 &"
  approve hello
  vcheck "  ... then the box builds wb's image, once, and the row ends executed {image}" <<'EOF'
built hello 1800; r=$?; touch $N/step.stop $N/peak.stop; journalctl -b -o cat --no-pager -u "osbuild-image@$(cat $N/hello).service" | tail -n 40; [ $r = 0 ] && intent hello
EOF
  vcheck "  ... its RUN step ran as root of 65536 host ids from 0x7E000000 up, with a seccomp filter, no_new_privs and no network device but lo" <<'EOF'
cat $N/step && [ "$(awk '/^uid_map/ {print $2, $3, $4}' $N/step)" = "0 2113929216 65536" ] && grep -qx 'Seccomp:.2' $N/step && grep -qx 'NoNewPrivs:.1' $N/step && grep -qx 'devices lo' $N/step
EOF
  vcheck "  ... it is root's alone, in wb's own limit, with no input of the build left, and wb's podman alone has it" <<'EOF'
h=$(cat $N/hello.img); rows; ls -la $I $I/wb; images wb; images wc
[ "$(rows)" = "$h" ] && [ "$(files)" = "$h.tar" ] && [ "$(stat -c '%U %a' $I/wb/$h.tar)" = "root 444" ] && [ "$(stat -c '%U %a' $I/wb)" = "root 710" ] &&
  [ "$(images wb)" = "$(name task "$(cat $N/task.img)") $(name workbench $h)" ] && [ "$(images wc)" = "$(name task "$(cat $N/task.img)")" ]
EOF
  vcheck "  ... at its peak the build took no more of wb's limit than rootd makes sure is free before it starts" <<'EOF'
room hello
EOF
  vcheck "wb's next task has hello, and wc's hasn't" <<'EOF'
has wb hello && runs wb 'hello > /workspace/hi' && cat $W/wb/hi && grep -q '^Hello, world!$' $W/wb/hi && has wc ""
EOF
  vcheck "  ... and so has wb's attach session" <<'EOF'
rm -f $W/wb/at $N/tty; mkfifo $N/tty; { timeout 180 $B attach --agent wb --cli bash < $N/tty > $N/at 2>&1 & }; exec 3> $N/tty
shell() { upod wb ps --format '{{.Names}}' | grep '^attach-'; }; within 60 shell; sleep 3; printf 'hello > /workspace/at\nexit\n' >&3; exec 3>&-; within 60 grep -q '^Hello, world!$' $W/wb/at; r=$?; wait; cat $N/at; exit $r
EOF
  vcheck "sudo: FLOOR_NEVER{protected_package}, with no pending row" <<'EOF'
was=$(npend); ask never sudo && exit 1; never && [ "$(npend)" = $was ]
EOF
  vcheck "ssh, whose closure has openssh-server: FLOOR_NEVER{protected_package}, with no pending row" <<'EOF'
was=$(npend); ask never ssh && exit 1; never && [ "$(npend)" = $was ]
EOF
  vcheck "mariadb-server, whose closure has systemd: the same" <<'EOF'
was=$(npend); ask never mariadb-server && exit 1; never && [ "$(npend)" = $was ]
EOF
  vcheck "libjack0, which would remove ffmpeg's libjack-jackd2-0, and a package the snapshot lacks: INVALID_ARGS at /packages" <<'EOF'
for p in libjack0 no-such-package; do ask never $p && exit 1; cat $N/ask.out; grep -q '"code":"INVALID_ARGS"' $N/ask.out && grep -q '"pointer":"/packages"' $N/ask.out || exit 1; done
EOF
  vcheck "two asks on one base: a task's for tree and three databases, whose build is held" <<'EOF'
touch $N/hold/workbench; ask tree mariadb-client-core mariadb-server-core postgresql redis-server tree
EOF
  approve tree
  vcheck "  ... and, while it is, a human's for sl, by workbench plan" <<'EOF'
within 300 intent tree && plan sl sl && [ "$(sq 'select json_extract(bound, "$.baseImage") from pending where id=?' "$(cat $N/sl)")" = "$(cat $N/hello.img)" ]
EOF
  approve sl
  vcheck "  ... the second one waits, with no INTENT" <<'EOF'
sleep 5; row tree; row sl; ! over sl && ! over tree && [ "$(intents sl)" = 0 ] && ! building tree
EOF
  vcheck "  ... the first build runs, and then the second ends refused STALE:stale_base, with no INTENT, no build and no image" <<'EOF'
rm $N/hold/workbench; built tree 1800 && ends sl 60 "refused STALE:stale_base " && [ "$(intents sl)" = 0 ] && [ "$(builds sl)" = 0 ] && ! ran "image@$(cat $N/sl)|fetch@debs-$(cat $N/sl)" &&
  [ "$(rows)" = "$(cat $N/hello.img) $(cat $N/tree.img)" ] && [ "$(files)" = "$(tars $(cat $N/hello.img) $(cat $N/tree.img))" ]
EOF
  vcheck "  ... wb's next task has hello and tree, and wb's podman no image but the current one and the task image" <<'EOF'
has wb "hello tree" && images wb && [ "$(images wb)" = "$(name task "$(cat $N/task.img)") $(name workbench "$(cat $N/tree.img)")" ]
EOF
  vcheck "  ... a task of wb's starts a PostgreSQL, a MariaDB and a Redis of its own and reaches each on 127.0.0.1, and once the task has ended none of them runs" <<'EOF'
rm -f $W/wb/db; runs wb '# as on the wiki page Architecture
  pg=$(echo /usr/lib/postgresql/*/bin)
  $pg/initdb -D /tmp/pg -U postgres -A trust
  $pg/pg_ctl -D /tmp/pg -l /tmp/pg.log -o "-c listen_addresses=127.0.0.1 -c unix_socket_directories=/tmp" -w start
  mariadb-install-db --no-defaults --datadir=/tmp/my --auth-root-authentication-method=normal
  mariadbd --no-defaults --datadir=/tmp/my --socket=/tmp/my.sock --bind-address=127.0.0.1 > /tmp/my.log 2>&1 &
  redis-server --bind 127.0.0.1 --save "" --dir /tmp --daemonize yes
  i=0; until mariadb -h 127.0.0.1 -u root -e "select 1" && redis-cli -h 127.0.0.1 ping || [ $i -ge 60 ]; do i=$((i+1)); sleep 1; done > /dev/null 2>&1
  { $pg/psql -h 127.0.0.1 -U postgres -Atc "select 6*7"; mariadb -h 127.0.0.1 -u root -Ne "select 6*7"; redis-cli -h 127.0.0.1 incrby n 42; } > /workspace/db 2>&1
  tail -n 5 /tmp/pg.log /tmp/my.log >> /workspace/db'
head -n 3 $W/wb/db | xargs > $N/db; cat $W/wb/db; [ "$(cat $N/db)" = "42 42 42" ] && ! pgrep -a 'postgres|mariadbd|redis-server'
EOF
  vcheck "rootd dies while a build runs: a task of wb's asks for figlet" <<'EOF'
ask crash figlet
EOF
  approve crash
  vcheck "  ... its next start ends the row failed EFFECT_FAILED, stops the unit, and builds nothing again" <<'EOF'
within 600 building crash && sleep 10 && building crash && systemctl kill -s KILL agentbox-rootd.service || exit 1
ends crash 300 "failed EFFECT_FAILED "; r=$?; sleep 20; rlog crash; [ $r = 0 ] && ! building crash && [ "$(builds crash)" = 1 ] && intent crash
EOF
  vcheck "  ... wb keeps its image, and nothing of that build is left" <<'EOF'
systemctl restart agentboxd.service; [ "$(rows)" = "$(cat $N/hello.img) $(cat $N/tree.img)" ] && [ "$(files)" = "$(tars $(cat $N/hello.img) $(cat $N/tree.img))" ] && has wb "hello tree"
EOF
  vcheck "workbench rollback brings back the image before: wb's next task has hello alone" <<'EOF'
$B workbench rollback --agent wb > $N/back; cat $N/back; grep -q "\"image\":\"$(cat $N/hello.img)\"" $N/back && has wb hello && [ "$(rows)" = "$(cat $N/hello.img)" ] && [ "$(files)" = "$(cat $N/hello.img).tar" ]
EOF
  vcheck "no failed units" <<'EOF'
systemctl --failed --no-pager; [ -z "$(systemctl --failed --no-legend --plain)" ]
EOF
  ;;
rebase)
  up
  vcheck "rebase: wb's workbench has hello, and a task of its asks for tree on it" <<'EOF'
rm -f $N/hold/*; within 600 sh -c "[ \"\$($B status | grep -c 'state: ready')\" = 1 ]"; [ "$(rows)" = "$(cat $N/hello.img)" ] && ask old tree
EOF
  vcheck "a new release's task image, smaller, of the same snapshot: the box builds it, and wb's and wc's podman get it" <<'EOF'
R=$(readlink -f $M/current); D=$R/image/task
sed -i '/^RUN set -eu; cd .in.archives/,/^    ln -s .opt.markitdown/d' $D/Containerfile && ! grep -q 'cd /in/archives' $D/Containerfile && cat $D/Containerfile
awk '/^\[\[tools\./ {n++} n < 2' $D/mise.lock > $N/f && cat $N/f > $D/mise.lock; echo bc > $D/packages; echo '# none' > $D/archives
for f in Containerfile mise.lock packages archives; do sed -i "s|^[0-9a-f]\{64\}  image/task/$f\$|$(sha256sum < $D/$f | cut -d' ' -f1)  image/task/$f|" $R/SHA256SUMS; done; grep image/task/ $R/SHA256SUMS
systemctl restart agentbox-rootd.service agentboxd.service
new() { [ "$(img state)" = ready ] && [ "$(img image)" != "$(cat $N/task.img)" ] && [ "$(img agents)" = '["wb","wc"]' ]; }
within 2400 new; r=$?; $B status; cp $N/task.img $N/old.img; img image > $N/task.img; exit $r
EOF
  vcheck "  ... wb's workbench is gone, its rows, archives and images, and its next task runs the new task image" <<'EOF'
i=$(images wb); echo "rows [$(rows)], files [$(files)], images [$i]"; [ -z "$(rows)" ] && [ -z "$(files)" ] || exit 1
case $i in *agentbox-workbench*) exit 1 ;; *"$(name task "$(cat $N/task.img)")"*) has wb "" ;; *) exit 1 ;; esac # the older task image goes with the next load
EOF
  approve old
  vcheck "  ... and the ask for the old image, signed now, ends refused STALE:stale_base, with no INTENT and no build" <<'EOF'
ends old 120 "refused STALE:stale_base " && [ "$(intents old)" = 0 ] && [ "$(builds old)" = 0 ]
EOF
  vcheck "a task of wb's asks for hello on the new image" <<'EOF'
used > $N/before; ask again hello
EOF
  box "(peak) </dev/null >/dev/null 2>&1 &"
  approve again
  vcheck "  ... and the build adds it to that one, whose task image the row names" <<'EOF'
built again 1200; r=$?; touch $N/peak.stop; [ $r = 0 ] && [ "$(sq 'select task_image from workbench_images')" = "$(cat $N/task.img)" ] && has wb hello && has wc ""
EOF
  vcheck "  ... within the room that rootd makes sure of" <<'EOF'
room again
EOF
  vcheck "workbench rollback --task-image: wb's next task runs the task image, and its workbench is empty" <<'EOF'
$B workbench rollback --agent wb --task-image > $N/back; cat $N/back; grep -q "\"image\":\"$(sed 's/^sha256://' $N/task.img)\"" $N/back && has wb "" && [ -z "$(rows)" ] && [ -z "$(files)" ] && [ "$(images wb)" = "$(name task "$(cat $N/task.img)")" ]
EOF
  vcheck "agent remove wb leaves no workbench dir" <<'EOF'
$B agent remove --name wb && ls -la $I && [ ! -e $I/wb ] && [ -z "$(rows)" ] && systemctl --failed --no-pager && [ -z "$(systemctl --failed --no-legend --plain)" ]
EOF
  ;;
*) die "unknown stage $s (install, release, checks or rebase)" ;;
esac; done
[ -n "${KEEP_VM:-}" ] || echo 'systemctl poweroff' | root >/dev/null 2>&1 || :
grep -q '^[0-9:]* FAIL' "$OUT" && { echo "workbench gate: FAIL; see $OUT"; exit 1; }
grep -q 'ABORT' "$OUT" && exit 1
echo "workbench gate: all checks passed"
