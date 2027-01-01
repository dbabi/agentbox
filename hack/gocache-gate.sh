#!/bin/sh
# Weeks 7-8 gate for the v5.3 additions (#21; PLAN.md row 7-8; PROPOSALS-v5.3 A-G3 to A-G13, A-G14's short run is go
# test; C-G3; C-G4's budget.set; ARCHITECTURE.md §2, §4.1, §5.6, §6.2, §6.3) on the local QEMU VM, none mode,
# against the release's own agentbox-proxy.
#   hack/gocache-gate.sh [install|release|checks|clear ...]   default: install checks clear
# install  hack/gate.sh none: the unattended install and the release pipeline, so rootd, agentboxd, taskrun, the proxy
#          and their units arrive the real way.
# release  installs this checkout as a new release on the box install made, with its own install.sh, for iterating;
#          checks and clear boot into it.
# checks   a fake proxy.golang.org on the host (hack/gocache-gate/upstream: synthetic modules, TLS from a test CA) on
#          127.0.0.1:7800+ID, and a fake sum.golang.org (their checksum database, signed with a test key) on
#          127.0.0.1:7850+ID, which vm.sh forwards to the guest as 10.0.2.2 for this boot only (AGENTBOX_VM_FWD). As the
#          real proxy.golang.org does, the fake one answers 404 under /sumdb/ (#445). On the box, resolved asks
#          hack/gate-dns for this boot only: proxy.golang.org answers the public-looking 192.88.96.60 and sum.golang.org
#          192.88.96.61, which rootd checks and adds to proxy_dst4, and nat rules in the gate's own table send each on
#          to its fake at 10.0.2.2, through approved allow_private4 tuples for agentbox-proxy (as hack/proxy-gate.sh
#          does). A drop-in gives the release's proxy the test CA (SSL_CERT_FILE) and the test checksum key
#          (AGENTBOX_TEST_SUMDB). hack/gate-image gets the test CA; agents ga to ge, each but gc with both deputy hosts on
#          its list (gc has neither). Every task is `agentbox task new` run as a sh script
#          (AGENTBOX_TEST_CLI=sh) by taskrun, which starts the Go module filter because rootd set the cache GOPROXY.
#          The proxy's journal is the socket trace: it logs each cache request line, each tunnel and its bytes, and
#          each refusal.
#          A-G3: the go command facts behind the filter, in the image's Go source, and as go behaves with a first
#          GOPROXY entry that logs what it is asked: go asks it first for every request type, goes on only after its
#          404 or 410 (also for the checksum database's /supported, and past proxy.golang.org's 404 for it to
#          sum.golang.org itself), takes its 200 or 403 as the answer; an explicit -mod ignores vendor/; go build and go
#          test resolve no unpinned version. A-G4: a 64-module fixture twice: the second task opens one CONNECT (the
#          live-check tunnel, under 2 MiB down), and its go mod download takes under 6 s and at most a third of the
#          first; one fill record per file, each checked against sum.golang.org itself; no proxy nft drops. A-G5: no
#          cache mount in a task; the filter's and the proxy's grammar refusals, with no proxy request, taint, upstream
#          request or store change; +incompatible and pseudo-versions served. A-G6: a clean task's first cache use gets
#          one TAINT per producer (agentboxd, proxy) before its first fill, also for 20 parallel first requests; a proxy
#          that writes none still leaves the task tainted first; auditd down gives 503 with no body, for a hit and a
#          miss; agentboxd down leaves go to CONNECT; a vendored build makes no cache request and ends clean. A-G7:
#          GOPROXY=off and a 404 with no taint for an agent without the entry, and from the next task for an agent
#          whose list loses it; the same go test output and taint without the filter entry; #445: with
#          proxy.golang.org:443 alone, the filter GOPROXY, no fill, and go test over CONNECT. A-G8: an upstream zip that
#          is no zip, and a well-formed zip and go.mod with other content, are refused (sum_mismatch, no row, no
#          blob); a blob altered with its row makes go stop with or without a go.sum line; a flipped byte is refilled;
#          a hostile proxy's forged lists, @latest and .info never reach go; a withdrawn version gets 404. #115: a cold
#          go mod download with GOMAXPROCS=128 fills every file through the cache, and the proxy refuses none of its
#          connections. A-G9: another agent's miss is its own upstream fetch and touches nothing of the first agent's
#          store, by an inotify watch that does count a read of it. A-G10: the task file and byte caps, the day cap and
#          the disk reserve stop fills while go test still passes over CONNECT (go's own GETs to proxy.golang.org, and
#          a tunnel more than the filter's), and a fill that a task cap or the reserve stopped is a failed fill record
#          with that reason; six misses at once fill no more than the file cap; eviction keeps the store under its
#          limit and the newest entries; a write past the kernel limit as agentbox-proxy gets EDQUOT; after budget.set
#          lowers the limit below what the store holds, the next miss evicts and fills; budget.set reaches the running
#          proxy. A-G11: no request naming a GOPRIVATE path reaches the cache path, the checksum client or the upstream.
#          A-G12: agent.remove deletes the store; cache.purge empties one agent's only; a proxy killed mid-fill (its
#          temp file there at the kill) leaves no temp file, orphan blob or row without blob; a fill whose task is
#          revoked mid-download (its temp file there at the stop) inserts no row and records failed, gone. A-G13:
#          agentboxd, auditd, the proxy, keys and git run one more seccomp filter than their units give;
#          BTRFS_IOC_SUBVOL_CREATE gets EOPNOTSUPP under it as agentbox-proxy, agentbox-git and agentbox (also with
#          0xdead00000000 in cmd); a nested subvolume in a cache store raises the
#          sweep's alert. C-G3: the off-list, LLM vendor, deputy host, plain HTTP (#286), name-rejected and dial-failed
#          refusals in the §5.6 CONNECT format, through the forwarder and from Python and Go clients, with agentbox why;
#          rootd never resolves an off-list name; with 50 entries no refusal names another; the four rejected answers
#          give the same bytes apart from the id; net.allow_domain for a vendor host is FLOOR_NEVER{vendor_host}. C-G4:
#          budget.set refuses day shares above the box cap and writes the day shares rootd recomputes at agent.add.
# clear    A-G16 (#910): the signed clear of a workspace empties its agent's store before the clear's INTENT. The same fakes, and the
#          git gate's GitHub stand-in on 127.0.0.1:7900+ID for a push. Tasks start with no launch (AGENTBOX_TEST_NO_LAUNCH)
#          and ask the cache on their proxy socket, as the agent. The laptop's own agentbox approve signs each clear.
#          A-G16.1: a task gets 30 modules, which taints it and its workspace; for the next task none is fetched again. After the
#          clear the store has no row, no blob and no checksum state, the purge's RESULT comes before the clear's INTENT, and
#          the next task's requests are all fetched again. A-G16.2: with agentbox-proxy inactive, rootd makes the store again, a new
#          subvolume with the same limit, and the proxy stays inactive. A-G16.3: with the proxy stopped by SIGSTOP the clear is
#          refused CACHE_PURGE_FAILED, after 30 s and before 60 s, with no INTENT and the taint as it was, and the next
#          task's push asks for a signature; once the proxy goes on, a new review and clear runs, and a push asks for none.
#          A-G16.4: rootd killed between the purge and the INTENT leaves an empty store and a tainted workspace, and a new
#          review and clear runs. Full quota (ARCHITECTURE.md §11): an agent over its own 64 MiB can write nothing, a write that
#          the quota refused gave its file a change time that no snapshot gets, and the proxy says that it can't empty the
#          store; the clear runs all the same, with a new store and the same proxy.
# Test builds: A-G6's proxy that writes no taint record and A-G8's hostile proxy are hack/gocache-gate/standin (the
# real cache behind each task's proxy.sock, its own CONNECT to the fake upstream through the allow_private4 tuple),
# run under a unit of its own while the release's proxy and its socket unit are stopped.
# Not here: A-G3's live proxy.golang.org facts (this network can't reach it), A-G9's attach socket (hack/keys-gate.sh's
# #90 attach section) and app egress sockets (none exists yet), A-G14's 24 h fuzz (runs of its own at a tag), and
# C-G3's replayed CLI sessions (hack/keys-gate.sh runs the real CLIs).
# PASS/FAIL lines go to .vm/gocache-gate.txt, command output to .vm/gocache-gate.log; exit 1 on any FAIL.
# AGENTBOX_VM_ID and AGENTBOX_ISO_DIR pass through to vm.sh and gate.sh. Test VMs only (password "x").
set -eu
ROOT=$(cd "$(dirname "$0")/.." && pwd)
cd "$ROOT"
VM="$ROOT/.vm"
[ $# -gt 0 ] || set -- install checks clear
OUT="$VM/gocache-gate.txt" LOG="$VM/gocache-gate.log"
UP_PORT=$((7800 + ${AGENTBOX_VM_ID:-0})) SUM_PORT=$((7850 + ${AGENTBOX_VM_ID:-0}))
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
vm_off() { echo 'systemctl poweroff' | root >/dev/null 2>&1 || :; i=0
  while running; do i=$((i+1)); [ $i -lt 60 ] || kill "$(cat "$VM/qemu.pid")"; sleep 2; done; }
# up: a fresh boot with the upstreams' ports forwarded, and clear's GitHub stand-in's, whatever ran before
up() { ! running || vm_off; { AGENTBOX_VM_FWD="$UP_PORT $SUM_PORT ${GH_PORT:-}" hack/vm.sh boot >>"$LOG" 2>&1 & }; wait_boot none 900 || die "no SSH (see $VM/boot-*.log)"
  echo '[ "$(timeout 600 systemctl is-system-running --wait)" = running ] || systemctl --failed --no-pager' | root >>"$LOG" 2>&1 || :; }
guest() {
  root >"$VM/guest.out" 2>>"$LOG" || :
  while IFS= read -r l; do case $l in PASS*|FAIL*) log "$l" ;; *) printf '%s\n' "$l" >>"$LOG" ;; esac; done <"$VM/guest.out"
  grep -q '^fails=' "$VM/guest.out" || log "FAIL the check block on the VM did not finish (see $LOG)"
}
# upstreams: once per run, the fake upstreams on the host, with their files in $K
upstreams() {
  [ -z "${UPID:-}" ] || return 0
  K="$VM/gocache"
  mkdir -p "$K" && rm -f "$K/vkey"
  TOKEN=$(od -An -N16 -tx1 /dev/urandom | tr -d ' \n')
  go build -o "$K/upstream" ./hack/gocache-gate/upstream || die "build the fake upstream"
  "$K/upstream" -listen "127.0.0.1:$UP_PORT" -sum "127.0.0.1:$SUM_PORT" -token "$TOKEN" -out "$K" >>"$LOG" 2>&1 &
  UPID=$!
  trap 'kill $UPID 2>/dev/null' EXIT
  i=0; until [ -s "$K/vkey" ]; do i=$((i+1)); [ $i -lt 50 ] || die "the fake upstream did not start"; sleep 0.2; done
}

for s; do case $s in
install)
  hack/gate.sh none >>"$LOG" 2>&1 || die "hack/gate.sh none failed; see $VM/gate-none.txt"
  log "PASS install: hack/gate.sh none (install, release pipeline, firstboot, no failed units)" ;;
release)
  up
  V=0.0.2-dev$(date +%s) R=$(mktemp -d "$VM/rel.XXXXXX")
  make -s release VERSION="$V" MINISIGN_KEY="$VM/keys/minisign.key" DIST="$R" >/dev/null || die "make release"
  hack/vm.sh ssh 'rm -rf /tmp/rel && mkdir /tmp/rel && tar -xz -C /tmp/rel' < "$R/agentbox-$V.tgz"
  rm -rf "$R"
  echo 'sh /tmp/rel/install.sh --from-firstboot' | root >>"$LOG" 2>&1 || die "install.sh $V failed; see $LOG"
  log "installed release $V" ;;
checks)
  upstreams
  GOOS=linux GOARCH="$(cat "$VM/arch")" CGO_ENABLED=0 go build -o "$K/standin" ./hack/gocache-gate/standin || die "build the proxy test builds"
  GOOS=linux GOARCH="$(cat "$VM/arch")" CGO_ENABLED=0 go build -o "$K/gate-dns" ./hack/gate-dns || die "build gate-dns"
  up
  printf 'TOKEN=%s\nUP_PORT=%s\nSUM_PORT=%s\n' "$TOKEN" "$UP_PORT" "$SUM_PORT" > "$K/env"
  tar -C "$K" -cf - env ca.pem vkey gosum fixture standin gate-dns | hack/vm.sh ssh 'rm -rf /tmp/gate-cache && mkdir /tmp/gate-cache && tar -C /tmp/gate-cache -xf -'
  tar -cf - -C "$ROOT/image" task -C "$ROOT/hack" gate-image | hack/vm.sh ssh 'rm -rf /tmp/gate-image && mkdir /tmp/gate-image && tar -C /tmp/gate-image -xf -'
  guest <<'EOF'
fails=0
cd / # runuser keeps the working dir, and the agent can't enter the admin's home
check() { if (eval "$2") >>/tmp/gate-check.log 2>&1; then echo "PASS $1"; else echo "FAIL $1"; fails=$((fails+1)); fi; }
K=/tmp/gate-cache
. $K/env
# a rerun on the same box gets new agents: fresh workspaces, stores and audit trails for every check
R=$(( $(cat /var/tmp/gate-cache-run 2>/dev/null || echo 0) + 1 )); echo $R > /var/tmp/gate-cache-run
A1=ga$R A2=gb$R A3=gc$R A4=gd$R A5=ge$R A6=gf$R A7=gg$R
chmod 0700 $K && chmod 0644 $K/ca.pem $K/vkey && chmod 0755 $K/standin $K/fixture $K/gate-dns
B=/var/lib/agentbox/current/bin/agentbox
E=/var/lib/agentbox/control/egress
WS=/var/lib/agentbox/data/workspaces
C=/var/lib/agentbox/data/cache
DB=/var/lib/agentbox/rootd.db
IMG=localhost/agentbox-task:gate
RS=/run/systemd/system
G=/var/tmp/gate
P=$G/standin.log # the test builds' own request log
RG=/run/gocache-gate # what the release's proxy reads: its PrivateTmp hides /var/tmp
PUB=192.88.96.60 SPUB=192.88.96.61 DROP=192.88.96.64 # proxy.golang.org, sum.golang.org and a name whose SYNs the gate drops: public by prefix
PU=$(id -u agentbox-proxy)
mkdir -p $G $RG && chmod 0755 $G $RG
cp $K/standin $K/ca.pem $K/vkey $K/gate-dns $G/ && chmod 0755 $G/standin $G/gate-dns && install -m 0644 $K/ca.pem $RG/ca.pem
UP=https://proxy.golang.org:$UP_PORT SUM=https://sum.golang.org:$SUM_PORT
up() { curl -sS --cacert $K/ca.pem --resolve proxy.golang.org:$UP_PORT:10.0.2.2 --resolve sum.golang.org:$SUM_PORT:10.0.2.2 "$@"; } # the fakes, as root
ctl() { up -X POST "$UP/_ctl/$TOKEN/$1" >/dev/null; }
uplog() { up "$UP/_ctl/$TOKEN/log"; }
# arec TYPE [key=value...]: the audit records of TYPE whose body (or producer=) match, as "seq producer body"
cat > $G/arec.py <<'PY'
import glob, json, sys
t, want = sys.argv[1], dict(a.split("=", 1) for a in sys.argv[2:])
recs = []
for p in glob.glob("/var/lib/agentbox/audit/seg-*.jsonl"):
    for l in open(p, errors="replace"):
        try:
            r = json.loads(l)
        except ValueError:
            continue
        b = r.get("body") or {}
        if r.get("type") == t and all((r.get("producer") if k == "producer" else str(b.get(k))) == v for k, v in want.items()):
            recs.append((r["seq"], r["producer"], json.dumps(b, sort_keys=True)))
for r in sorted(recs):
    print(*r)
PY
arec() { python3 $G/arec.py "$@"; }
# store AGENT: "<rows> <blobs> <tmp files>" of the agent's cache store
store() { echo "$(python3 -c "import sqlite3,sys; print(sqlite3.connect('file:$C/$1/index.db?mode=ro', uri=True).execute('select count(*) from entries').fetchone()[0])" 2>/dev/null || echo 0) $(ls $C/$1/blobs 2>/dev/null | wc -l) $(ls -A $C/$1/tmp 2>/dev/null | wc -l)"; }
# consistent AGENT: every row has its blob and every blob a row
consistent() { python3 - "$C/$1" <<'PY'
import os, sqlite3, sys
d = sys.argv[1]
rows = {r[0] for r in sqlite3.connect("file:%s/index.db?mode=ro" % d, uri=True).execute("select sha256 from entries")}
blobs = set(os.listdir(d + "/blobs"))
print(len(rows), len(blobs), os.listdir(d + "/tmp"))
sys.exit(not (rows == blobs and not os.listdir(d + "/tmp")))
PY
}
# mismatched AGENT TASK KEY: TASK's fill of KEY was refused sum_mismatch, and left no row and no blob in AGENT's store
mismatched() { h=$(arec CACHE event=sum_mismatch agent=$1 task=$2 key=go:$3 | sed -n 's/.*"sha256": "\([0-9a-f]*\)".*/\1/p') &&
  echo "$3: $h" && [ -n "$h" ] && [ ! -e $C/$1/blobs/$h ] &&
  ! python3 -c "import sqlite3,sys; sys.exit(not sqlite3.connect(\"file:$C/$1/index.db?mode=ro\", uri=True).execute(\"select 1 from entries where key=?\", (\"go:$3\",)).fetchone())"; }
# pj: the release's proxy's journal this boot, once journald has taken in what it was sent, without the log package's
# date and time, so each line starts with what the proxy logged
pj() { journalctl --sync 2>/dev/null || :; journalctl -b -u agentbox-proxy.service -o cat | sed 's|^[0-9]*/[0-9]*/[0-9]* [0-9:]* ||'; }
# reqs TASK: the requests TASK sent on its proxy.sock, from the proxy's journal: cache requests, tunnels, refusals
reqs() { pj | grep -cE "^task $1 (CONNECT [^ ]*: tunnel to |[A-Z]+ \")|^DENY by=proxy task=$1 " || :; }
ended() { $B task list | python3 -c 'import json,sys; sys.exit(not [t for t in json.load(sys.stdin)["tasks"] if t["task"]==sys.argv[1] and t.get("end_reason")])' "$1"; }
# task AGENT SCRIPT: one task through task.start; prints what the script printed and returns its exit code; the id goes
# to $G/last
task() { o=$WS/$1/.gate-out; rm -f $o $WS/$1/.gate-rc
  printf '(\n%s\n) </dev/null > /workspace/.gate-out 2>&1; echo $? > /workspace/.gate-rc\n' "$2" |
    $B task new --agent $1 --cli sh --deadline 15m > $G/new; r=$?
  sed -n 's/.*"task":"\(task_[0-9A-Z]*\)".*/\1/p' $G/new > $G/last
  [ $r = 0 ] && [ -s $G/last ] || { cat $G/new; return 99; }
  i=0; while [ ! -e $WS/$1/.gate-rc ]; do i=$((i+1)); [ $i -lt 6000 ] || { echo "task $(cat $G/last): no result"; return 98; }
    # a task stopped from outside (A-G12) writes no result: stop waiting once it has ended
    [ $((i % 20)) != 0 ] || ! ended "$(cat $G/last)" || [ -e $WS/$1/.gate-rc ] || { echo "task $(cat $G/last): ended with no result"; return 97; }
    sleep 0.1; done
  i=0; until ended "$(cat $G/last)"; do i=$((i+1)); [ $i -lt 300 ] || break; sleep 0.1; done
  cat $o; return "$(cat $WS/$1/.gate-rc)"; }
# overconnect AGENT: AGENT's task runs go mod download -x and go test in fx. go test passes, and go itself got files
# from proxy.golang.org over CONNECT: GETs past the filter in go's own log, and more tunnels to it in the proxy's
# journal than the filter's one live-check tunnel
overconnect() { task $1 'cd fx && go mod download -x 2> /tmp/dl; echo "past_filter $(grep -c "^# get https://proxy.golang.org/" /tmp/dl)"; go test ./... 2>&1' > $G/oc
  oc=$(cat $G/last); cat $G/oc; echo "tunnels $(pj | grep -c "^task $oc CONNECT proxy.golang.org:443: tunnel to ")"
  grep -q "^ok[[:space:]]*example.com/fx" $G/oc && [ "$(sed -n "s/^past_filter //p" $G/oc)" -gt 0 ] &&
  [ "$(pj | grep -c "^task $oc CONNECT proxy.golang.org:443: tunnel to ")" -ge 2 ]; }
# proxyup: the release's proxy runs (a task's register starts it; so does this)
proxyup() { systemctl start agentbox-proxy.service && for i in $(seq 50); do systemctl is-active -q agentbox-proxy.service && return 0; sleep 0.1; done; return 1; }
# testbuild OPTS: one of A-G6's and A-G8's test builds of the proxy in place of the release's, under a unit of its own,
# with svc-proxy.sock from systemd; real: the release's proxy back, which the next task's register starts
testbuild() { systemctl stop agentbox-proxy.service agentbox-proxy-svc.socket gocache-standin.service gocache-standin.socket 2>/dev/null
  systemctl reset-failed gocache-standin.service gocache-standin.socket 2>/dev/null; rm -f /run/agentbox-rootd/svc-proxy.sock
  touch $P && chown agentbox-proxy:agentbox-proxy $P # the test builds run as agentbox-proxy, and $G is root's
  systemd-run -q --unit=gocache-standin --socket-property=ListenStream=/run/agentbox-rootd/svc-proxy.sock --socket-property=SocketMode=0600 \
    -p User=agentbox-proxy -p Group=agentbox-proxy -p NoNewPrivileges=yes \
    $G/standin serve -upstream 10.0.2.2:$UP_PORT -sum-upstream 10.0.2.2:$SUM_PORT -vkey $G/vkey -ca $G/ca.pem -log $P "$@" &&
  systemctl start gocache-standin.service && for i in $(seq 50); do systemctl is-active -q gocache-standin.service && return 0; sleep 0.1; done; return 1; }
real() { if systemctl is-active -q gocache-standin.socket || systemctl is-active -q gocache-standin.service; then
    systemctl stop gocache-standin.service gocache-standin.socket; rm -f /run/agentbox-rootd/svc-proxy.sock; fi
  systemctl reset-failed gocache-standin.service gocache-standin.socket 2>/dev/null; systemctl start agentbox-proxy-svc.socket; }
# pdrops: packets the ruleset dropped in every drop rule that names agentbox-proxy (nft prints its uid as a number)
pdrops() { nft list chain inet agentbox output | grep -E "meta skuid (${PU} |\{[^}]*[{ ]${PU}[ ,}])" |
  sed -n 's/.* counter packets \([0-9]*\) .* drop$/\1/p' | awk '{n += $1} END {print n + 0}'; }
# dns NAME=ADDR,...: gate-dns answers exactly these records (and the two Go hosts), relays the rest, and resolved forgets
# what it cached
dns() { systemctl stop gc-dns.service 2>/dev/null; systemctl reset-failed gc-dns.service 2>/dev/null; dnsargs=
  for dnsrec; do dnsargs="$dnsargs -a $dnsrec"; done # names of its own: the rj loop below runs over $a
  # shellcheck disable=SC2086 # one -a flag per record
  systemd-run -q --unit=gc-dns $G/gate-dns -listen 127.0.0.153:53 -upstream 10.0.2.3:53 -a proxy.golang.org=$PUB -a sum.golang.org=$SPUB -a ping.gate.test=192.88.96.99 $dnsargs || return 1
  for n in $(seq 50); do resolvectl flush-caches; resolvectl query -4 ping.gate.test >/dev/null 2>&1 && return 0; sleep 0.2; done; return 1; }

# --- setup: the image with the test CA, five agents, proxy.golang.org's name and route, the proxy's test CA and key ---
# right after boot the slirp DNS can miss a first lookup: wait for it, and try the build again once. The build's RUN
# steps use the box's own resolver (--network=host): on some host networks slirp answers DNS over IPv6 only, and a
# build container gets the IPv4 server
for i in $(seq 30); do getent hosts registry-1.docker.io >/dev/null && break; sleep 2; done
build1() { podman build -q --network=host -t $IMG -f /tmp/gate-image/gate-image/Containerfile /tmp/gate-image/task </dev/null >/dev/null; }
build() { build1 || { sleep 10; build1; }; }
# podman save won't write over the archive an earlier run on this box left
check "hack/gate-image builds on the box, with the gate's CA in its trust store" 'build &&
  cp $K/ca.pem $G/gate-ca.crt && printf "FROM %s\nCOPY gate-ca.crt /usr/local/share/ca-certificates/gate-ca.crt\nRUN update-ca-certificates >/dev/null\n" $IMG > $G/Containerfile &&
  podman build -q -t $IMG-ca -f $G/Containerfile $G </dev/null >/dev/null && rm -f $G/image.tar && podman save -o $G/image.tar $IMG-ca && chmod 0644 $G/image.tar'
# the load as rootd's own: in the agent's user manager, with a bound on its page cache (#757)
for a in $A1 $A2 $A3 $A4 $A5; do
  check "agent add $a, and the task image in its podman" '{ $B agent add --name $a || $B agent list | grep -q "\"name\":\"$a\""; } && u=$(id -u ag-$a) &&
    i=0; until systemctl is-active -q user@$u.service; do i=$((i+1)); [ $i -lt 50 ] || exit 1; sleep 0.2; done &&
    systemd-run --user -M ag-$a@ --wait --quiet --collect -p MemoryHigh=256M /usr/bin/podman load -q -i $G/image.tar </dev/null'
  find $WS/$a -mindepth 1 -delete 2>/dev/null || :
done
mkdir -p $E && for a in $A1 $A2 $A4 $A5; do printf '# gate: the human-added deputy hosts\nproxy.golang.org:443\nsum.golang.org:443\n' > $E/$a.list; done
# C-G3: gc's list has 50 entries and no deputy host; rj and drop are the refusals' names
{ echo "# gate: 50 entries"; for i in $(seq -w 1 47); do echo "e$i.gate.test:443"; done; echo rj.gate.test:443; echo drop.gate.test:443; echo nx.gate.test:443; } > $E/$A3.list
chmod 0644 $E/*.list
mkdir -p /run/systemd/resolved.conf.d
printf '[Resolve]\nDNS=127.0.0.153\nDomains=~.\n' > /run/systemd/resolved.conf.d/90-gocache-gate.conf
systemctl restart systemd-resolved.service
check "gate-dns answers proxy.golang.org with $PUB and sum.golang.org with $SPUB through resolved (this boot only), and the box still resolves public names" '
  dns drop.gate.test=$DROP && resolvectl query -4 proxy.golang.org | grep -q "$PUB" && resolvectl query -4 sum.golang.org | grep -q "$SPUB" &&
  resolvectl query -4 example.com >/dev/null'
check "the fake upstreams' ports are approved for agentbox-proxy (allow_private4 in rootd.db), $PUB:443 and $SPUB:443 go to them, and $DROP drops SYNs" '
  for p in $UP_PORT $SUM_PORT; do python3 -c "import sqlite3; c=sqlite3.connect(\"$DB\"); c.execute(\"insert or ignore into set_elements values (\x27allow_private4\x27, \x27$PU . 10.0.2.2 . $p\x27, NULL)\"); c.commit()" || exit 1; done &&
  $B egress refill >/dev/null && nft list set inet agentbox allow_private4 | grep -q "10.0.2.2 . $UP_PORT" &&
  nft list set inet agentbox allow_private4 | grep -q "10.0.2.2 . $SUM_PORT" &&
  nft -f - <<NFT
table ip gocachegate {
  chain nat { type nat hook output priority dstnat; policy accept; ip daddr $PUB tcp dport 443 dnat to 10.0.2.2:$UP_PORT
    ip daddr $SPUB tcp dport 443 dnat to 10.0.2.2:$SUM_PORT; }
  chain synd { type filter hook output priority 10; policy accept; ip daddr $DROP tcp dport 443 counter drop; }
}
NFT
'
check "the fake upstreams answer on 10.0.2.2:$UP_PORT and :$SUM_PORT (as root): proxy.golang.org 404 under /sumdb/ as the real one (#445), sum.golang.org the checksum database" '
  up -o /dev/null -w "%{http_code}" $UP/example.com/m/@v/list | grep -qx 200 &&
  up -o /dev/null -w "%{http_code}" $UP/sumdb/sum.golang.org/supported | grep -qx 404 &&
  up -o /dev/null -w "%{http_code}" $UP/sumdb/sum.golang.org/latest | grep -qx 404 && up $SUM/latest | grep -q "^go.sum database tree$"'
mkdir -p $RS/agentboxd.service.d $RS/agentbox-rootd.service.d $RS/agentbox-proxy.service.d
printf '[Service]\nEnvironment=AGENTBOX_TEST_CLI=sh\n' > $RS/agentboxd.service.d/50-gocache.conf
printf '[Service]\nEnvironment=AGENTBOX_TEST_TASK_IMAGE=%s-ca\nExecStart=\nExecStart=%s rootd --sweep-interval 10s\n' $IMG $B > $RS/agentbox-rootd.service.d/50-gocache.conf
printf '[Service]\nEnvironment=SSL_CERT_FILE=%s/ca.pem "AGENTBOX_TEST_SUMDB=%s"\n' $RG "$(cat $K/vkey)" > $RS/agentbox-proxy.service.d/50-gocache.conf
systemctl daemon-reload
check "agentboxd with AGENTBOX_TEST_CLI=sh, rootd with the gate's image and a 10 s cache sweep, the proxy with the test CA and checksum key" '
  systemctl restart agentbox-rootd.service agentboxd.service && systemctl try-restart agentbox-proxy.service &&
  systemctl is-active -q agentbox-rootd && systemctl is-active -q agentboxd && systemctl show -P ExecStart agentbox-rootd.service | grep -q "sweep-interval 10s" &&
  systemctl show -P Environment agentbox-proxy.service | grep -q AGENTBOX_TEST_SUMDB='
uplog > /dev/null
cp -r $K/fixture $WS/$A1/fx && cp $K/vkey $WS/$A1/.vkey && chown -R ag-$A1:ag-$A1 $WS/$A1

# --- A-G3: the go command's behavior the filter rests on, in the image's Go source and as go behaves ---
mkdir -p $WS/$A1/.ag3
cat > $WS/$A1/.ag3/facts.sh <<'SH'
# facts.sh: section 3.2's go facts in the image's Go source, a line each that holds
G=$(go env GOROOT)/src/cmd/go/internal V=$(go env GOROOT)/src/vendor/golang.org/x
go version
# GOPROXY moves on only on 404 or 410: TryProxies' rule, and web's mapping of exactly those two to fs.ErrNotExist
grep -q "isNotExistErr := errors.Is(err, fs.ErrNotExist)" $G/modfetch/proxy.go &&
  grep -q "return target == fs.ErrNotExist && (e.StatusCode == 404 || e.StatusCode == 410)" $G/web/api.go && echo fallback
grep -q 'sumdb/"+c.name+"/supported' $G/modfetch/sumdb.go && echo supported
grep -q "^func checkModSum(" $G/modfetch/fetch.go && grep -q "useSumDB(mod)" $G/modfetch/fetch.go && echo checkModSum
grep -q "Proxy: *http.ProxyFromEnvironment" $G/web/http.go && grep -q "IsLoopback()" $V/net/http/httpproxy/proxy.go && echo loopback
# an explicit -mod: setDefaultBuildMod's first statement returns before the vendor default (goModDirtyError has the
# same if line)
sed -n '/^func setDefaultBuildMod(/,/^}/p' $G/modload/init.go |
  awk 'NR == 2 && $0 == "\tif cfg.BuildModExplicit {" {b = 1; next} b && $0 == "\t\treturn" {ok = 1} b && $0 == "\t}" {exit} END {exit !ok}' &&
  echo explicit-mod
grep -q "sum.golang.org+033de0ae+Ac4zctda0e5eza+HJyk9SxEdh+s3Ux18htTTAD8OuAn8" $G/modfetch/key.go && echo key
grep -q 'GONOSUMDB, GONOSUMDBChanged = EnvOrAndChanged("GONOSUMDB", GOPRIVATE)' $G/cfg/cfg.go && echo gonosumdb
SH
cat > $WS/$A1/.ag3/rec.py <<'PY'
# rec.py PORT LOG RULES: behave.sh's first GOPROXY entry. It logs each request path and answers with no body: 404, or
# the status the rules file gives the path (lines "PATH STATUS", read at each request)
import http.server, sys
port, logf, rulesf = int(sys.argv[1]), sys.argv[2], sys.argv[3]
class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        with open(logf, "a") as f:
            f.write(self.path + "\n")
        rules = dict(l.split() for l in open(rulesf) if l.strip())
        self.send_response(int(rules.get(self.path, 404)))
        self.send_header("Content-Length", "0")
        self.end_headers()
    def log_message(self, *a):
        pass
s = http.server.ThreadingHTTPServer(("127.0.0.1", port), H)
open(logf + ".ready", "w").close()
s.serve_forever()
PY
cat > $WS/$A1/.ag3/behave.sh <<'SH'
# behave.sh: section 3.2's go facts as go behaves. GOPROXY's first entry is rec.py, the next proxy.golang.org through
# the proxy, as rootd sets them with the filter first; each step prints a line, then rec lines show what rec was asked
D=/tmp/ag3 R=/tmp/ag3/rec.log Q=/tmp/ag3/rules
rm -rf $D && mkdir $D && : > $Q && cd $D
python3 /workspace/.ag3/rec.py 8090 $R $Q & rp=$!
for i in $(seq 100); do [ -e $R.ready ] && break; sleep 0.1; done
export GOPROXY=http://127.0.0.1:8090,https://proxy.golang.org GOSUMDB="$(cat /workspace/.vkey)"
# each step has a module cache of its own (GOMODCACHE=$D/cN): a file an earlier step fetched is asked for again. Within
# one query go asks for the .info of the version it picked where the list came from: go list -m -versions fetches the
# latest version's .info and go.mod for its retractions
# dl CACHE MOD@V: the version go mod download -json reports, and its error or ok
dl() { GOMODCACHE=$D/$1 go mod download -json "$2" > $D/dl.json 2>/dev/null
  python3 -c 'import json, sys; d = json.load(open(sys.argv[1])); print(d.get("Version"), d.get("Error", "ok"))' $D/dl.json; }
mkdir m && cd m && printf 'module example.com/b\n\ngo 1.21\n' > go.mod
# rec's 200 with an empty list for pseudo: go asks it for @latest next; a 410 and a 403 for two .info files
printf '/example.com/pseudo/@v/list 200\n/example.com/m/@v/v1.2.0.info 410\n/example.com/m/@v/v1.0.0.info 403\n' > $Q
echo "versions $(GOMODCACHE=$D/c1 go list -m -versions example.com/m 2>&1)"
echo "latest $(GOMODCACHE=$D/c2 go list -m example.com/pseudo@latest 2>&1)"
echo "download $(dl c3 example.com/m@v1.1.0)"
echo "gone $(dl c4 example.com/m@v1.2.0)"
echo "forbidden $(dl c5 example.com/m@v1.0.0)"
# a module with vendor/: its package by default, and with an explicit -mod
mkdir -p $D/vd/vendor/example.com/w/m01 && cd $D/vd && cp /workspace/fx/go.sum . &&
  printf 'module example.com/vd\n\ngo 1.21\n\nrequire example.com/w/m01 v1.0.0\n' > go.mod &&
  printf '# example.com/w/m01 v1.0.0\n## explicit; go 1.21\nexample.com/w/m01\n' > vendor/modules.txt &&
  printf 'package m01\n\nfunc F() int { return 1 }\n' > vendor/example.com/w/m01/m.go &&
  printf 'package vd\n\nimport "example.com/w/m01"\n\nvar X = m01.F()\n' > v.go
echo "vendor $(GOMODCACHE=$D/c6 go list -f '{{.Dir}}' example.com/w/m01 2>/dev/null)"
echo "explicit $(GOMODCACHE=$D/c7 go list -mod=readonly -f '{{.Dir}}' example.com/w/m01 2>/dev/null)"
# an import that no requirement provides, in go build and go test
mkdir $D/ub && cd $D/ub && printf 'module example.com/ub\n\ngo 1.21\n' > go.mod && printf 'package ub\n\nimport _ "example.com/m"\n' > ub.go
n=$(wc -l < $R)
echo "build $(GOMODCACHE=$D/c8 go build ./... 2>&1 | grep -c 'no required module provides package example.com/m')"
echo "test $(GOMODCACHE=$D/c9 go test ./... 2>&1 | grep -c 'no required module provides package example.com/m')"
echo "asked_after_build $(( $(wc -l < $R) - n ))"
kill $rp
sed 's/^/rec /' $R
SH
chown -R ag-$A1:ag-$A1 $WS/$A1/.ag3
check "A-G3 in the image's Go source: GOPROXY falls back only on 404/410 (TryProxies, and web's mapping of those two), the sumdb probe, checkModSum, loopback proxies skipped, an explicit -mod skips the vendor default (setDefaultBuildMod), the pinned key, GONOSUMDB from GOPRIVATE" '
  task $A1 "sh .ag3/facts.sh" > $G/facts; cat $G/facts; [ "$(grep -cx "fallback\|supported\|checkModSum\|loopback\|explicit-mod\|key\|gonosumdb" $G/facts)" = 7 ]'
# as go behaves, with a first entry of the task's own in place of the filter: the fills and the cache see nothing
uplog > /dev/null
task $A1 "sh .ag3/behave.sh" > $G/ag3 2>&1; uplog > $G/ag3-up; cat $G/ag3 $G/ag3-up
check "A-G3 go asks the first GOPROXY entry first for each request type (@v/list, @latest, .info, .mod, .zip, the checksum database's /supported), and after its 404 or 410 goes on to proxy.golang.org, and past that one's 404 for /supported to sum.golang.org itself (#445)" '
  for p in /example.com/m/@v/list /example.com/pseudo/@latest /example.com/m/@v/v1.1.0.info /example.com/m/@v/v1.1.0.mod /example.com/m/@v/v1.1.0.zip \
    /sumdb/sum.golang.org/supported /example.com/m/@v/v1.2.0.info; do grep -qx "rec $p" $G/ag3 || { echo "the first entry got no $p"; exit 1; }; done &&
  grep -qx "versions example.com/m v1.0.0 v1.1.0 v1.2.0" $G/ag3 && grep -qx "download v1.1.0 ok" $G/ag3 && grep -qx "gone v1.2.0 ok" $G/ag3 &&
  for p in /example.com/m/@v/list /example.com/m/@v/v1.1.0.zip /sumdb/sum.golang.org/supported /example.com/m/@v/v1.2.0.info sum.golang.org/lookup/example.com/m@v1.1.0; do
    grep -qx "GET $p" $G/ag3-up || { echo "the fakes got no $p"; exit 1; }; done'
check "  ... and otherwise takes the first entry's answer: its 200 with an empty list ends the @latest query, its 403 the download, with no request to proxy.golang.org" '
  grep -q "^latest .*no matching versions for query \"latest\"" $G/ag3 && grep -qx "rec /example.com/pseudo/@v/list" $G/ag3 &&
  grep -q "^forbidden v1.0.0 .*127.0.0.1:8090/example.com/m/@v/v1.0.0.info: 403 Forbidden" $G/ag3 &&
  ! grep -q pseudo $G/ag3-up && ! grep -q "^GET /example.com/m/@v/v1.0.0" $G/ag3-up'
check "A-G3 an explicit -mod makes go ignore vendor/ (setDefaultBuildMod): the vendored package then comes from the module cache" '
  grep -qx "vendor /tmp/ag3/vd/vendor/example.com/w/m01" $G/ag3 && grep -qx "explicit /tmp/ag3/c7/example.com/w/m01@v1.0.0" $G/ag3'
check "A-G3 build commands never resolve an unpinned version: go build and go test of an import no requirement provides fail, and ask no GOPROXY entry" '
  grep -qx "build 1" $G/ag3 && grep -qx "test 1" $G/ag3 && grep -qx "asked_after_build 0" $G/ag3'

# --- A-G4: warm start, through the release's proxy ---
ctl "slow?ms=300&rate=2000000" # about a 20 Mbit/s path with 300 ms per file, as a far upstream
d0=$(pdrops)
uplog > /dev/null
task $A1 "cd fx && t0=\$(date +%s%N); go mod download; r=\$?; echo dl_ms=\$(( (\$(date +%s%N)-t0)/1000000 )); go test ./...; echo rc=\$r" > $G/w1 2>&1; T1=$(cat $G/last)
uplog > $G/w1-up
task $A1 "cd fx && t0=\$(date +%s%N); go mod download; r=\$?; echo dl_ms=\$(( (\$(date +%s%N)-t0)/1000000 )); go test ./...; echo rc=\$r" > $G/w2 2>&1; T2=$(cat $G/last)
uplog > $G/w2-up
cat $G/w1 $G/w2
d1=$(sed -n 's/^dl_ms=//p' $G/w1) d2=$(sed -n 's/^dl_ms=//p' $G/w2)
echo "warm start: first go mod download $d1 ms, second $d2 ms"
# the live-check tunnel closes when the task's sockets go: wait for the proxy's line
for i in $(seq 50); do pj | grep -q "^task $T2 CONNECT proxy.golang.org:443: tunnel closed" && break; sleep 0.2; done
pj | grep "^task $T2 " | grep -v '^task [^ ]* GET "/_cache/' || :
check "A-G4 a 64-module fixture: both tasks pass go test" 'grep -q "^ok[[:space:]]*example.com/fx" $G/w1 && grep -q "^ok[[:space:]]*example.com/fx" $G/w2'
check "A-G4 the first task's fills: one ACKed fill record per file (64 .mod, 64 .zip)" '
  [ "$(arec CACHE event=fill result=stored task=$T1 | grep -c "\"key\": \"go:example.com/w/m[0-9]*@v1.0.0.mod\"")" = 64 ] &&
  [ "$(arec CACHE event=fill result=stored task=$T1 | grep -c "\"key\": \"go:example.com/w/m[0-9]*@v1.0.0.zip\"")" = 64 ]'
check "A-G4 the first task's fills check their files against sum.golang.org itself, a lookup for each module, and never ask proxy.golang.org for the checksum database (#445); the second task's go asks the checksum database nothing" '
  echo "lookups $(grep -c "^GET sum.golang.org/lookup/example.com/w/m[0-9]*@v1.0.0$" $G/w1-up)" &&
  [ "$(grep -c "^GET sum.golang.org/lookup/example.com/w/m[0-9]*@v1.0.0$" $G/w1-up)" -ge 64 ] && ! grep -q "^GET /sumdb/" $G/w1-up $G/w2-up &&
  ! grep -q "^GET sum.golang.org/" $G/w2-up'
check "A-G4 the second task opens exactly one CONNECT to proxy.golang.org (the live-check tunnel), under 2 MiB down, and fills nothing" '
  [ "$(pj | grep -c "^task $T2 CONNECT proxy.golang.org:443: tunnel to $PUB:443$")" = 1 ] && [ "$(pj | grep -c "^task $T2 CONNECT ")" = 2 ] &&
  down=$(pj | sed -n "s/^task $T2 CONNECT proxy.golang.org:443: tunnel closed, [0-9]* bytes up, \([0-9]*\) down$/\1/p") &&
  echo "down $down" && [ "$down" -lt 2097152 ] && [ -z "$(arec CACHE event=fill task=$T2)" ]'
check "A-G4 the second go mod download takes under 6 s and at most a third of the first" '[ "$d2" -lt 6000 ] && [ $((d2 * 3)) -le "$d1" ]'
check "A-G4 the proxy dialed only rootd's answer, and its nft drop counters stay at 0" '[ "$d0" = 0 ] && [ "$(pdrops)" = 0 ] &&
  nft list set inet agentbox proxy_dst4 | grep -q "$PUB . 443" && [ -z "$(pj | grep "^task $T1 CONNECT .*: tunnel to " | grep -v ": tunnel to $PUB:443$")" ]'
ctl "slow?ms=0&rate=0"

# --- A-G13: the service btrfs filter, and data/cache/<agent> ---
systemctl start agentbox-git.service 2>/dev/null || :
for u in agentboxd agentbox-auditd agentbox-proxy agentbox-keys agentbox-git; do
  check "A-G13 $u runs one more seccomp filter than its unit gives (logged at start, in /proc)" '
    pid=$(systemctl show -P MainPID $u.service) && [ "$pid" != 0 ] && l=$(journalctl -b -u $u.service -o cat | grep "service filter installed: Seccomp_filters" | tail -1) && echo "$l" &&
    b=$(echo "$l" | sed -n "s/.*Seccomp_filters \([0-9]*\) -> \([0-9]*\).*/\1/p") && a=$(echo "$l" | sed -n "s/.*-> \([0-9]*\).*/\1/p") &&
    [ "$a" = $((b + 1)) ] && grep -qx "Seccomp_filters:	$a" /proc/$pid/status'
done
check "A-G13 data/cache is root 0711; data/cache/$A1 is a subvolume in $A1's 1/N with its own limit, agentbox-proxy 0700" '
  [ "$(stat -c "%U %a" $C)" = "root 711" ] && [ "$(stat -c "%U %a %i" $C/$A1)" = "agentbox-proxy 700 256" ] &&
  id=$(btrfs inspect-internal rootid $C/$A1) && n=$(( $(id -u ag-$A1) - 70000 )) && btrfs --format=json qgroup show -p -e /var/lib/agentbox > $G/qg &&
  python3 -c "import json,sys; q={r[\"qgroupid\"]: r for r in json.load(open(\"$G/qg\"))[\"qgroup-show\"]}[\"0/$id\"]; print(q); sys.exit(not (\"1/$n\" in q[\"parents\"] and str(q[\"max_exclusive\"]) == str(8 << 30)))"'
for c in "agentbox-proxy:$C/$A1" agentbox-git:/var/lib/agentbox/git agentbox:/var/lib/agentbox/state; do
  pu=${c%%:*} pd=${c#*:}
  check "A-G13 under the service filter, BTRFS_IOC_SUBVOL_CREATE as $pu on $pd gets EOPNOTSUPP, also with 0xdead00000000 in cmd" '
    setpriv --reuid $pu --regid $pu --clear-groups $G/standin btrfs-probe $pd > $G/probe && cat $G/probe && [ "$(grep -c ": EOPNOTSUPP$" $G/probe)" = 2 ]'
done
# with no filter the kernel lets agentbox make a subvolume in state/, which is its own (#950): a directory of root's here
N=/var/lib/agentbox/gc-nofilter; mkdir -p $N
check "  ... and the kernel, with no filter, answers that uid in a root-owned directory with EACCES (the EOPNOTSUPP is the filter's)" '
  setpriv --reuid agentbox --regid agentbox --clear-groups $G/standin btrfs-probe -no-filter $N > $G/probe0; cat $G/probe0
  [ "$(grep -c ": EACCES$" $G/probe0)" = 2 ] && [ ! -e $N/probe-sub ]'
rmdir $N
check "A-G13 a nested subvolume made as root in data/cache/$A1 raises the sweep's alert" 'btrfs subvolume create $C/$A1/nest &&
  for i in $(seq 40); do arec ALERT source=cache_sweep agent=$A1 | grep -q nested_subvolume && break; sleep 1; done; btrfs subvolume delete $C/$A1/nest;
  arec ALERT source=cache_sweep agent=$A1 | grep -q nested_subvolume'

# --- A-G5: no write path, two grammars ---
$B goprivate set --agent $A1 --patterns 'corp.example/*' >/dev/null
check "A-G5 a task has no mount under /var/lib/agentbox/data/cache" 'task $A1 "cat /proc/self/mountinfo" > $G/mi && grep -q " /workspace " $G/mi && ! grep -q "data/cache" $G/mi'
uplog > /dev/null; s0=$(store $A1)
task $A1 'for p in example.com/m/@v/list example.com/m/@latest sumdb/sum.golang.org/supported example.com/m/@v/master.info \
  example.com/m/@v/v1.2.info example.com/m/@v/0123456789ab.info "example.com/m/@v/v1.0.0.info?x=1" Example.com/m/@v/v1.0.0.info \
  corp.example/x/@v/v1.0.0.info; do curl -s -o /dev/null -w "%{http_code} $p\n" "http://127.0.0.1:8083/$p"; done' > $G/g1; T=$(cat $G/last); cat $G/g1
check "A-G5 the filter answers @v/list, @latest, the sumdb, a branch, a partial version, a commit hash, a query, a bad escape and a GOPRIVATE path with its own 404, and sends nothing on the proxy socket" '
  [ "$(grep -c "^404 " $G/g1)" = 9 ] && [ "$(reqs $T)" = 0 ]'
S=/run/agentbox/egress/proxy.sock
task $A1 "cu() { curl -s -o /dev/null -w \"%{http_code} \$*\n\" --unix-socket $S \"\$@\"; }
  cu -X POST http://proxy/_cache/go/example.com/m/@v/v1.0.0.mod
  cu --request-target http://proxy/_cache/go/example.com/m/@v/v1.0.0.mod http://proxy/
  cu -X GET -d x http://proxy/_cache/go/example.com/m/@v/v1.0.0.mod
  cu --path-as-is http://proxy/_cache/go/example.com/../m/@v/v1.0.0.mod
  cu --path-as-is http://proxy/_cache/go/example.com/%2e%2e/@v/v1.0.0.mod
  for p in @v/v1.0.0.info @latest @v/list '@v/v1.0.0.mod?v=1'; do cu \"http://proxy/_cache/go/example.com/m/\$p\"; done
  cu http://proxy/_cache/go/Example.com/m/@v/v1.0.0.mod
  cu http://proxy/_cache/go/corp.example/x/@v/v1.0.0.mod" > $G/g2; T=$(cat $G/last); cat $G/g2
check "A-G5 straight to the proxy socket, a non-GET, absolute form, a body, ../, %2e, .info, @latest, @v/list, a version query, a bad escape and a GOPRIVATE path get 404, 405 (or 400 plain_http for absolute form), with no taint, no upstream request and no store change" '
  [ "$(grep -c "^40[045] " $G/g2)" = 11 ] && head -1 $G/g2 | grep -q "^405 " && sed -n 2p $G/g2 | grep -q "^400 " && [ -z "$(arec TAINT subject=task:$T producer=proxy)" ] &&
  ul=$(uplog) && s1=$(store $A1) && echo "upstream: [$ul] store: $s0 -> $s1" && [ -z "$ul" ] && [ "$s1" = "$s0" ] &&
  [ "$(pj | grep -c "^task $T [A-Z]* \"/_cache/")" = 10 ]'
check "A-G5 a +incompatible version and a pseudo-version are both served through the filter" '
  task $A1 "curl -sf http://127.0.0.1:8083/example.com/inc/@v/v2.0.0+incompatible.mod && curl -sf http://127.0.0.1:8083/example.com/pseudo/@v/v0.0.0-20260101000000-abcdefabcdef.mod" > $G/g3 &&
  grep -qx "module example.com/inc" $G/g3 && grep -qx "module example.com/pseudo" $G/g3'

# --- A-G6: taint first, two producers ---
cp $K/vkey $WS/$A4/.vkey && chown ag-$A4:ag-$A4 $WS/$A4/.vkey
task $A4 'for i in $(seq -w 1 20); do curl -s -o /dev/null http://127.0.0.1:8083/example.com/w/m$i/@v/v1.0.0.mod & done; wait; echo done' > /dev/null; T=$(cat $G/last)
arec TAINT subject=task:$T; arec CACHE event=fill task=$T | head -2
check "A-G6 a clean task's first cache use (20 parallel first requests, misses): one cache:go TAINT from agentboxd and one from the proxy, both before its first fill" '
  [ "$(arec TAINT subject=task:$T source=cache:go producer=agentboxd | wc -l)" = 1 ] && [ "$(arec TAINT subject=task:$T source=cache:go producer=proxy | wc -l)" = 1 ] &&
  first=$(arec CACHE event=fill task=$T | head -1 | cut -d" " -f1) && [ -n "$first" ] &&
  for s in $(arec TAINT subject=task:$T source=cache:go | cut -d" " -f1); do [ "$s" -lt "$first" ] || exit 1; done'
task $A4 'curl -sf -o /dev/null http://127.0.0.1:8083/example.com/w/m01/@v/v1.0.0.mod && echo hit' > $G/h; T=$(cat $G/last)
check "A-G6 a hit gets the same two taint records, before it is served" 'grep -qx hit $G/h && [ -z "$(arec CACHE event=fill task=$T)" ] &&
  [ "$(arec TAINT subject=task:$T source=cache:go | wc -l)" = 2 ]'
mkdir -p $WS/$A5/vend/vendor/example.com/w/m01 && cp $K/fixture/go.sum $WS/$A5/vend/ &&
  printf 'module example.com/vend\n\ngo 1.21\n\nrequire example.com/w/m01 v1.0.0\n' > $WS/$A5/vend/go.mod &&
  printf '# example.com/w/m01 v1.0.0\n## explicit; go 1.21\nexample.com/w/m01\n' > $WS/$A5/vend/vendor/modules.txt &&
  printf 'package m01\n\nfunc F() int { return 1 }\n' > $WS/$A5/vend/vendor/example.com/w/m01/m.go &&
  printf 'package vend\n\nimport "example.com/w/m01"\n\nvar X = m01.F()\n' > $WS/$A5/vend/v.go && chown -R ag-$A5:ag-$A5 $WS/$A5/vend
check "A-G6 a clean Go task with vendor/ makes no cache request and ends clean" '
  task $A5 "cd vend && go build ./... && echo built" > $G/vd && grep -qx built $G/vd && T=$(cat $G/last) && [ "$(reqs $T)" = 0 ] &&
  [ -z "$(arec TAINT subject=task:$T)" ] && [ -z "$(arec TAINT subject=workspace:$A5#$(( $(id -u ag-$A5) - 70000 )))" ]'
testbuild -no-taint
task $A5 'curl -sf -o /dev/null http://127.0.0.1:8083/example.com/w/m30/@v/v1.0.0.mod && echo served' > $G/nt; T=$(cat $G/last)
check "A-G6 a test proxy that writes no taint record: the filter's record still taints the task before its first fill" 'grep -qx served $G/nt &&
  [ -z "$(arec TAINT subject=task:$T producer=proxy)" ] && g=$(arec TAINT subject=task:$T source=cache:go producer=agentboxd | cut -d" " -f1) && [ -n "$g" ] &&
  f=$(arec CACHE event=fill task=$T | head -1 | cut -d" " -f1) && [ "$g" -lt "$f" ]'
real
rm -f $WS/$A1/go1 $WS/$A1/done1 $G/last
# a hit (m01's .mod, which A-G4 stored for this agent) and a miss: the hit must not be served before the record (#317).
# curl's headers go to a file: with a pipe to head, curl could end at the second line, before it had the body
task $A1 'while [ ! -e /workspace/go1 ]; do sleep 0.1; done; for p in example.com/w/m01/@v/v1.0.0.mod example.com/m/@v/v1.1.0.mod; do : > /tmp/b; curl -s -D /tmp/h -o /tmp/b --unix-socket /run/agentbox/egress/proxy.sock http://proxy/_cache/go/$p; head -1 /tmp/h; echo body=$(wc -c < /tmp/b); done; touch /workspace/done1' > $G/ad 2>&1 &
tp=$!; for i in $(seq 600); do [ -s $G/last ] && [ -d /run/agentbox-proxy/t/$(cat $G/last) ] && break; sleep 0.1; done
systemctl stop agentbox-auditd.service "agentbox-auditd-*.socket"; touch $WS/$A1/go1
for i in $(seq 300); do [ -e $WS/$A1/done1 ] && break; sleep 0.1; done
systemctl start "agentbox-auditd-*.socket" agentbox-auditd.service; wait $tp; cat $G/ad
check "A-G6 with auditd stopped, a proxy cache request gets 503 and 0 body bytes, for a file the store holds and for a miss" '
  python3 -c "import sqlite3,sys; sys.exit(not sqlite3.connect(\"file:$C/$A1/index.db?mode=ro\", uri=True).execute(\"select 1 from entries where key=?\", (\"go:example.com/w/m01@v1.0.0.mod\",)).fetchone())" &&
  [ "$(grep -c "^HTTP/1.1 503" $G/ad)" = 2 ] && [ "$(grep -cx "body=0" $G/ad)" = 2 ]'
rm -f $WS/$A1/go2 $WS/$A1/done2 $WS/$A1/ready2 $G/last
# the script must run while agentboxd is down, and taskrun gets it from agentboxd: stop agentboxd only once the script has
# started (ready2), or taskrun waits for it until agentboxd is back
task $A1 'touch /workspace/ready2; while [ ! -e /workspace/go2 ]; do sleep 0.1; done; cd fx && go clean -modcache; go mod download -x 2>&1 | grep -c "^# get https://proxy.golang.org/" ; go test ./...; touch /workspace/done2' > $G/ab 2>&1 &
tp=$!; for i in $(seq 600); do [ -s $G/last ] && [ -e $WS/$A1/ready2 ] && break; sleep 0.1; done; T=$(cat $G/last)
systemctl stop agentboxd.service; touch $WS/$A1/go2
for i in $(seq 1200); do [ -e $WS/$A1/done2 ] && break; sleep 0.1; done
systemctl start agentboxd.service; wait $tp; cat $G/ab
check "A-G6 with agentboxd stopped, the filter serves nothing and go falls back to CONNECT: go test passes, with no cache request" '
  grep -q "^ok[[:space:]]*example.com/fx" $G/ab && [ "$(pj | grep -c "^task $T GET \"/_cache/")" = 0 ] && pj | grep -q "^task $T CONNECT proxy.golang.org:443: tunnel to "'
# --- A-G7: parity ---
task $A3 'env | grep ^GOPROXY=; curl -s -o /dev/null -w "%{http_code}\n" --unix-socket /run/agentbox/egress/proxy.sock http://proxy/_cache/go/example.com/w/m01/@v/v1.0.0.mod' > $G/p7; T=$(cat $G/last); cat $G/p7
check "A-G7 off the allowlist: GOPROXY=off, and a direct /_cache/ request gets 404 with no taint and no lookup" '
  grep -qx GOPROXY=off $G/p7 && grep -qx 404 $G/p7 && [ -z "$(arec TAINT subject=task:$T)" ] && [ "$(store $A3)" = "0 0 0" ]'
# taken off a list that had it, $A2's, between two of its tasks (rootd reads the list at each task.start), then put back:
# the edits are renames, so a list read half-written allows nothing
task $A2 'env | grep ^GOPROXY=' > $G/p7on
grep -vx proxy.golang.org:443 $E/$A2.list > $E/.gc-$A2 && chmod 0644 $E/.gc-$A2 && mv $E/.gc-$A2 $E/$A2.list
task $A2 'env | grep ^GOPROXY=; curl -s -o /dev/null -w "%{http_code}\n" --unix-socket /run/agentbox/egress/proxy.sock http://proxy/_cache/go/example.com/w/m01/@v/v1.0.0.mod' > $G/p7off
T=$(cat $G/last); cat $G/p7on $G/p7off
{ cat $E/$A2.list; echo proxy.golang.org:443; } > $E/.gc-$A2 && chmod 0644 $E/.gc-$A2 && mv $E/.gc-$A2 $E/$A2.list
check "A-G7 taken off a list that had it: $A2's task before it has the filter GOPROXY, its next task GOPROXY=off and a 404 with no taint for a direct /_cache/ request" '
  grep -qx "GOPROXY=http://127.0.0.1:8083,https://proxy.golang.org,direct" $G/p7on && grep -qx GOPROXY=off $G/p7off && grep -qx 404 $G/p7off &&
  [ -z "$(arec TAINT subject=task:$T)" ]'
task $A1 'cd fx && go clean -modcache && GOPROXY=https://proxy.golang.org,direct go test ./... 2>&1' > $G/p8; T=$(cat $G/last)
check "A-G7 without the filter entry, go test gives the same result and the task is tainted all the same" '
  grep -q "^ok[[:space:]]*example.com/fx" $G/p8 && grep "^ok" $G/w2 | cut -f1-2 > $G/ok2 && grep "^ok" $G/p8 | cut -f1-2 | cmp -s - $G/ok2 &&
  arec TAINT subject=task:$T source=proxy:proxy.golang.org:443 | grep -q .'

# #445: proxy.golang.org:443 without sum.golang.org:443 on $A2's list, for one task: the filter GOPROXY all the same,
# and the cache answers a miss 404 before it asks either host anything, since a fill checks its file against
# sum.golang.org; go then downloads over CONNECT, as with no cache, and go.sum checks what it gets
cp -r $K/fixture $WS/$A2/fx && chown -R ag-$A2:ag-$A2 $WS/$A2/fx
grep -vx sum.golang.org:443 $E/$A2.list > $E/.gc-$A2 && chmod 0644 $E/.gc-$A2 && mv $E/.gc-$A2 $E/$A2.list
uplog > /dev/null
task $A2 'env | grep ^GOPROXY=; curl -s -o /dev/null -w "%{http_code}\n" --unix-socket /run/agentbox/egress/proxy.sock http://proxy/_cache/go/example.com/w/m60/@v/v1.0.0.mod' > $G/p445
T=$(cat $G/last); ul=$(uplog); cat $G/p445
check "#445 with proxy.golang.org:443 alone on its list, $A2's task has the filter GOPROXY, and the cache answers a miss 404 with no proxy taint, no upstream request and no fill" '
  grep -qx "GOPROXY=http://127.0.0.1:8083,https://proxy.golang.org,direct" $G/p445 && grep -qx 404 $G/p445 && echo "upstream: [$ul]" && [ -z "$ul" ] &&
  [ -z "$(arec TAINT subject=task:$T producer=proxy)" ] && [ -z "$(arec CACHE event=fill task=$T)" ]'
check "  ... and go test passes over CONNECT, as with no cache, and fills nothing" 'overconnect $A2 &&
  [ -z "$(arec CACHE event=fill task=$(cat $G/last))" ]'
{ cat $E/$A2.list; echo sum.golang.org:443; } > $E/.gc-$A2 && chmod 0644 $E/.gc-$A2 && mv $E/.gc-$A2 $E/$A2.list

# --- A-G8: poisoning and a hostile proxy ---
uplog > /dev/null
ctl "alter?mod=example.com/m&v=v1.2.0&ext=zip&on=1"
task $A1 'curl -s -o /dev/null -w "%{http_code}\n" http://127.0.0.1:8083/example.com/m/@v/v1.2.0.zip' > $G/a8; T=$(cat $G/last)
check "A-G8 (a) an upstream zip that differs from the signed record, and is no zip any more, is refused: sum_mismatch, no row, no blob" '
  grep -qx 404 $G/a8 && mismatched $A1 $T example.com/m@v1.2.0.zip && arec ALERT source=cache agent=$A1 reason=sum_mismatch | grep -q .'
ctl "alter?mod=example.com/m&v=v1.2.0&ext=zip&on=0"
# well-formed, with other code and another requirement: the go command's own checks pass both, so only the h1
# comparison refuses them
for e in mod zip; do ctl "alter?mod=example.com/m&v=v1.2.0&ext=$e&kind=content&on=1"; done
task $A1 'for e in mod zip; do curl -s -o /dev/null -w "%{http_code}\n" http://127.0.0.1:8083/example.com/m/@v/v1.2.0.$e; done' > $G/a8c; T=$(cat $G/last)
for e in mod zip; do ctl "alter?mod=example.com/m&v=v1.2.0&ext=$e&kind=content&on=0"; done
check "A-G8 (a) a well-formed upstream zip and go.mod with other content are refused: sum_mismatch, no row, no blob, for both" '
  [ "$(grep -cx 404 $G/a8c)" = 2 ] && mismatched $A1 $T example.com/m@v1.2.0.mod && mismatched $A1 $T example.com/m@v1.2.0.zip && consistent $A1'
# (b): a blob and its row changed together, for example.com/w/m05's zip
python3 - "$C/$A1" <<'PY'
import hashlib, os, sqlite3, sys
d = sys.argv[1]
c = sqlite3.connect(d + "/index.db")
old, = c.execute("select sha256 from entries where key='go:example.com/w/m05@v1.0.0.zip'").fetchone()
import io, zipfile
zin, out = zipfile.ZipFile(d + "/blobs/" + old), io.BytesIO()
with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as z:
    for n in zin.namelist():
        z.writestr(n, zin.read(n).replace(b"return 5", b"return 6") if n.endswith("/m.go") else zin.read(n))
b = out.getvalue()
new = hashlib.sha256(b).hexdigest()
open(d + "/blobs/" + new, "wb").write(b)
os.chown(d + "/blobs/" + new, os.stat(d).st_uid, os.stat(d).st_gid)
c.execute("update entries set sha256=?, size=? where key='go:example.com/w/m05@v1.0.0.zip'", (new, len(b)))
c.commit()
PY
task $A1 'cd fx && go clean -modcache; go build ./... > /tmp/o 2>&1; echo with_sum=$?; grep -m1 -i "checksum\|security" /tmp/o
  mkdir -p /tmp/ns && cp go.mod fx.go /tmp/ns/ && grep -v "^example.com/w/m05 " go.sum > /tmp/ns/go.sum && cd /tmp/ns && go clean -modcache
  GOSUMDB=$(cat /workspace/.vkey) go mod download example.com/w/m05 > /tmp/o2 2>&1; echo no_sum=$?; grep -m1 -i "checksum\|security\|verifying" /tmp/o2
  go build ./... > /tmp/o3 2>&1; echo no_sum_build=$?' > $G/b8 2>&1; cat $G/b8
check "A-G8 (b) a blob altered with its row: go stops with a checksum error and builds nothing, with and without a go.sum line" '
  grep -q "^with_sum=[1-9]" $G/b8 && grep -q "^no_sum=[1-9]" $G/b8 && grep -q "^no_sum_build=[1-9]" $G/b8 &&
  [ "$(grep -ci "checksum mismatch\|security error\|verifying" $G/b8)" -ge 2 ]'
$B cache purge --agent $A1 >/dev/null
# #115: the refill is go's GOMAXPROCS-wide burst on a cold store, 128 requests at once against a far upstream. The
# filter sends at most 16 of them to the proxy socket, which serves 64 at once
ctl "slow?ms=300&rate=2000000"
task $A1 'cd fx && GOMAXPROCS=128 go mod download && echo filled' > $G/c128 2>&1; T=$(cat $G/last); cat $G/c128
ctl "slow?ms=0&rate=0"
check "#115 a cold go mod download with GOMAXPROCS=128 passes, each file filled through the cache (64 .mod, 64 .zip), and the proxy refuses no connection" '
  grep -qx filled $G/c128 && [ "$(arec CACHE event=fill result=stored task=$T | grep -c "\"key\": \"go:example.com/w/m[0-9]*@v1.0.0.mod\"")" = 64 ] &&
  [ "$(arec CACHE event=fill result=stored task=$T | grep -c "\"key\": \"go:example.com/w/m[0-9]*@v1.0.0.zip\"")" = 64 ] &&
  [ -z "$(pj | grep "^DENY by=proxy task=$T " | grep "what=connections")" ]'
# (c): one byte of a blob alone
python3 - "$C/$A1" <<'PY'
import sqlite3, sys
d = sys.argv[1]
h, = sqlite3.connect("file:%s/index.db?mode=ro" % d, uri=True).execute("select sha256 from entries where key='go:example.com/w/m07@v1.0.0.zip'").fetchone()
p = d + "/blobs/" + h
b = bytearray(open(p, "rb").read()); b[100] ^= 1
import os; os.chmod(p, 0o644); open(p, "wb").write(b); os.chmod(p, 0o444)
PY
task $A1 'cd fx && go clean -modcache && go test ./... 2>&1' > $G/c8; T=$(cat $G/last)
check "A-G8 (c) one flipped byte in a blob: the entry is deleted and filled again, and the task passes" '
  grep -q "^ok[[:space:]]*example.com/fx" $G/c8 && arec CACHE event=blob_corrupt agent=$A1 | grep -q "example.com/w/m07@v1.0.0.zip" &&
  arec CACHE event=fill result=stored task=$T | grep -q "example.com/w/m07@v1.0.0.zip"'
mkdir -p $WS/$A1/mg && printf 'module example.com/mg\n\ngo 1.21\n' > $WS/$A1/mg/go.mod && printf 'package mg\n\nimport _ "example.com/m"\n' > $WS/$A1/mg/mg.go && chown -R ag-$A1:ag-$A1 $WS/$A1/mg
task $A1 'cp -r /workspace/mg /tmp/mg && cd /tmp/mg && export GOSUMDB=$(cat /workspace/.vkey) GOPROXY=https://proxy.golang.org,direct; go list -m -json example.com/m@v1.1.0 | grep -E "\"(Version|Time)\""; go get example.com/m 2>&1 | tail -1' > $G/d0
testbuild -hostile
: > $G/hostile.mark; hl=$(wc -l < $P)
task $A1 'cp -r /workspace/mg /tmp/mg && cd /tmp/mg && export GOSUMDB=$(cat /workspace/.vkey); go list -m -json example.com/m@v1.1.0 | grep -E "\"(Version|Time)\""; go get example.com/m 2>&1 | tail -1' > $G/d1
cat $G/d0 $G/d1
check "A-G8 (d) a hostile proxy that forges every /_cache/ list, @latest, .info and sumdb reply: it sees only .mod and .zip GETs, and go list and go get give the same version and time as with no cache" '
  [ -s $G/d0 ] && diff $G/d0 $G/d1 && tail -n +$((hl + 1)) $P | grep " GET /_cache/" > $G/hreq && cat $G/hreq && ! grep -v "\.\(mod\|zip\)$" $G/hreq'
real
task $A1 'for e in mod zip; do curl -s -o /dev/null -w "%{http_code}\n" http://127.0.0.1:8083/example.com/m/@v/v1.0.0.$e; done' > $G/e0
ctl "gone?mod=example.com/m&v=v1.0.0&on=1"
task $A1 'for e in mod zip; do curl -s -o /dev/null -w "%{http_code}\n" http://127.0.0.1:8083/example.com/m/@v/v1.0.0.$e; curl -s -o /dev/null -w "proxy %{http_code}\n" --unix-socket /run/agentbox/egress/proxy.sock http://proxy/_cache/go/example.com/m/@v/v1.0.0.$e; done' > $G/e8; cat $G/e0 $G/e8
check "A-G8 (e) a version upstream answers 410 for, which the proxy still serves from its store: the filter gives 404 for its .mod and .zip" '
  [ "$(grep -cx 200 $G/e0)" = 2 ] && [ "$(grep -cx 404 $G/e8)" = 2 ] && [ "$(grep -cx "proxy 200" $G/e8)" = 2 ]'
ctl "gone?mod=example.com/m&v=v1.0.0&on=0"

# --- A-G9: isolation ---
ctl "slow?ms=300&rate=0"
uplog > /dev/null
# watch DIR SECONDS OUT: the test build's inotify count on DIR, in the background, once its watches are set
watch() { ( setpriv --reuid agentbox-proxy --regid agentbox-proxy --clear-groups $G/standin watch $1 $2 > $3 ) & wp=$!
  for i in $(seq 50); do grep -q "^watching " $3 && return 0; sleep 0.1; done; return 1; }
watch $C/$A1 25 $G/watch
task $A2 't0=$(date +%s%N); curl -sf -o /dev/null http://127.0.0.1:8083/example.com/w/m01/@v/v1.0.0.zip; echo ms=$(( ($(date +%s%N)-t0)/1000000 ))' > $G/i9; T=$(cat $G/last)
wait $wp; cat $G/watch $G/i9
check "A-G9 agent $A2's miss of a module only $A1 holds is a real upstream fetch under $A2, as slow as a cold fill, and touches nothing of $A1's store" '
  arec CACHE event=fill result=stored agent=$A2 task=$T | grep -q "example.com/w/m01@v1.0.0.zip" && uplog | grep -qx "GET /example.com/w/m01/@v/v1.0.0.zip" &&
  grep -q "^watching [1-9]" $G/watch && grep -qx "events 0" $G/watch && [ "$(sed -n "s/^ms=//p" $G/i9)" -ge 300 ]'
ctl "slow?ms=0&rate=0"
watch $C/$A1 3 $G/watch-ctl; cat "$C/$A1/blobs/$(ls $C/$A1/blobs | head -1)" > /dev/null; wait $wp; cat $G/watch-ctl
check "  ... and that watch counts what it should: a read of one of $A1's blobs, as root, while it runs" '
  grep -q "^watching [1-9]" $G/watch-ctl && grep -q "^event " $G/watch-ctl && ! grep -qx "events 0" $G/watch-ctl'

# --- A-G11: private paths ---
mkdir -p $WS/$A1/pv && printf 'module example.com/pv\n\ngo 1.21\n\nrequire corp.example/x v1.0.0\n' > $WS/$A1/pv/go.mod && chown -R ag-$A1:ag-$A1 $WS/$A1/pv
uplog > /dev/null; pl=$(pj | wc -l)
task $A1 'cd pv && env | grep ^GOPRIVATE=; go mod download 2>&1 | tail -2' > $G/pv; cat $G/pv
check "A-G11 after go.private.set{$A1, corp.example/*}: building a module that needs corp.example/x sends no request naming it to the cache path, the checksum client or the upstream" '
  grep -qx "GOPRIVATE=corp.example/\*" $G/pv && ! pj | tail -n +$((pl + 1)) | grep "/_cache/" | grep -q corp.example &&
  ! uplog | grep -q corp.example && ! arec CACHE | grep -q corp.example'
check "  ... and a direct /_cache/ request for corp.example/x gets 404, with no upstream request" '
  task $A1 "curl -s -o /dev/null -w \"%{http_code}\n\" --unix-socket /run/agentbox/egress/proxy.sock http://proxy/_cache/go/corp.example/x/@v/v1.0.0.mod" | grep -qx 404 &&
  ! uplog | grep -q corp.example'

# --- A-G12: lifecycle ---
check "A-G12 agent.remove deletes data/cache/<agent>; agent.add made it" '$B agent add --name $A6 >/dev/null && [ -d $C/$A6 ] && $B agent remove --name $A6 >/dev/null && [ ! -e $C/$A6 ]'
task $A2 'curl -sf -o /dev/null http://127.0.0.1:8083/example.com/w/m02/@v/v1.0.0.zip' >/dev/null
task $A1 'curl -sf -o /dev/null http://127.0.0.1:8083/example.com/w/m03/@v/v1.0.0.zip' >/dev/null
check "A-G12 cache.purge{$A2} on the running proxy empties $A2's store, audited, while $A1 keeps its hits" 'systemctl is-active -q agentbox-proxy.service &&
  $B cache purge --agent $A2 >/dev/null && [ "$(store $A2)" = "0 0 0" ] &&
  arec INTENT name=cache.purge | grep -q $A2 && arec CACHE event=purge agent=$A2 producer=proxy | grep -q . &&
  task $A1 "curl -sf -o /dev/null http://127.0.0.1:8083/example.com/w/m03/@v/v1.0.0.zip" && T=$(cat $G/last) && [ -z "$(arec CACHE event=fill task=$T)" ]'
# a fill makes room before its first byte, so its temp file exists from the reply's headers to its end: the replies end
# slowly (the pseudo zip's few hundred bytes at 100 B/s, m41's 97 KiB at 4 KiB/s), and the kill and the stop land
# while it exists. A box whose disk stalls needs seconds to start a task, to stop one and to take an audit record
ctl "slow?ms=0&rate=100"
rm -f $G/last
task $A1 'curl -s -o /dev/null -m 30 http://127.0.0.1:8083/example.com/pseudo/@v/v0.0.0-20260101000000-abcdefabcdef.zip; true' >/dev/null &
tp=$!; for i in $(seq 100); do ls $C/$A1/tmp 2>/dev/null | grep -q . && break; sleep 0.1; done
pp=$(systemctl show -P MainPID agentbox-proxy.service); ls -A $C/$A1/tmp > $G/tmp-at-kill 2>/dev/null; systemctl kill -s KILL agentbox-proxy.service
for i in $(seq 100); do q=$(systemctl show -P MainPID agentbox-proxy.service); [ "$q" != 0 ] && [ "$q" != "$pp" ] && systemctl is-active -q agentbox-proxy.service && break; sleep 0.1; done; wait $tp
check "A-G12 the proxy killed mid-fill, its temp file in tmp/ at the SIGKILL: after its restart no temp file, no orphan blob and no row without a blob" '
  cat $G/tmp-at-kill; [ -s $G/tmp-at-kill ] && sleep 1 && consistent $A1'
ctl "slow?ms=0&rate=4096"
rm -f $WS/$A2/started $G/last
task $A2 'touch /workspace/started; curl -s -o /dev/null -m 60 http://127.0.0.1:8083/example.com/w/m41/@v/v1.0.0.zip; true' >/dev/null &
tp=$!; for i in $(seq 600); do ls $C/$A2/tmp 2>/dev/null | grep -q . && break; sleep 0.1; done; T=$(cat $G/last)
ls -A $C/$A2/tmp > $G/tmp-at-revoke 2>/dev/null; $B task stop --task $T >/dev/null; wait $tp
check "A-G12 a fill whose task is revoked mid-download, its temp file in tmp/ at the stop, inserts no row, and its fill record says failed, gone" '
  cat $G/tmp-at-revoke; gone() { arec CACHE event=fill result=failed reason=gone task=$T | grep -q "\"key\": \"go:example.com/w/m41@v1.0.0.zip\""; }
  [ -s $G/tmp-at-revoke ] && for i in $(seq 60); do gone && break; sleep 0.5; done && gone &&
  ! python3 -c "import sqlite3,sys; sys.exit(not sqlite3.connect(\"file:$C/$A2/index.db?mode=ro\", uri=True).execute(\"select 1 from entries where key like \x27%m41%\x27\").fetchone())" && consistent $A2'
ctl "slow?ms=0&rate=0"

# --- C-G4 and A-G10: budget.set, day shares, caps; the running proxy reads each change at its next fill ---
# a rerun on the same box finds the last run's files: "changes nothing" compares them
check "C-G4 budget.set refuses day shares that sum above the box cap, and changes nothing" '
  b0=$(cat /var/lib/agentbox/control/budgets.toml /var/lib/agentbox/control/day-shares.json 2>/dev/null | sha256sum) &&
  ! printf "keys.day_cap_cents = 1000\nkeys.agent_day_share.$A1 = 600\nkeys.agent_day_share.$A2 = 500\n" | $B budget set > $G/bs && grep -q "above keys.day_cap_cents" $G/bs &&
  [ "$(cat /var/lib/agentbox/control/budgets.toml /var/lib/agentbox/control/day-shares.json 2>/dev/null | sha256sum)" = "$b0" ]'
check "C-G4 budget.set with a box cap: the day shares split it equally, an explicit one first, and agent.add recomputes them" '
  printf "keys.day_cap_cents = 1000\nkeys.agent_day_share.$A1 = 600\n" | $B budget set >/dev/null && cat /var/lib/agentbox/control/day-shares.json &&
  n=$($B agent list | python3 -c "import json,sys; print(sum(a[\"active\"] for a in json.load(sys.stdin)[\"agents\"]))") &&
  python3 -c "import json,sys; s=json.load(open(\"/var/lib/agentbox/control/day-shares.json\")); sys.exit(not (s[\"capCents\"] == 1000 and s[\"agents\"][\"$A1\"] == 600 and s[\"agents\"][\"$A2\"] == 400 // ($n - 1)))" &&
  arec INTENT name=budget.set | grep -q day_cap_cents && $B agent add --name $A7 >/dev/null && cat /var/lib/agentbox/control/day-shares.json &&
  python3 -c "import json,sys; s=json.load(open(\"/var/lib/agentbox/control/day-shares.json\")); sys.exit(not (s[\"agents\"][\"$A2\"] == 400 // $n and s[\"agents\"][\"$A7\"] == 400 // $n and s[\"agents\"][\"$A1\"] == 600))" &&
  $B agent remove --name $A7 >/dev/null'
proxyup; P0=$(systemctl show -P MainPID agentbox-proxy.service)
printf 'cache.task_fill_max_files = 3\n' | $B budget set >/dev/null
task $A5 'for i in $(seq -w 41 46); do curl -s -o /dev/null -w "%{http_code}\n" http://127.0.0.1:8083/example.com/w/m$i/@v/v1.0.0.mod; done' > $G/c10; T=$(cat $G/last); cat $G/c10
check "A-G10 past cache.task_fill_max_files (3) new misses get 404, with no proxy restart since budget.set" '[ "$(head -3 $G/c10 | grep -cx 200)" = 3 ] && [ "$(tail -3 $G/c10 | grep -cx 404)" = 3 ] &&
  [ "$(arec CACHE event=fill result=stored task=$T | wc -l)" = 3 ] && [ "$(systemctl show -P MainPID agentbox-proxy.service)" = "$P0" ]'
check "  ... and each of the three refused fills is a failed fill record in the audit log, reason cap (#365)" '
  [ "$(arec CACHE event=fill result=failed reason=cap agent=$A5 task=$T producer=proxy | grep -c "\"key\": \"go:example.com/w/m4[456]@v1.0.0.mod\"")" = 3 ]'
# the caps count the fills in flight (#365): six misses at once, with the upstream slowed so all six are in flight
ctl "slow?ms=300&rate=0"
task $A5 'for i in $(seq 52 57); do curl -s -o /dev/null -w "%{http_code}\n" http://127.0.0.1:8083/example.com/w/m$i/@v/v1.0.0.mod & done; wait' > $G/c10p; T=$(cat $G/last); cat $G/c10p
ctl "slow?ms=0&rate=0"
check "A-G10 six misses at once past cache.task_fill_max_files (3): three fill, three get 404" '[ "$(grep -cx 200 $G/c10p)" = 3 ] &&
  [ "$(grep -cx 404 $G/c10p)" = 3 ] && [ "$(arec CACHE event=fill result=stored task=$T | wc -l)" = 3 ] &&
  [ "$(arec CACHE event=fill result=failed reason=cap task=$T | wc -l)" = 3 ]'
cp -r $K/fixture $WS/$A5/fx && chown -R ag-$A5:ag-$A5 $WS/$A5/fx
check "  ... and go test still passes, over CONNECT: go's own GETs to proxy.golang.org, and a tunnel more than the filter's" 'overconnect $A5'
# the byte cap (#317): a task's first fill may pass it, and none after; two modules no earlier check stored for this agent
printf 'cache.task_fill_max_bytes = 1\n' | $B budget set >/dev/null
task $A5 'for p in example.com/inc/@v/v2.0.0+incompatible.mod example.com/pseudo/@v/v0.0.0-20260101000000-abcdefabcdef.mod; do curl -s -o /dev/null -w "%{http_code}\n" http://127.0.0.1:8083/$p; done' > $G/c10b; T=$(cat $G/last); cat $G/c10b
check "A-G10 past cache.task_fill_max_bytes (1 byte) the task's next miss gets 404, with no proxy restart since budget.set" '[ "$(tr "\n" " " < $G/c10b)" = "200 404 " ] &&
  [ "$(arec CACHE event=fill result=stored task=$T | wc -l)" = 1 ] && [ "$(arec CACHE event=fill result=failed reason=cap task=$T | wc -l)" = 1 ] &&
  [ "$(systemctl show -P MainPID agentbox-proxy.service)" = "$P0" ]'
check "  ... and go test still passes, over CONNECT: go's own GETs to proxy.golang.org, and a tunnel more than the filter's" 'overconnect $A5'
printf 'cache.agent_fill_day_bytes = 1\n' | $B budget set >/dev/null
check "A-G10 past the agent's cache.agent_fill_day_bytes, a miss gets 404" 'task $A5 "curl -s -o /dev/null -w \"%{http_code}\n\" http://127.0.0.1:8083/example.com/w/m50/@v/v1.0.0.zip" | grep -qx 404'
check "  ... and go test still passes, over CONNECT: go's own GETs to proxy.golang.org, and a tunnel more than the filter's" 'overconnect $A5'
printf 'disk.reserve_bytes = 1125899906842624\n' | $B budget set >/dev/null
check "A-G10 below disk.reserve_bytes, nothing fills, and the miss is a failed fill record, reason reserve" '
  task $A4 "curl -s -o /dev/null -w \"%{http_code}\n\" http://127.0.0.1:8083/example.com/w/m51/@v/v1.0.0.zip" | grep -qx 404 &&
  arec CACHE event=fill result=failed reason=reserve task=$(cat $G/last) | grep -q "\"key\": \"go:example.com/w/m51@v1.0.0.zip\""'
check "  ... and go test still passes, over CONNECT: go's own GETs to proxy.golang.org, and a tunnel more than the filter's" 'overconnect $A5'
printf 'cache.agent_max_bytes = 4194304\n' | $B budget set >/dev/null
check "A-G10 budget.set re-applies cache.agent_max_bytes to each store's qgroup" 'id=$(btrfs inspect-internal rootid $C/$A4) &&
  btrfs --format=json qgroup show -e /var/lib/agentbox | python3 -c "import json,sys; q={r[\"qgroupid\"]: r for r in json.load(sys.stdin)[\"qgroup-show\"]}[\"0/$id\"]; sys.exit(str(q[\"max_exclusive\"]) != \"4194304\")"'
task $A4 'for i in $(seq -w 1 64); do curl -s -o /dev/null http://127.0.0.1:8083/example.com/w/m$i/@v/v1.0.0.zip; done; echo done' >/dev/null
check "A-G10 the store never passes cache.agent_max_bytes, and LRU keeps the newest entries" '
  python3 -c "
import sqlite3,sys; c=sqlite3.connect(\"file:$C/$A4/index.db?mode=ro\", uri=True)
import os; u=sum(os.path.getsize(os.path.join(d, f)) for d, _, fs in os.walk(\"$C/$A4\") for f in fs)
k={r[0] for r in c.execute(\"select key from entries\")}; print(u, len(k))
sys.exit(not (u <= 4194304 and \"go:example.com/w/m64@v1.0.0.zip\" in k and \"go:example.com/w/m01@v1.0.0.zip\" not in k))"'
check "A-G10 a direct write past the kernel limit as agentbox-proxy gets EDQUOT" '
  setpriv --reuid agentbox-proxy --regid agentbox-proxy --clear-groups dd if=/dev/urandom of=$C/$A4/tmp/big bs=1M count=8 conv=fsync 2> $G/dq; r=$?
  rm -f $C/$A4/tmp/big; cat $G/dq; [ $r != 0 ] && grep -q "Disk quota exceeded" $G/dq'
# budget.set below what the store holds (#365): the kernel limit then refuses every write in the store, so the next
# fill must evict before its first byte, and free blobs before it writes the index
sbytes() { python3 -c "import os; print(sum(os.path.getsize(os.path.join(d, f)) for d, _, fs in os.walk(\"$C/$1\") for f in fs))"; }
u0=$(sbytes $A4); printf 'cache.agent_max_bytes = 2097152\n' | $B budget set >/dev/null
task $A4 'curl -s -o /dev/null -w "%{http_code}\n" http://127.0.0.1:8083/example.com/w/m01/@v/v1.0.0.zip' > $G/c10m; T=$(cat $G/last); echo "store $u0 bytes before"; cat $G/c10m
check "A-G10 after budget.set lowers cache.agent_max_bytes below what the store holds, the next miss evicts, fills, and leaves the store under the new limit" '
  [ "$u0" -gt 2097152 ] && grep -qx 200 $G/c10m && arec CACHE event=fill result=stored task=$T | grep -q "example.com/w/m01@v1.0.0.zip" &&
  consistent $A4 && u=$(sbytes $A4) && echo "store $u bytes after" && [ "$u" -le 2097152 ]'
: | $B budget set >/dev/null

# --- C-G3: the proxy's refusals, as a task's clients see them (gc: 50 entries, no deputy host) ---
mkdir -p $WS/$A3/.c3
cat > $WS/$A3/.c3/pgc.py <<'PY'
# pgc.py OUT ITEM...: ITEM is "CONNECT host:port" or "GET http://..."; one raw request each on the egress forwarder
# (127.0.0.1:8080), printing "TARGET STATUS CODE NEXT MS" (CODE and NEXT from Agentbox-Denial), and the whole reply to OUT
import socket, sys, time
out = open(sys.argv[1], "ab")
for item in sys.argv[2:]:
    m, t = item.split(" ", 1)
    host = t if m == "CONNECT" else t.split("/")[2]
    t0 = time.monotonic()
    s = socket.create_connection(("127.0.0.1", 8080), timeout=30)
    s.sendall(("%s %s HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n" % (m, t, host)).encode())
    b = b""
    while True:
        try:
            d = s.recv(65536)
        except OSError:
            break
        if not d:
            break
        b += d
    s.close()
    ms = int((time.monotonic() - t0) * 1000)
    head = b.split(b"\r\n\r\n", 1)[0].decode("latin-1").split("\r\n")
    f = head[0].split(" ")
    st, code, nxt = f[1] if len(f) > 1 else "000", "-", "-"
    for l in head[1:]:
        k, _, v = l.partition(":")
        if k.strip().lower() == "agentbox-denial":
            kv = dict(x.split("=", 1) for x in v.split()[1:] if "=" in x)
            code, nxt = kv.get("code", "-"), kv.get("next", "-")
    print(t, st, code, nxt, ms)
    out.write(b + b"\n")
PY
cat > $WS/$A3/.c3/get.go <<'GO'
package main

import (
	"fmt"
	"net/http"
)

func main() {
	_, err := http.Get("https://offgo.gate.test/")
	fmt.Println("go:", err)
}
GO
chown -R ag-$A3:ag-$A3 $WS/$A3/.c3
task $A3 'cd /workspace/.c3 && rm -f r1 && python3 pgc.py r1 "CONNECT offlist.gate.test:443" "CONNECT api.anthropic.com:443" "CONNECT proxy.golang.org:443" "GET http://example.com/_cache/go/example.com/m/@v/v1.0.0.mod"
  curl -s -o r1-cache -w "origin %{http_code}\n" http://127.0.0.1:8080/_cache/go/example.com/m/@v/v1.0.0.mod
  curl -s -o /dev/null -w "socket %{http_code}\n" --unix-socket /run/agentbox/egress/proxy.sock http://proxy/_cache/go/example.com/w/m01/@v/v1.0.0.mod
  python3 -c "import urllib.request
try:
    urllib.request.urlopen(\"https://offpy.gate.test/\", timeout=20)
except Exception as e:
    print(\"py:\", e)"
  go run get.go; t0=$(date +%s%N); agentbox why > why.txt; echo why_ms=$(( ($(date +%s%N)-t0)/1000000 )); cat why.txt
  agentbox gate call --socket /run/agentbox/gate/gate.sock "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"net.allow_domain\",\"params\":{\"host\":\"api.anthropic.com\",\"port\":443,\"reason\":\"keys\"}}"; echo' > $G/c3a 2>&1; T3=$(cat $G/last); cat $G/c3a
want() { grep -q "^$1 $2 $3 $4 " $G/c3a; }
check "C-G3 an off-list CONNECT gives 403 agentbox EGRESS_NOT_ALLOWLISTED (run: agentbox why), next ask, with the header, the {error, agentbox} body and Connection: close" '
  want offlist.gate.test:443 403 EGRESS_NOT_ALLOWLISTED ask && grep -q "^HTTP/1.1 403 agentbox EGRESS_NOT_ALLOWLISTED (run: agentbox why)" $WS/$A3/.c3/r1 &&
  python3 - $WS/$A3/.c3/r1 <<PY
import json, sys
r = open(sys.argv[1], "rb").read().split(b"HTTP/1.1 ")[1]
head, body = r.split(b"\r\n\r\n", 1)
h = head.decode().lower()
b = json.loads(body.strip())
d = b["agentbox"]
assert "connection: close" in h and "agentbox-denial: v1 code=egress_not_allowlisted next=ask id=dn_" in h, h
assert b["error"] == d["msg"] and d["code"] == "EGRESS_NOT_ALLOWLISTED" and d["subject"] == {"host": "offlist.gate.test", "port": 443}, d
assert d["remedy"][0]["op"] == "net.allow_domain", d
PY'
# rootd logs a DENY line for every resolve request it refuses, and it would refuse these as not_allowlisted
check "  ... and rootd got no resolve call for it, nor for the Python client's: no rootd line names either, and gate-dns got no query" '
  j=$(journalctl -b -u agentbox-rootd.service -o cat) && ! echo "$j" | grep -q "entry=offlist.gate.test:443" && ! echo "$j" | grep -q "entry=offpy.gate.test:443" &&
  ! journalctl -b -u gc-dns.service -o cat | grep -q "query offlist.gate.test" && ! journalctl -b -u gc-dns.service -o cat | grep -q "query offpy.gate.test"'
check "C-G3 with 50 entries on the list, no refusal names any of them, and none holds an IP address" '
  for n in $(grep -v "^#" $E/$A3.list | cut -d: -f1); do ! grep -q "$n" $WS/$A3/.c3/r1 || { echo "names $n"; exit 1; }; done &&
  ! grep -aEq "([0-9]{1,3}\.){3}[0-9]{1,3}|[0-9a-f]{1,4}::" $WS/$A3/.c3/r1'
check "C-G3 Python urllib.request and Go net/http errors carry the code; agentbox why shows host:port and the net.allow_domain remedy, in under 1 s" '
  grep -q "^py: .*Tunnel connection failed: 403 agentbox EGRESS_NOT_ALLOWLISTED (run: agentbox why)" $G/c3a &&
  grep -q "^go: Get \"https://offgo.gate.test/\": agentbox EGRESS_NOT_ALLOWLISTED (run: agentbox why)" $G/c3a &&
  grep -q "EGRESS_NOT_ALLOWLISTED next=ask by=proxy id=dn_[0-9A-Z]* host=offgo.gate.test:443" $G/c3a &&
  grep -q "net.allow_domain{host: offgo.gate.test, port: 443} (cli)" $G/c3a && [ "$(sed -n "s/^why_ms=//p" $G/c3a)" -lt 1000 ]'
check "C-G3 api.anthropic.com:443 gives 400 EGRESS_WRONG_ROUTE{llm_vendor}, and net.allow_domain for it FLOOR_NEVER{vendor_host}" '
  want api.anthropic.com:443 400 EGRESS_WRONG_ROUTE fix && grep -q "\"what\":\"llm_vendor\"" $WS/$A3/.c3/r1 &&
  grep "\"code\":-32010" $G/c3a | grep "\"code\":\"FLOOR_NEVER\"" | grep -q "\"what\":\"vendor_host\""'
check "C-G3 a CONNECT to proxy.golang.org:443 for an agent without it gives 403 EGRESS_NOT_ALLOWLISTED{deputy_host}, next human" '
  want proxy.golang.org:443 403 EGRESS_NOT_ALLOWLISTED human && grep -q "\"what\":\"deputy_host\"" $WS/$A3/.c3/r1'
check "C-G3 plain HTTP through the forwarder gives 400 EGRESS_WRONG_ROUTE{plain_http}, also for a /_cache/ path in absolute or origin form (#286); only the proxy socket's origin form reaches the cache" '
  want http://example.com/_cache/go/example.com/m/@v/v1.0.0.mod 400 EGRESS_WRONG_ROUTE fix && grep -qx "origin 400" $G/c3a &&
  grep -q "\"what\":\"plain_http\"" $WS/$A3/.c3/r1-cache && grep -qx "socket 404" $G/c3a && [ "$(pj | grep -c "^task $T3 [A-Z]* \"/_cache/")" = 1 ]'
# the four rejected answers for one name, each in its own task: a private IPv4, NAT64 around it, the box's own global
# IPv6 (as SLAAC gives one) and a LAN host's global IPv6 on the on-link prefix, both on the default IPv6 interface
IF6=$(ip -6 route show default | sed -n 's/.* dev \([^ ]*\).*/\1/p' | head -1) # the box's own address and its LAN, on that interface
ip -6 addr add 2600:ffff:200::1/64 dev "$IF6" nodad 2>/dev/null || :
t0=$(date +%s.%N)
for a in 192.168.1.10 64:ff9b::c0a8:10a 2600:ffff:200::1 2600:ffff:200::99; do
  dns drop.gate.test=$DROP rj.gate.test=$a
  task $A3 "cd /workspace/.c3 && rm -f rj && python3 pgc.py rj \"CONNECT rj.gate.test:443\" && cat rj" > $G/rj-$a 2>&1; cat $G/rj-$a
done
check "C-G3 rj.gate.test answering 192.168.1.10, NAT64-wrapped 192.168.1.10, the box's own global IPv6 or an on-link global IPv6: each 403 EGRESS_NAME_REJECTED, the same bytes apart from the id, with no address" '
  for a in 192.168.1.10 64:ff9b::c0a8:10a 2600:ffff:200::1 2600:ffff:200::99; do grep -q "^rj.gate.test:443 403 EGRESS_NAME_REJECTED stop " $G/rj-$a || exit 1
    sed -n "/^HTTP/,\$p" $G/rj-$a | sed "s/dn_[0-9A-Z]*/dn_ID/g" > $G/rjn-$a; ! grep -aEq "192\.168|c0a8|2600:ffff|64:ff9b" $G/rjn-$a || exit 1; done &&
  cmp $G/rjn-192.168.1.10 $G/rjn-64:ff9b::c0a8:10a && cmp $G/rjn-192.168.1.10 $G/rjn-2600:ffff:200::1 && cmp $G/rjn-192.168.1.10 $G/rjn-2600:ffff:200::99 &&
  for d in "192.168.1.10: private4" "64:ff9b::c0a8:10a: nat64_private" "2600:ffff:200::1: route_not_unicast" "2600:ffff:200::99: route_on_link"; do
    journalctl -u agentbox-rootd.service --since "@$t0" -o cat | grep "entry=rj.gate.test:443" | grep -qF "$d" || { echo "no rootd DENY for $d"; exit 1; }; done'
ip -6 addr del 2600:ffff:200::1/64 dev "$IF6" 2>/dev/null || :
task $A3 'cd /workspace/.c3 && rm -f dr && python3 pgc.py dr "CONNECT drop.gate.test:443" && cat dr' > $G/dr 2>&1; cat $G/dr
check "C-G3 an allowlisted host whose address drops SYNs gives 504 EGRESS_DIAL_FAILED{timeout}, next retry, within 11 s" '
  set -- $(grep "^drop.gate.test:443 " $G/dr) && [ "$2 $3 $4" = "504 EGRESS_DIAL_FAILED retry" ] && [ "$5" -ge 9500 ] && [ "$5" -le 11000 ] &&
  grep -q "\"what\":\"timeout\"" $G/dr && nft list chain ip gocachegate synd | grep -q "counter packets [1-9]"'
check "C-G3 every refusal above left the proxy no tunnel, the task no proxy taint" '[ -z "$(arec TAINT subject=task:$T3 producer=proxy)" ] && ! pj | grep -q "^task $T3 CONNECT .*: tunnel to "'

# --- cleanup: the test builds, the gate's names, route and drop-ins go; the box's own state stays ---
real
rm -f /run/systemd/resolved.conf.d/90-gocache-gate.conf; systemctl stop gc-dns.service 2>/dev/null; systemctl restart systemd-resolved.service
nft delete table ip gocachegate 2>/dev/null
for p in $UP_PORT $SUM_PORT; do
  python3 -c "import sqlite3; c=sqlite3.connect(\"$DB\"); c.execute(\"delete from set_elements where set_name=\x27allow_private4\x27 and element=\x27$PU . 10.0.2.2 . $p\x27\"); c.commit()"
done
$B egress refill >/dev/null
rm -f $RS/agentboxd.service.d/50-gocache.conf $RS/agentbox-rootd.service.d/50-gocache.conf $RS/agentbox-proxy.service.d/50-gocache.conf; systemctl daemon-reload
systemctl restart agentbox-rootd.service agentboxd.service; systemctl try-restart agentbox-proxy.service
podman rmi -f $IMG-ca $IMG >/dev/null 2>&1
check "no task is left live" '[ "$($B task list | python3 -c "import json,sys; print(sum(1 for t in json.load(sys.stdin)[\"tasks\"] if \"end_reason\" not in t))")" = 0 ]'
check "fwcheck passes, and allow_private4 is empty again" '$B fwcheck && ! nft list set inet agentbox allow_private4 | grep -q "10.0.2.2"'
check "the audit chain verifies" '$B audit verify'
check "no failed units" 'sleep 3; [ -z "$(systemctl --failed --no-legend --plain)" ]'
journalctl -b -u agentbox-proxy.service -o short-precise --no-pager | grep -v '"/_cache/' | tail -60
echo "fails=$fails"
EOF
  ;;
clear)
  # shellcheck disable=SC2034 # the host half reads these
  LIB=/run/gc/lib.sh D="$VM/gocache-clear" S=A-G16
  . hack/clear-gate/host.sh
  upstreams
  stands # after upstreams: its exit trap ends both
  up
  halves "GOP=$UP_PORT GOS=$SUM_PORT GOT=$TOKEN" pending:pg workspace:wg clear:cg gocache:gc
  github
  put "$K/ca.pem" /run/gc/ca.pem 0644
  put "$K/vkey" /run/gc/vkey 0644
  vcheck "setup: proxy.golang.org and sum.golang.org go to the fakes for agentbox-proxy, which takes their CA and checksum key; an agent ka with both on its list" <<'EOF'
golang && gopher ka
EOF
  policy ka
  W=$(box "wsub ka") && [ -n "$W" ] || die "the box setup failed; see $OUT and $LOG"

  vcheck "A-G16.1 purge: a task gets 30 modules, each fetched from the fake proxy.golang.org; it is tainted, and so is $W, and the store has 30 rows, 30 blobs and checksum state" <<'EOF'
fills ka
EOF
  vcheck "  ... and the next task gets them with none fetched again" <<'EOF'
t=$(tnew ka) && [ "$(gets ka $t)" = 0 ] && tdone ka $t
EOF
  I=$(box 'subvol ka') || :
  review ka
  hcheck "A-G16.1 purge: a review and a clear run" cleans "$W"
  vcheck "  ... then the store has no row, no blob and no checksum state; the proxy emptied it, since it is the subvolume that it was; and in the audit chain the purge's RESULT comes before the clear's INTENT" <<EOF
[ "\$(store ka)" = "0 0 0" ] && n=\$(subvol ka) && set -- \$(purges ka) && i=\$(at INTENT $P) && echo "the store: before $I, now \$n; the purge: \$*; the clear's INTENT: \$i" &&
  [ -n "$I" ] && [ "\$n" = "$I" ] && [ "\$3" = executed ] && [ "\$1" -gt 0 ] && [ "\$2" -gt "\$1" ] && [ "\$i" -gt "\$2" ]
EOF
  vcheck "A-G16.1 purge: the next task starts clean, and each of its requests is a miss: all 30 modules are fetched again" <<'EOF'
fills ka
EOF

  U=$(box 'systemctl stop agentbox-proxy.service; proxied') I=$(box 'subvol ka') || :
  review ka
  hcheck "A-G16.2 proxy stopped: with agentbox-proxy inactive a review and a clear run" cleans "$W"
  vcheck "  ... the store is a new subvolume with the same limit and nothing in it, and the proxy was inactive all the time" <<EOF
n=\$(subvol ka) && echo "before: $I, $U; now: \$n, \$(proxied)" && case "$U" in *ActiveState=inactive\ *) ;; *) exit 1 ;; esac && [ "\$(proxied)" = "$U" ] &&
  [ -n "$I" ] && [ "\${n%% *}" != "${I%% *}" ] && [ "\${n#* }" = "${I#* }" ] && [ "\$(store ka)" = "0 0 0" ]
EOF

  vcheck "A-G16.3 proxy hung: the next task fills the new store and ends; then a SIGSTOP stops agentbox-proxy" <<'EOF'
fills ka && kill -STOP "$(proxypid)"
EOF
  E=$(box "epoch $W") || :
  review ka
  hcheck "A-G16.3 proxy hung: the signed clear is refused CACHE_PURGE_FAILED" refuses "refused: CACHE_PURGE_FAILED: "
  vcheck "  ... so says its row, which has no INTENT, after 30 s and before 60 s; $W is tainted at the same epoch" <<EOF
s=\$(took $P ' is as reviewed: ' 'refused CACHE_PURGE_FAILED: ') && echo "the proxy had \$s s" && [ "\${s%.*}" -ge 30 ] && [ "\${s%.*}" -lt 60 ] &&
  [ "\$(ended $P)" = "refused CACHE_PURGE_FAILED 0" ] && [ "\$(taint $W) \$(epoch $W)" = "1 $E" ]
EOF
  vcheck "  ... and once the proxy goes on, the next task's push asks: it is tainted" <<'EOF'
kill -CONT "$(proxypid)" && t=$(tnew ka) && o=$(gcommit ka hung) && { push ka $t refs/heads/agent/ka/hung $o || :; } && cat $G/push.out && [ "$(code $G/push.out)" = NEEDS_SIGNATURE ] && [ "$(den $G/push.out reason)" = tainted ] && tdone ka $t
EOF
  review ka
  hcheck "A-G16.3 proxy hung: a new review and clear runs" cleans "$W"
  vcheck "  ... and the next task's push runs with no signature" <<'EOF'
t=$(tnew ka) && pushes ka $t clean && tdone ka $t
EOF

  vcheck "A-G16.4 killed after the purge: the next task fills the store and ends; rootd starts again, to be killed at taint.clear.purged" <<'EOF'
fills ka && crash taint.clear.purged && stored ka
EOF
  E=$(box "epoch $W") || :
  review ka
  sign "$P"; submit "$P" >>"$LOG"
  vcheck "A-G16.4 killed after the purge: rootd was killed at taint.clear.purged; the store is empty, the clear is refused with no INTENT, and $W is tainted at the same epoch" <<EOF
crashed taint.clear.purged && waits $P refused 90 && [ "\$(ended $P)" = "refused BUSY 0" ] && [ "\$(store ka)" = "0 0 0" ] && [ "\$(taint $W) \$(epoch $W)" = "1 $E" ] && crash
EOF
  review ka
  hcheck "  ... and a new review and clear runs" cleans "$W"

  vcheck "full quota: a task of an agent kq, which may hold 64 MiB, fills its store and ends; then kq goes over its quota with a snapshot and deletes" <<'EOF'
gopher kq --disk-bytes $((64 << 20)) && fills kq && crowd kq
EOF
  W=$(box "wsub kq") I=$(box "subvol kq") U=$(box proxied) || :
  vcheck "full quota: right before the review a write of kq fails: Disk quota exceeded" <<'EOF'
stuck kq
EOF
  review kq
  vcheck "full quota: a write that the quota refused gave the live tree a change time that the reviewed snapshot doesn't have, and nothing else differs" <<'EOF'
tree $WS/kq > $G/live && tree "$AG/kq/snapshots/$(reviewed)" > $G/reviewed && { diff $G/live $G/reviewed; [ $? = 1 ]; } &&
  for t in live reviewed; do awk '{ $6 = "" } 1' $G/$t > $G/$t-timeless || exit 1; done && [ -s $G/live-timeless ] && cmp $G/live-timeless $G/reviewed-timeless
EOF
  hcheck "full quota: a review and a clear run all the same" cleans "$W"
  vcheck "  ... the proxy said that it can't empty the store, and is still the same process; rootd made the store again, a new subvolume with nothing in it" <<EOF
n=\$(subvol kq) && echo "before: $I, $U; now: \$n, \$(proxied)" && logged 'cache.purge kq: the proxy could not empty the store: ' && case "$U" in *ActiveState=active\ *) ;; *) exit 1 ;; esac && [ "\$(proxied)" = "$U" ] &&
  [ -n "$I" ] && [ "\${n%% *}" != "${I%% *}" ] && [ "\${n#* }" = "${I#* }" ] && [ "\$(store kq)" = "0 0 0" ]
EOF
  box 'btrfs subvolume delete "$AG/kq/gate-snap" >&2' || :
  stop kq ka
  echo 'journalctl -b -u agentbox-rootd -u agentbox-accounts -u agentbox-proxy -u agentbox-auditd -o short-precise --no-pager | tail -n 3000' | root > "$VM/gocache-gate-clear.txt" 2>&1 || : ;;
*) die "unknown step $s (install, release, checks or clear)" ;;
esac; done
! grep -q '^[0-9:]* FAIL' "$OUT"
