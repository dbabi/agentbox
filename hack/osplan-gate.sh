#!/bin/sh
# OS plan gates (#739, milestone 7; ARCHITECTURE.md §2, §3.3, §5.2, Appendix B) on the local QEMU VM, UEFI, none
# mode, with internet: the Ubuntu archive and Tailscale's repository.
#   hack/osplan-gate.sh [uefi|bios] [install|lists|plan|reads|admission|maint|fill ...]
#   default: install lists plan reads admission maint (m7-osplan); fill runs only when named (m7-osplan-fill)
# install   hack/gate.sh none: the unattended install and the release pipeline.
# lists     the release's apt files match its SHA256SUMS; maint.run refreshes the lists snapshot in an osbuild-fetch@
#           lists unit, whose downloads run as _apt, and the snapshot holds the four origins of ops.Origins, each
#           InRelease signed by its key; a second refresh of the same lists is the same snapshot. A planted apt.conf.d
#           hook and a trusted=yes source on the host change nothing, and the host's apt dirs stay as they were. From a
#           unit with osbuild-fetch@'s properties (agentbox osbuild fetch lists --props), connects to approvald's
#           127.0.0.1:43100 and an app's :45001 get no answer (the IP filter drops them: EPERM or a timeout, never a
#           refusal from the port), while resolved's stub still answers; it can open no unix socket, so rootd's admin
#           socket, auditd's rootd.sock and systemd's private socket can't be reached; an io_uring call or, on amd64, a
#           32-bit one, which make sockets past that filter, kills it, as does a keyring call; it can't read rootd.db, a
#           credential in /run/credentials, sshd's host key, /etc/shadow or an initrd, which holds root's line of it; and
#           it sees no process but its own, so no host file through another's /proc/<pid>/root. A unit with the plan
#           unit's properties opens no socket of any family. The root of each holds /usr and no other dir of the host, with
#           /usr/local empty, its /etc holds the public files of its mode's list and no other, it sees no terminal, and it
#           writes only its /tmp and /var/tmp (#877). Without those properties root does all of that. A debs unit downloads
#           hello's .deb. In apt's place under agentbox osbuild fetch, a script can't make a btrfs subvolume in the work
#           dir: Operation not supported (#903). With the unit's properties alone it makes one and sets it read-only, which
#           rootd can't delete at its next start: it moves os/fetch aside, and its journal names what stays.
# plan      a task's os.pkg.install{hello} asks: its plan unit ran, nothing downloaded, and pending get shows each entry's
#           suite and key and each .deb's SHA-512. A word the lists don't hold is INVALID_ARGS at its pointer. A request
#           that apt can't meet is EFFECT_FAILED: its plan unit is no failed unit, and rootd's log says which apt-get call
#           failed (#919). boxadmin's os plan, with no sudo, binds the same closure in a row that waits for an approver's
#           signature (#740): nothing is downloaded or built, and no apt output reaches the terminal.
# reads     os.generations lists the booted, committed generation; pkg.search gives hello's newest version and suite,
#           and at most 50 rows, each in its grammar.
# admission PLAN-6: with os.plan_max_bytes at 256 MiB, texlive-full gets closure_too_large, and a second task's ask of an
#           agent with a pending ask gets own_cas_pending before any osbuild-fetch@ unit; cas/ and the host's apt dirs
#           don't change.
# maint     agentbox-maint.timer is enabled, at 03:00, not persistent; agentbox-maint.service ends success; with the
#           mirror unreachable it still does, and the snapshot stays; an admin's maint.run is refused.
# fill      ARCH15-3: with about 1 GiB left under 2/0, a tainted agent's 200 refused asks and three 1 GiB pushes into its
#           local repo run, each push into 2/0's limit, while a signed taint.clear INTENT every 2 s is ACKed within 1 s.
#           Meanwhile a person reviews and clears two other agents' workspaces, one among the asks and one in each push,
#           and a third one with nothing left under 2/0, where a write of 1 MiB fails. There a task cancels the one that
#           it sent to another agent too, and the person purges a fact (#967). At most 32 MiB of unwritten data waits for
#           the disk (#878), and an ACK waits for that twice, so run this on an SSD and with no other load on the host's
#           disk; the log says how much of the slowest ACK the disk took to flush its cache. The VM's writes go past this
#           host's memory (AGENTBOX_VM_CACHE=none): a flush would wait for gigabytes there, and no real disk's cache holds
#           that much. Small programs still finish: in a slice of 400 MiB that cached files fill, as an agent's is after a
#           build, SQLite commits 100 times within 30 s, alone and beside another slice's writer. Once reconcile gives 2/0
#           its limit back, agent remove executes, and audit verify passes. The tainted agent's ask.status doesn't say
#           since when it is tainted (#951).
# PASS/FAIL lines go to .vm/osplan-gate.txt, command output to .vm/osplan-gate.log; exit 1 on any FAIL or ABORT.
# AGENTBOX_VM_ID and AGENTBOX_ISO_DIR pass through to vm.sh and gate.sh. Test VMs only (password "x").
set -eu
ROOT=$(cd "$(dirname "$0")/.." && pwd)
cd "$ROOT"
VM="$ROOT/.vm"
BOOT=uefi; case ${1:-} in uefi|bios) BOOT=$1; shift ;; esac
G=none; [ "$BOOT" = uefi ] || G=none-bios
[ $# -gt 0 ] || set -- install lists plan reads admission maint
case " $* " in *" fill "*) export AGENTBOX_VM_CACHE="${AGENTBOX_VM_CACHE:-none}" ;; esac
OUT="$VM/osplan-gate.txt" LOG="$VM/osplan-gate.log"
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
up() { running || { hack/vm.sh boot >>"$LOG" 2>&1 & }; wait_boot none 900 || die "no SSH (see $VM/boot-*.log)"; }
# shellcheck source=hack/preflight.sh
. hack/preflight.sh
tsrepo
# guest: run the check script on stdin as root; its PASS/FAIL lines land in OUT, a missing "fails=" counts as a FAIL
guest() {
  root >"$VM/guest.out" 2>>"$LOG" || :
  while IFS= read -r l; do case $l in PASS*|FAIL*) log "$l" ;; *) printf '%s\n' "$l" >>"$LOG" ;; esac; done <"$VM/guest.out"
  grep -q '^fails=' "$VM/guest.out" || log "FAIL the check block on the VM did not finish (see $LOG)"
}
# The guest-side helpers every check block starts with: printf sends them, as dash's echo would read their \1 as a byte.
PRELUDE='fails=0
check() { if (eval "$2") >>/tmp/gate-check.log 2>&1; then echo "PASS $1"; else echo "FAIL $1"; fails=$((fails+1)); fi; }
M=/var/lib/agentbox A=$M/current/bin/agentbox G=/run/og
mkdir -p $G
sq() { python3 -c "import sqlite3,sys; r=sqlite3.connect(\"file:\"+sys.argv[1]+\"?mode=ro\",uri=True).execute(sys.argv[2],sys.argv[3:]).fetchone(); print(\"\" if r is None else r[0])" $M/rootd.db "$@"; }
# hostapt: what the host keeps of apt: its config, lists and archives, with sizes and times
hostapt() { find /etc/apt /var/lib/apt /var/cache/apt -printf "%p %s %T@\n" 2>/dev/null | grep -v -e "^/etc/apt/apt.conf.d/99gate-hook" -e "gate-trusted.list" | sort | sha256sum; }
# units: how many osbuild-fetch@ units have started this boot
units() { journalctl -b -o cat --no-pager -u "osbuild-fetch@*" | grep -c "^Started " || :; }
casls() { find $M/cas -mindepth 1 -printf "%P\n" | sort | sha256sum; }
# setup: rootd starts tasks with no launch, so a gate drives their sockets; agents oa and ob
setup() {
  mkdir -p /run/systemd/system/agentbox-rootd.service.d /run/systemd/system/agentboxd.service.d &&
    printf "[Service]\nEnvironment=AGENTBOX_TEST_NO_LAUNCH=1\n" > /run/systemd/system/agentbox-rootd.service.d/50-osplan.conf &&
    printf "[Service]\nEnvironment=AGENTBOX_TEST_CLI=sh\n" > /run/systemd/system/agentboxd.service.d/50-osplan.conf &&
    systemctl daemon-reload && systemctl restart agentbox-rootd.service agentboxd.service || return 1
  for a in oa ob of; do $A agent list | grep -q "\"name\":\"$a\",\"active\":true" || $A agent add --name $a >/dev/null || return 1; done
  cat > $G/line.py <<P
import socket, sys
c = socket.socket(socket.AF_UNIX)
c.settimeout(90)
c.connect(sys.argv[1])
c.sendall(sys.argv[2].encode() + b"\\n")
b = b""
while not b.endswith(b"\\n"):
    d = c.recv(65536)
    if not d:
        break
    b += d
sys.stdout.write(b.decode())
P
}
tnew() { echo "an osplan gate task" | $A task new --agent "$1" --cli sh --asks 10 | sed -n "s/.*\"task\":\"\(task_[0-9A-Z]*\)\".*/\1/p"; }
rpc() { runuser -u "ag-$1" -- python3 $G/line.py "/run/agentbox-gate/t/$2/gate.sock" "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"$3\",\"params\":$4}"; }
pnd() { grep -q "\"code\":\"NEEDS_SIGNATURE\"" "$1" && grep -o "\"id\":\"pnd_[0-9A-Z]*\"" "$1" | head -1 | cut -d"\"" -f4; }
'

for s; do case $s in
install)
  hack/gate.sh none "$BOOT" >>"$LOG" 2>&1 || die "hack/gate.sh none failed; see $VM/gate-$G.txt"
  log "PASS install: hack/gate.sh none (install, release pipeline, firstboot, reconcile, no failed units)" ;;
lists)
  up
  { printf '%s\n' "$PRELUDE"; cat <<'EOF'; } | guest
setup || echo "FAIL setup"
R=$(readlink -f $M/current) ARCH=$(dpkg --print-architecture)
check "the release's apt/ files are the ones its SHA256SUMS names (sources.list as sources.list.$ARCH)" 'cd $R && for f in apt.conf preferences trusted.gpg.d/ubuntu-archive.gpg trusted.gpg.d/tailscale-archive.gpg sources.list; do
  n=apt/$f; [ $f = sources.list ] && n=apt/sources.list.$ARCH; grep -qx "$(sha256sum apt/$f | cut -d" " -f1)  $n" SHA256SUMS || exit 1; done'
printf 'APT::Update::Post-Invoke {"touch /run/gate-apt-hook";};\nAPT::Update::Pre-Invoke {"touch /run/gate-apt-hook";};\n' > /etc/apt/apt.conf.d/99gate-hook
echo "deb [trusted=yes] http://ports.ubuntu.com/ubuntu-ports resolute-backports main" > /etc/apt/sources.list.d/gate-trusted.list
H0=$(hostapt) U0=$(units) S=$(date "+%Y-%m-%d %H:%M:%S")
check "maint.run as uid 0 refreshes the lists snapshot" '$A maint | grep -q "\"lists\":\"refreshed\""'
check "  ... in an osbuild-fetch@lists- unit" '[ "$(units)" -gt "$U0" ] && journalctl -b -o cat --no-pager | grep -q "osbuild-fetch@lists-"'
check "  ... its downloads ran as _apt: no unsandboxed download" '! journalctl -b --since "$S" -o cat --no-pager -u "osbuild-fetch@*" | grep -i unsandboxed'
check "  ... the snapshot holds ops.Origins' four origins, each with its key" 'python3 - $M/os/lists <<P
import json, sys
d = sys.argv[1]
c = json.load(open(d + "/current.json"))
s = json.load(open(d + "/" + c["id"] + "/snapshot.json"))
want = {"ubuntu/resolute-security": "F6ECB3762474EDA9D21B7022871920D1991BC93C", "ubuntu/resolute-updates": "F6ECB3762474EDA9D21B7022871920D1991BC93C",
        "ubuntu/resolute": "F6ECB3762474EDA9D21B7022871920D1991BC93C", "tailscale/resolute": "2596A99EAAB33821893C0A79458CA832957F5868"}
got = {o["suite"]: o["key"] for o in s["origins"]}
print(got)
sys.exit(got != want or any(not o["packages"] for o in s["origins"]))
P'
check "the planted apt.conf.d hook never ran, and the trusted=yes source is in no snapshot" '[ ! -e /run/gate-apt-hook ] && ! find $M/os/lists -name "*backports*" | grep -q .'
check "the host's apt config, lists and archives did not change" '[ "$(hostapt)" = "$H0" ]'
ID=$(python3 -c "import json; print(json.load(open(\"$M/os/lists/current.json\"))[\"id\"])")
check "a second refresh of the same lists is the same snapshot, unless a pocket moved meanwhile" '$A maint | grep -q "\"lists\":\"refreshed\"" &&
  n=$(python3 -c "import json; print(json.load(open(\"$M/os/lists/current.json\"))[\"id\"])") && echo "$ID $n" && [ $(ls -d $M/os/lists/lists-* | wc -l) -le 2 ]'
rm -f /etc/apt/apt.conf.d/99gate-hook /etc/apt/sources.list.d/gate-trusted.list
# a unit with osbuild-fetch@'s properties, as its lists and debs modes run
$A osbuild fetch lists --props > $G/props
cat > $G/probe.py <<'P'
import ctypes, errno, mmap, os, signal, socket
for port in (43100, 45001):
    try:
        s = socket.socket()
        s.settimeout(5)
        s.connect(("127.0.0.1", port))
        print(port, "connected")
    except TimeoutError:  # the unit's IP filter drops the SYN: no answer, not even a refusal
        print(port, "timeout")
    except OSError as e:
        print(port, errno.errorcode.get(e.errno, e.errno))
try:
    print("stub", socket.getaddrinfo("ports.ubuntu.com", 80, proto=socket.IPPROTO_TCP)[0][4][0])
except OSError as e:
    print("stub", e)
# no unix socket at all, so none that takes uid 0, wherever it is (tailscaled's); the three that take it as an admin, as
# rootd, or as PID 1's own client: connected only with nothing sent
try:
    socket.socket(socket.AF_UNIX).close()
    print("af_unix allowed")
except OSError as e:
    print("af_unix", errno.errorcode.get(e.errno, e.errno))
for path in ("/run/agentbox-rootd/rootd-admin.sock", "/run/agentbox-audit/rootd.sock", "/run/systemd/private"):
    try:
        u = socket.socket(socket.AF_UNIX)
        u.settimeout(5)
        u.connect(path)
        print("unix", path, "connected")
        u.close()
    except OSError as e:
        print("unix", path, errno.errorcode.get(e.errno, e.errno))
# io_uring and a 32-bit x86 call make sockets that a filter on socket() never sees, and root's keyring may hold the
# disk's passphrase: each call must kill its caller
def int80():  # socket(AF_UNIX, SOCK_STREAM, 0) by int 0x80, from executable memory
    m = mmap.mmap(-1, 4096, prot=mmap.PROT_READ | mmap.PROT_WRITE | mmap.PROT_EXEC)
    m.write(bytes.fromhex("53b867010000bb01000000b90100000031d2cd805bc3"))
    ctypes.CFUNCTYPE(ctypes.c_int)(ctypes.addressof(ctypes.c_char.from_buffer(m)))()
arm, call = os.uname().machine == "aarch64", ctypes.CDLL(None).syscall
calls = {"io_uring": lambda: call(425, 1, None), "keyring": lambda: call(219 if arm else 250, 0, -4, 0)}  # io_uring_setup, keyctl
if not arm:
    calls["int80"] = int80
for name, f in calls.items():
    pid = os.fork()
    if pid == 0:
        f()
        os._exit(0)
    st = os.waitpid(pid, 0)[1]
    print("call", name, "SIGSYS" if os.WIFSIGNALED(st) and os.WTERMSIG(st) == signal.SIGSYS else "status %d" % st)
# agentbox's state, a credential as systemd decrypts a broker's, sshd's host key, the password hashes, and an initrd, into
# which dracut copies root's
for path in ("/var/lib/agentbox/rootd.db", "/run/credentials/osplan-gate/secret", "/etc/ssh/ssh_host_ed25519_key", "/etc/shadow",
             "/boot/initrd.img-" + os.uname().release):
    try:
        open(path, "rb").read(1)
        print("file", path, "read")
    except OSError as e:
        print("file", path, errno.errorcode.get(e.errno, e.errno))
print("root", *sorted(os.listdir("/")))
print("local", *sorted(os.listdir("/usr/local") + os.listdir("/dev/pts")))
print("etc", *sorted(os.path.relpath(os.path.join(d, f), "/etc") for d, _, fs in os.walk("/etc") for f in fs))
print("writes", *sorted(d for d, o in {m[1]: m[3] for m in map(str.split, open("/proc/self/mounts"))}.items() if o.startswith("rw")))
# root with CAP_SETUID may take any uid, and so read and write host files through /proc/<pid>/root of its processes
print("processes", "own only" if os.getpid() == 1 and [p for p in os.listdir("/proc") if p.isdigit()] == ["1"] else "the host's")
P
PR=/usr/lib/osplan-probe.py
cp $G/probe.py $PR
mkdir -p -m 0711 /run/credentials && mkdir -p -m 0500 /run/credentials/osplan-gate && echo gate > /run/credentials/osplan-gate/secret && chmod 0400 /run/credentials/osplan-gate/secret
check "from a unit with osbuild-fetch@'s properties, 127.0.0.1:43100 and :45001 get no answer (EPERM or a timeout, never ECONNREFUSED), and resolved's stub answers" 'set --; while IFS= read -r p; do set -- "$@" -p "$p"; done < $G/props;
  systemd-run --quiet --wait --pipe --collect "$@" python3 $PR > $G/probe.out 2>&1; cat $G/probe.out;
  grep -Eqx "43100 (EPERM|timeout)" $G/probe.out && grep -Eqx "45001 (EPERM|timeout)" $G/probe.out && grep -q "^stub [0-9]" $G/probe.out'
check "  ... and it opens no unix socket, so rootd's admin socket, auditd's rootd.sock and systemd's private socket are out of its reach; an io_uring, keyring or 32-bit call kills it" 'grep -qx "af_unix EAFNOSUPPORT" $G/probe.out &&
  [ "$(grep -c "^unix " $G/probe.out)" = 3 ] && ! grep -q "^unix .* connected$" $G/probe.out && grep -qx "call io_uring SIGSYS" $G/probe.out && ! grep "^call " $G/probe.out | grep -v " SIGSYS$"'
check "  ... and it reads neither rootd.db, a credential in /run/credentials, sshd's host key, /etc/shadow nor an initrd, and sees no process but its own" '[ "$(grep -c "^file " $G/probe.out)" = 5 ] &&
  ! grep -q "^file .* read$" $G/probe.out && grep -qx "processes own only" $G/probe.out'
$A osbuild fetch plan --props > $G/props-plan
check "  ... and from a unit with the plan unit's properties, no socket opens: neither 127.0.0.1:43100 nor a unix socket, and no such file or process either" 'set --; while IFS= read -r p; do set -- "$@" -p "$p"; done < $G/props-plan;
  systemd-run --quiet --wait --pipe --collect "$@" python3 $PR > $G/probe-plan.out 2>&1; cat $G/probe-plan.out;
  grep -qx "43100 EAFNOSUPPORT" $G/probe-plan.out && grep -qx "af_unix EAFNOSUPPORT" $G/probe-plan.out && ! grep -q " connected$" $G/probe-plan.out &&
  grep -qx "call io_uring SIGSYS" $G/probe-plan.out && ! grep "^call " $G/probe-plan.out | grep -v " SIGSYS$" && ! grep -q "^file .* read$" $G/probe-plan.out &&
  grep -qx "processes own only" $G/probe-plan.out'
check "  ... and each one's root holds /usr and no other dir of the host, /usr/local is empty, its /etc holds the files of its mode's list and no other, it sees no terminal, and it writes only /tmp and /var/tmp" '
  [ "$(cat $G/probe.out $G/probe-plan.out | grep -Ecx "root bin dev etc lib( lib64)? proc run sbin tmp usr var|local|writes /proc /tmp /var/tmp")" = 6 ] &&
  grep -qx "etc gai.conf group host.conf hosts ld.so.cache nsswitch.conf passwd resolv.conf services ssl/certs/ca-certificates.crt ssl/openssl.cnf" $G/probe.out &&
  grep -qx "etc group ld.so.cache machine-id nsswitch.conf passwd" $G/probe-plan.out'
python3 $PR > $G/probe-root.out 2>&1
check "  ... without them, root reaches approvald and those sockets, makes those calls, and reads those files" 'cat $G/probe-root.out; grep -qx "43100 connected" $G/probe-root.out && grep -qx "af_unix allowed" $G/probe-root.out &&
  [ "$(grep -c "^unix .* connected$" $G/probe-root.out)" = 3 ] && grep -qx "call io_uring status 0" $G/probe-root.out && ! grep "^call " $G/probe-root.out | grep -v " status 0$" && [ "$(grep -c "^file .* read$" $G/probe-root.out)" = 5 ] &&
  grep -qx "processes the host.s" $G/probe-root.out'
# infetch PROPS COMMAND: COMMAND, split at its spaces, in a unit with the properties in the file PROPS
infetch() { f=$1 c=$2; set --; while IFS= read -r p; do set -- "$@" -p "$p"; done < $f; systemd-run --quiet --wait --pipe --collect "$@" $c 2>&1; }
# the work dir and the binary, bound as rootd binds them
W=$M/os/fetch/gate ID=$(python3 -c "import json; print(json.load(open(\"$M/os/lists/current.json\"))[\"id\"])")
printf '%s\n' "BindPaths=$W:/tmp/w" "BindReadOnlyPaths=$R/bin/agentbox:/tmp/agentbox" > $G/binds
mkdir -p $W/state/lists && cp /var/lib/dpkg/status $W/state/status
{ $A osbuild fetch debs --props; cat $G/binds; printf '%s\n' "BindReadOnlyPaths=$M/os/lists/$ID/etc:/etc/apt" "BindReadOnlyPaths=$M/os/lists/$ID/lists:/tmp/w/state/lists"; } > $G/props-debs
check "a debs unit downloads hello" 'infetch $G/props-debs "/usr/bin/env /tmp/agentbox osbuild fetch debs --arch $ARCH -- hello" && dpkg-deb -f $W/debs/hello_*.deb Package | grep -qx hello'
rm -rf $W && mkdir $W
# a script in apt's place: root makes a subvolume in the work dir, and sets it read-only with a file in it
printf '#!/bin/sh\nbtrfs subvolume create /tmp/w/sub && touch /tmp/w/sub/f && btrfs property set /tmp/w/sub ro true\n' > /usr/lib/osplan-apt-get
chmod 755 /usr/lib/osplan-apt-get
{ cat $G/props $G/binds; echo "BindReadOnlyPaths=/usr/lib/osplan-apt-get:/usr/bin/apt-get"; } > $G/props-sub
check "what osbuild fetch runs in apt's place can't make a btrfs subvolume in the work dir: Operation not supported" 'infetch $G/props-sub "/usr/bin/env /tmp/agentbox osbuild fetch lists --arch $ARCH" | tee $G/sub.out
  grep -q "Operation not supported" $G/sub.out && [ -d $W/state/lists/partial ] && [ ! -e $W/sub ]'
check "  ... with the unit's properties alone, it makes one and sets it read-only" 'infetch $G/props-sub /usr/bin/apt-get; [ "$(btrfs property get $W/sub ro)" = "ro=true" ] && [ -f $W/sub/f ]'
S=$(date "+%Y-%m-%d %H:%M:%S")
check "  ... rootd can't delete that one when it starts: os/fetch moves aside, and its journal names what stays" 'systemctl restart agentbox-rootd.service && journalctl --sync &&
  [ ! -e $W ] && journalctl -b --since "$S" -o cat --no-pager -u agentbox-rootd.service | grep "rmtree: \"$M/os/[.]agentbox-gone-[A-Z2-7]*\" stays: \"f\": read-only file system"'
btrfs subvolume delete $M/os/.agentbox-gone-*/gate/sub && rm -rf $M/os/.agentbox-gone-*
rm -rf $PR /usr/lib/osplan-apt-get /run/credentials/osplan-gate
sed "s/^/  | /" /tmp/gate-check.log; : > /tmp/gate-check.log
echo "fails=$fails"
EOF
  ;;
plan)
  up
  { printf '%s\n' "$PRELUDE"; cat <<'EOF'; } | guest
setup || echo "FAIL setup"
$A maint >/dev/null
H0=$(hostapt) U0=$(units) C0=$(casls)
T1=$(tnew oa)
check "os.pkg.install{hello} from a task asks: NEEDS_SIGNATURE" 'rpc oa $T1 os.pkg.install "{\"packages\":[\"hello\"]}" > $G/p1.out; cat $G/p1.out; pnd $G/p1.out > $G/p1.id && [ -s $G/p1.id ]'
check "  ... a plan unit ran it, and nothing downloaded: no .deb in cas/" '[ "$(units)" -gt "$U0" ] && journalctl -b -o cat --no-pager | grep -q "osbuild-fetch@plan-" && ! find $M/cas -name "*.deb" | grep -q .'
check "  ... pending get shows each entry's suite and key and each .deb's SHA-512" '$A pending get --id $(cat $G/p1.id) > $G/p1.get; cat $G/p1.get; python3 - $G/p1.get <<P
import re, sys
t = open(sys.argv[1]).read().replace("\n  | ", "")  # its long lines go on after a "  | "
e = re.search(r"bound entries\[0\]: op Inst, package hello, .* suite ubuntu/resolute(-[a-z]+)?, key F6ECB3762474EDA9D21B7022871920D1991BC93C", t)
d = re.search(r"bound debs\[0\]: file hello_[^ ,]+[.]deb, size [0-9]+, algo sha512, hash [0-9a-f]{128}", t)
sys.exit(not (e and d))
P'
check "  ... its CAS reservation is the .deb's size" '[ "$(sq "select bytes from cas_reservations where holder=?" $(cat $G/p1.id))" -gt 0 ]'
T2=$(tnew ob)
check "a word the lists don't hold is INVALID_ARGS at its pointer, before any unit" 'u=$(units); rpc ob $T2 os.pkg.install "{\"packages\":[\"hello\",\"no-such-package-x\"]}" > $G/p2.out; cat $G/p2.out;
  grep -q "\"code\":\"INVALID_ARGS\"" $G/p2.out && grep -q "\"pointer\":\"/packages/1\"" $G/p2.out && [ "$(units)" = "$u" ]'
S=$(date "+%Y-%m-%d %H:%M:%S")
check "a request that apt can't meet, for two mail servers that conflict, is EFFECT_FAILED, and its plan unit is no failed unit (#919)" '
  rpc ob $T2 os.pkg.install "{\"packages\":[\"exim4-daemon-light\",\"postfix\"]}" > $G/p3.out; cat $G/p3.out; journalctl --sync
  journalctl -b --since "$S" -o cat --no-pager -u "osbuild-fetch@plan-*" > $G/p3.log; cat $G/p3.log; grep -q "\"code\":\"EFFECT_FAILED\"" $G/p3.out &&
  grep -q "^E: " $G/p3.log && ! grep -q "Failed with result" $G/p3.log'
check "  ... and rootd's log says which apt-get call failed" 'journalctl -b --since "$S" -o cat --no-pager -u agentbox-rootd.service |
  grep "os.pkg.install: plan: osbuild-fetch@plan-[^ ]*: plan mode, apt-get call 1: exit status 100"'
check "boxadmin's os plan, with no sudo, runs a plan unit and leaves a row that waits for an approver's signature" 'u=$(units); runuser -u boxadmin -- $A os plan --install hello > $G/rp.out 2> $G/rp.err; cat $G/rp.out $G/rp.err
  sed -n "s/^\(pnd_[0-9A-Z]*\) waits for an approver.s signature: .*/\1/p" $G/rp.out > $G/rp.id; [ -s $G/rp.id ] && [ "$(units)" -gt "$u" ] && [ "$(sq "select state from pending where id=?" $(cat $G/rp.id))" = pending ]'
check "  ... it binds the closure that the task's ask binds" 'q="select json_extract(bound, \"\$.closureHash\") from pending where id=?"; a=$(sq "$q" $(cat $G/p1.id)) b=$(sq "$q" $(cat $G/rp.id)); echo "$a $b"; [ -n "$a" ] && [ "$a" = "$b" ]'
check "  ... nothing is downloaded or built, and the OS lock is free" '[ "$(casls)" = "$C0" ] && ! journalctl -b -o cat --no-pager | grep -Eq "^Started osbuild-(fetch@debs|apply@)" && runuser -u boxadmin -- $A os status | tee -a /dev/stderr | grep -qx "OS lock:     free"'
check "  ... no apt output reached the terminal" '! grep -Eq "^(Get|Hit|Ign|Err|Reading|Building|Fetched|W:|E:)" $G/rp.out $G/rp.err'
check "the host's apt config, lists and archives did not change" '[ "$(hostapt)" = "$H0" ]'
sed "s/^/  | /" /tmp/gate-check.log; : > /tmp/gate-check.log
echo "fails=$fails"
EOF
  ;;
reads)
  up
  { printf '%s\n' "$PRELUDE"; cat <<'EOF'; } | guest
setup || echo "FAIL setup"
$A maint >/dev/null
T=$(tnew ob)
check "os.generations lists the generations on disk: the booted one is committed" 'rpc ob $T os.generations "{}" > $G/g.out; cat $G/g.out; python3 - $G/g.out <<P
import json, sys
g = json.load(open(sys.argv[1]))["result"]["result"]["generations"]
sys.exit(not g or not any(x["booted"] and x["committed"] for x in g))
P'
check "pkg.search{hello} gives hello's newest version and its suite" 'rpc ob $T pkg.search "{\"query\":\"hello\"}" > $G/s1.out; cat $G/s1.out; python3 - $G/s1.out <<P
import json, sys
r = json.load(open(sys.argv[1]))["result"]["result"]["packages"]
sys.exit(not r or r[0]["name"] != "hello" or not r[0]["suite"].startswith("ubuntu/resolute"))
P'
check "pkg.search{lib} gives at most 50 rows, each in its grammar" 'rpc ob $T pkg.search "{\"query\":\"lib\"}" > $G/s2.out; python3 - $G/s2.out <<P
import json, re, sys
r = json.load(open(sys.argv[1]))["result"]["result"]["packages"]
print(len(r))
ok = all(re.fullmatch(r"[a-z0-9][a-z0-9+.-]{1,62}", x["name"]) and re.fullmatch(r"[A-Za-z0-9.+~:-]{1,255}", x["version"]) and
         re.fullmatch(r"[a-z0-9][a-z0-9-]{0,31}", x["arch"]) and re.fullmatch(r"[a-z0-9][a-z0-9.-]{0,63}/[a-z0-9][a-z0-9.-]{0,63}", x["suite"]) for x in r)
sys.exit(len(r) != 50 or not ok)
P'
sed "s/^/  | /" /tmp/gate-check.log; : > /tmp/gate-check.log
echo "fails=$fails"
EOF
  ;;
admission)
  up
  { printf '%s\n' "$PRELUDE"; cat <<'EOF'; } | guest
setup || echo "FAIL setup"
$A maint >/dev/null
printf 'os.plan_max_bytes = 268435456\n' | $A budget set >/dev/null
# oa holds a pending os.pkg ask, the plan block's or a new one
if [ "$(sq "select count(*) from pending where agent='oa' and state='pending' and json_extract(op, '\$.name') like 'os.pkg.%'")" = 0 ]; then
  T0=$(tnew oa); rpc oa $T0 os.pkg.install "{\"packages\":[\"hello\"]}" >/dev/null
fi
H0=$(hostapt) C0=$(casls)
T2=$(tnew ob)
check "PLAN-6: with os.plan_max_bytes at 256 MiB, texlive-full gets closure_too_large" 'rpc ob $T2 os.pkg.install "{\"packages\":[\"texlive-full\"]}" > $G/a1.out; cat $G/a1.out;
  grep -q "\"what\":\"closure_too_large\"" $G/a1.out && grep -q "\"limit\":268435456" $G/a1.out'
U1=$(units)
T3=$(tnew oa)
check "PLAN-6: a second task's ask of oa's gets own_cas_pending" 'rpc oa $T3 os.pkg.install "{\"packages\":[\"jq\"]}" > $G/a2.out; cat $G/a2.out; grep -q "\"what\":\"own_cas_pending\"" $G/a2.out'
check "  ... before any osbuild-fetch@ unit" '[ "$(units)" = "$U1" ]'
check "  ... cas/ and the host's apt dirs did not change" '[ "$(casls)" = "$C0" ] && [ "$(hostapt)" = "$H0" ]'
printf '' | $A budget set >/dev/null
sed "s/^/  | /" /tmp/gate-check.log; : > /tmp/gate-check.log
echo "fails=$fails"
EOF
  ;;
maint)
  up
  { printf '%s\n' "$PRELUDE"; cat <<'EOF'; } | guest
check "agentbox-maint.timer is enabled, at 03:00, and catches up on no missed run" 'systemctl is-enabled -q agentbox-maint.timer && systemctl is-active -q agentbox-maint.timer &&
  systemctl show -P TimersCalendar agentbox-maint.timer | grep -q "03:00:00" && [ "$(systemctl show -P Persistent agentbox-maint.timer)" = no ]'
check "agentbox-maint.service runs maint.run as root and ends success" 'systemctl start agentbox-maint.service && [ "$(systemctl show -P Result agentbox-maint.service)" = success ] &&
  journalctl -b -o cat --no-pager -u agentbox-maint.service | grep -q "\"lists\":\"refreshed\""'
ID=$(python3 -c "import json; print(json.load(open(\"$M/os/lists/current.json\"))[\"id\"])")
IF=$(ip -o route show default | awk "{print \$5; exit}")
resolvectl dns "$IF" 192.0.2.53 && resolvectl flush-caches
check "with the mirror unreachable, agentbox-maint.service still ends success, and the snapshot stays" 'systemctl start agentbox-maint.service; [ "$(systemctl show -P Result agentbox-maint.service)" = success ] &&
  journalctl -b -o cat --no-pager -u agentbox-maint.service | tail -n 3 | grep -q "\"lists\":\"failed\"" &&
  [ "$(python3 -c "import json; print(json.load(open(\"$M/os/lists/current.json\"))[\"id\"])")" = "$ID" ] && [ -d $M/os/lists/$ID/lists ]'
resolvectl revert "$IF"; resolvectl flush-caches
U=$(getent group agentbox-admin | cut -d: -f4 | cut -d, -f1)
check "an admin's maint.run is refused" '[ -n "$U" ] && ! runuser -u "$U" -- $A maint'
check "no failed units" '[ -z "$(systemctl --failed --no-legend --plain)" ]'
sed "s/^/  | /" /tmp/gate-check.log; : > /tmp/gate-check.log
echo "fails=$fails"
EOF
  ;;
fill)
  up
  sed -n -e '/^clearrec() {/,/^}/p' -e '/^person() {/,/^}/p' hack/pending-gate/lib.sh | hack/vm.sh ssh 'cat > /tmp/clearrec.sh' || die "copy clearrec and person"
  { printf '%s\n' "$PRELUDE"; cat <<'EOF'; } | guest
setup || echo "FAIL setup"
$A maint >/dev/null
N=$(( $(id -u ag-of) - 70000 ))
T=$(tnew of)
# a tainted agent: its workspace tainted on rootd's audit socket, as a CONNECT or a read would
cat > $G/aud.py <<'P'
import json, os, socket, subprocess, sys, time
def send(rec):
    c = socket.socket(socket.AF_UNIX)
    c.settimeout(30)
    c.connect("/run/agentbox-audit/rootd.sock")
    t = time.monotonic()
    c.sendall(json.dumps(rec).encode() + b"\n")
    b = b""
    while not b.endswith(b"\n"):
        d = c.recv(4096)
        if not d:
            break
        b += d
    return time.monotonic() - t, json.loads(b or b"{}")
if sys.argv[1] == "taint":
    print(send({"type": "TAINT", "subject": sys.argv[2], "source": "gate"}))
else: # clears FILE: a signed taint.clear INTENT every 2 s, at least 101 and until FILE exists, each answered by a failed RESULT, so nothing is cleared
    def flushing():  # the ms the disk has spent flushing its cache since boot: the last field of /proc/diskstats
        return max(int(l.split()[19]) for l in open("/proc/diskstats") if len(l.split()) > 19)
    sub = "workspace:gatefill"
    send({"type": "TAINT", "subject": sub, "source": "gate"})
    epoch = send({"type": "taint.subject", "subject": sub})[1]["subject"]["epoch"]
    n, worst, nacks, disk = 0, 0.0, 0, 0
    while n <= 100 or not os.path.exists(sys.argv[2]):
        start, n = time.monotonic(), n + 1
        intent = json.loads(subprocess.run(["sh", "-c", '. /tmp/clearrec.sh; clearrec "$@"', "sh", sub, str(epoch)], stdout=subprocess.PIPE, check=True).stdout.splitlines()[0])
        was = flushing()
        dt, r = send(intent)
        if dt > worst:
            worst, disk = dt, flushing() - was
        nacks += not r.get("ok")
        nacks += not send({"type": "RESULT", "opId": intent["opId"], "status": "failed", "errorCode": "EFFECT_FAILED"})[1].get("ok")
        time.sleep(max(0, start + 2 - time.monotonic()))
    print("intents", n, "worst", round(worst, 3), "nacks", nacks, "- the disk flushed for", disk, "ms of the worst")
P
python3 $G/aud.py taint "workspace:of#$N" > $G/taint.out
# #967: a person's clears while of fills the box: of ca's workspace in the asks, of cb's in each push, of cc's with nothing left.
# Each is reviewed right before, since an approval lasts 15 minutes. With nothing left a task of oa also cancels the task that it
# sent to ob, and the person purges its fact: all three are there before that, since no task starts on a full disk (#741)
. /tmp/clearrec.sh
ms() { echo $(( $(date +%s%N) / 1000000 )); }
dirty() { runuser -u "ag-$1" -- sh -c "echo \"$2\" > $M/data/workspaces/$1/notes" && python3 $G/aud.py taint "workspace:$1#$(( $(id -u "ag-$1") - 70000 ))"; }
for a in ca cb cc; do $A agent list | grep -q "\"name\":\"$a\",\"active\":true" || $A agent add --name $a >/dev/null; done
dirty ca "among the asks"; dirty cc "with nothing left"
person key
S=$(tnew oa) TEXT="kestrel-$(od -An -N8 -tx1 /dev/urandom | tr -d " \n")"
rpc oa $S bus.task.send "{\"to\":\"ob\",\"message\":{\"parts\":[{\"text\":\"wait for more\"}]}}" > $G/send.out
C=$(sed -n "s/.*\"taskId\":\"\(task_[0-9A-Z]*\)\".*/\1/p" $G/send.out)
rpc oa $S memory.write "{\"scope\":\"agent/oa\",\"title\":\"Port\",\"body\":\"$TEXT\"}" > $G/write.out
FACT=$(sed -n "s/.*\"id\":\"\(fact_[0-9A-Z]*\)\".*/\1/p" $G/write.out)
# child: how task C stands in agentboxd's rows and in rootd's registry
child() { python3 -c "import sqlite3,sys; print(*sqlite3.connect(\"file:\"+sys.argv[1]+\"?mode=ro\",uri=True).execute(\"select state from tasks where id=?\",sys.argv[2:]).fetchone())" $M/state/state.db $C
  sq "select iif(ended_at is null, \"live\", end_reason) from task_registry where task=?" $C; }
check "a task of oa has sent a task to ob, which runs, and has stored a fact" 'cat $G/send.out $G/write.out
  for i in $(seq 50); do [ "$(child | tr "\n" " ")" = "working live " ] && break; sleep 0.2; done; child; [ "$(child | tr "\n" " ")" = "working live " ] && grep -rqF $TEXT $M/memory'
check "the agent's task is tainted, and its ask.status doesn't say since when, though auditd's answer does (#951)" 'rpc of $T ask.status "{}" > $G/st.out; cat $G/st.out
  s=$($A audit send --socket /run/agentbox-audit/rootd.sock "{\"type\":\"taint.get\",\"holder\":\"task:$T\"}" |
    sed -n "s/.*\"tainted\":true,\"epoch\":[0-9]*,\"since\":\([0-9]*\)[0-9][0-9][0-9]}.*/\1/p"); echo "auditd: tainted since $s, in seconds"
  [ -n "$s" ] && grep -q "\"result\":{.*\"taint\":{\"tainted\":true,\"workspaceBound\":[a-z]*}" $G/st.out && ! grep -qE "since|$s|$(date -u -d @$s +%FT%T)" $G/st.out'
# about 1 GiB left under 2/0, for the whole run: a filler in git/of takes the rest of 2/0's limit L0. A limit lowered
# instead would not hold: rootd's qgroup check moves it back up within 5 min (quota.Refresh), while bytes written into
# 2/0 leave its bound, and so its limit, as they were. Bytes outside 2/0 lower it, so the repository that the pushes come
# from is there before the filler, and stays until the end. statfs counts it only once btrfs has committed it: without the
# sync, rootd's next check would set a limit below what 2/0 holds. agentbox-git owns git/of and writes in it, as the
# service does: agent remove has agentbox-git move git/of to git/.retired, and a rename to another dir needs write access
# to the dir moved. Its git runs as the service's does, with no system or global config.
qg() { btrfs --format=json qgroup show -p -r -e $M | python3 -c "import json,sys; r=[q for q in json.load(sys.stdin)[\"qgroup-show\"] if q[\"qgroupid\"]==sys.argv[1]]; print(r[0][sys.argv[2]])" "$1" "$2"; }
room() { btrfs filesystem sync $M >/dev/null && echo $(( $(qg 2/0 max_referenced) - $(qg 2/0 referenced) )); }
R=$M/git/of/fill.git W=/var/tmp/osplan-fill F=$M/git/of/filler
asgit() { runuser -u agentbox-git -- env HOME=/nonexistent GIT_CONFIG_NOSYSTEM=1 GIT_CONFIG_GLOBAL=/dev/null "$@"; }
btrfs quota rescan -W $M >/dev/null 2>&1 || :
asgit sh -c "mkdir -p -m 0700 $M/git/of && { [ -d $R ] || git init -q --bare $R; }"
L0=$(qg 2/0 max_referenced)
rm -f $G/filled; python3 $G/aud.py clears $G/filled > $G/clears.out &
CP=$!
rm -rf $W && asgit sh -c "git init -q $W && head -c $((1 << 30)) /dev/urandom > $W/blob && git -C $W -c core.compression=0 add blob &&
  git -C $W -c user.email=g@g.example -c user.name=g commit -qm fill"
btrfs filesystem sync $M; $A quota check > /dev/null
n=$(( $(room) - (1 << 30) ))
[ $n -le 0 ] || asgit fallocate -l $n $F
echo "2/0: limit $L0, $(qg 2/0 max_referenced) with the repository beside it, filler $n bytes, $(room) bytes left"
check "2/0 has about 1 GiB left" 'h=$(room); [ $h -gt $((768 << 20)) ] && [ $h -le $(((1 << 30) + (128 << 20))) ]'
# its one pending ask, then 200 more, each refused, and more until the clear that the person approves after the 50th has ended, or for as
# long as person ends waits. No answer about its row is no end. It can end while the last of these asks runs: so one more after it
P=$(person ask taint review ca)
rpc of $T os.pkg.install "{\"packages\":[\"hello\"]}" > $G/f0.out
i=0 refused=0 t50=0 last=0 late=0
another() { i=$((i + 1)) last=$(ms); rpc of $T os.pkg.install "{\"packages\":[\"jq\"]}" > $G/f.out && grep -q "\"code\":\"ADMISSION_REJECTED\"" $G/f.out && refused=$((refused + 1)); }
settled() { [ "$(sq "select state not in ('pending', 'approved', 'executing') from pending where id=?" $P)" = 1 ]; }
while [ $i -lt 200 ] || { [ $(ms) -lt $late ] && ! settled; }; do another
  [ $i != 50 ] || { t50=$(ms); person sign $P; late=$(( $(ms) + 75000 )); }
done
another
echo "asks: $i, the 50th answered at $t50, the last sent at $last"
check "200 asks of the tainted agent, each refused" '[ $i -ge 200 ] && [ $refused = $i ]'
check "  ... a person clears workspace ca, approved after the 50th ask: executed within 60 s, its INTENT and RESULT before the last ask, the workspace clean and one epoch up" '
  t=$(person ends $P) && set -- $t && echo "INTENT at $1, RESULT at $2" && [ $1 -ge $t50 ] && [ $2 -le $last ]'
# three 1 GiB pushes into its local repo in git/, which 2/0 holds: each runs into the limit, and git deletes what it wrote
p=0 cleared=0 within=0
for k in 1 2 3; do
  for i in $(seq 60); do [ $(room) -gt $((768 << 20)) ] && break; sleep 1; done
  dirty cb "in push $k"; P=$(person ask taint review cb); rm -f $G/pushed; from=$(ms)
  ( asgit git -C $W -c pack.compression=0 push -q $R HEAD:refs/heads/agent/of/fill$k > $G/push$k.out 2>&1; r=$?; ms > $G/pushed; exit $r ) &
  push=$!
  # approved once the push has written 1 MiB, or has ended
  until [ -s $G/pushed ] || [ "$(find $R/objects -path "*/tmp_objdir-incoming-*" -type f -printf "%s\n" 2>/dev/null | awk "{s += \$1} END {print s + 0}")" -ge 1048576 ]; do sleep 0.05; done
  person sign $P; t=$(person ends $P) && cleared=$((cleared + 1))
  wait $push && p=$((p + 1))
  to=$(cat $G/pushed); echo "push $k from $from to $to, INTENT and RESULT of the clear at $t"
  set -- $t; [ $# = 2 ] && [ $1 -ge $from ] && [ $2 -le $to ] && within=$((within + 1))
  echo "push $k: $(grep -i -m 1 -E "quota|no space" $G/push$k.out || tail -c 200 $G/push$k.out | tr "\n" " ")"
done
echo "pushes that landed: $p"
check "  ... each 1 GiB push ran into 2/0's limit: none landed, each refused for the quota" '[ $p = 0 ] && [ "$(grep -l -i -E "quota|no space" $G/push1.out $G/push2.out $G/push3.out | wc -l)" -eq 3 ]'
check "  ... in each of them a person clears workspace cb, tainted and reviewed anew: each executed within 60 s of its approval, the workspace clean and one epoch up" '[ $cleared = 3 ]'
check "  ... at least one of these has its INTENT and RESULT while its push runs" 'echo "$within of 3"; [ $within -ge 1 ]'
touch $G/filled; wait $CP
cat $G/clears.out
check "ARCH15-3: every taint.clear INTENT, one every 2 s through the asks and pushes, was ACKed within 1 s" 'awk "{ok = \$2 > 100 && \$4 < 1.0 && \$6 == 0} END {exit !ok}" $G/clears.out'
# with nothing left: the filler takes the rest of 2/0, whose limit rootd sets anew first. none: a write of 1 MiB fails for the quota
$A quota check > /dev/null
for i in 1 2; do n=$((1 << 29)); while [ $n -ge 4096 ]; do asgit fallocate -o "$(stat -c %s $F)" -l $n $F 2>/dev/null || n=$((n / 2)); done; btrfs filesystem sync $M; done
echo "2/0: $(room) bytes left"
none() { asgit dd if=/dev/urandom of=$F bs=1M count=1 oflag=append conv=notrunc,fsync 2> $G/dd.out; r=$?; cat $G/dd.out; [ $r != 0 ] && grep -q "Disk quota exceeded" $G/dd.out; }
check "#967: with nothing left under 2/0, where a write of 1 MiB fails right before and right after, a person reviews and clears workspace cc: executed within 60 s of the approval, clean and one epoch up" '
  none && P=$(person ask taint review cc) && none && person sign $P && person ends $P && none'
check "  ... a task cancels the one that it sent to another agent, which ends canceled" 'none && rpc oa $S bus.task.cancel "{\"taskId\":\"$C\"}"
  for i in $(seq 50); do [ "$(child | tr "\n" " ")" = "canceled canceled " ] && break; sleep 0.2; done; child; [ "$(child | tr "\n" " ")" = "canceled canceled " ]'
check "  ... and the person purges a fact: executed within 60 s of the approval, and its text is in no file of memory/" 'none && grep -rqF $TEXT $M/memory &&
  P=$(person ask memory purge --id $FACT) && person sign $P && person ends $P && { grep -rlF $TEXT $M/memory; [ $? = 1 ]; }'
# #878: with the limit of one filesystem (strict_limit) a small program in a full slice got no room, and a commit took minutes
cat > $G/small.py <<'P'
import os, sqlite3, time
db = sqlite3.connect("/var/tmp/osplan-small.db", isolation_level=None)
db.execute("pragma journal_mode=wal")
db.execute("create table if not exists t(x)")
start = last = time.monotonic()
worst = 0
for i in range(100):
    db.execute("insert into t values(?)", (i,))
    now = time.monotonic()
    worst, last = max(worst, now - last), now
print("100 commits in %.2f s, the slowest in %.2f" % (last - start, worst))
P
full() { systemd-run --quiet --collect --pipe --wait --slice=gatefull.slice -p RuntimeMaxSec=30 "$@"; }
systemctl start gatefull.slice; systemctl set-property --runtime gatefull.slice MemoryMax=400M MemorySwapMax=0
sync; echo 1 > /proc/sys/vm/drop_caches; full cat $W/blob > /dev/null # read from the disk, so the cache is this slice's
check "  ... in a slice of 400 MiB full of cached files, SQLite commits 100 times within 30 s" 'c=$(cat /sys/fs/cgroup/gatefull.slice/memory.current); echo "the slice holds $c bytes"
  [ $c -gt $((380 << 20)) ] && full python3 $G/small.py'
systemd-run --quiet --collect --unit=gatewriter -p MemoryMax=700M sh -c "while :; do head -c 512M /dev/urandom > /var/tmp/osplan-writer; done"
check "  ... and so it does beside another slice's writer" 'full python3 $G/small.py && systemctl is-active gatewriter'
systemctl stop gatewriter gatefull.slice; rm -f /var/tmp/osplan-writer /var/tmp/osplan-small.db*
# a program that waits at the limit starts the writing of its own cgroup's data only, and a file's data belongs to the cgroup
# that made the file, here one that is gone: with Linux's own period of 5 s (dirty_writeback_centisecs) nothing is written for
# that long, and each write waits for some milliseconds, so the whole time tells
cat > $G/later.py <<'P'
import os, sys, time
f = os.open("/var/tmp/osplan-later", os.O_WRONLY)
start = time.monotonic()
for i in range(1024):
    os.write(f, os.urandom(65536))
took = time.monotonic() - start
print("64 MiB in %.2f s" % took)
sys.exit(took >= 3)
P
systemd-run --quiet --collect --wait --slice=gateearlier.slice sh -c 'head -c 64M /dev/urandom > /var/tmp/osplan-later'
systemctl stop gateearlier.slice; sync
check "  ... a program overwrites the 64 MiB file that an earlier, ended one made within 3 s" 'systemd-run --quiet --collect --pipe --wait --slice=gatelater.slice python3 $G/later.py'
rm -f /var/tmp/osplan-later
rm -rf $W && rm -f $F
# the repository outside 2/0 made rootd lower 2/0's limit; with it and the filler gone, reconcile moves it back
# (quota.Refresh). A full 2/0 raises no quota fence, which only inconsistent qgroups do, and no removal runs under one
# (#425)
$A reconcile >/dev/null 2>&1 || :
check "  ... with the filler gone, reconcile gives 2/0 its limit and its room back" 'for i in $(seq 30); do [ "$(qg 2/0 max_referenced)" -ge $((L0 - (256 << 20))) ] && [ $(room) -gt $((2 << 30)) ] && exit 0; $A quota check >/dev/null; sleep 2; done; exit 1'
check "  ... and the quota fence is down" '$A quota check | grep -q "\"fenced\":false"'
check "agent remove executes" '$A agent remove --name of > $G/remove.out 2>&1; r=$?; cat $G/remove.out; [ $r = 0 ] && grep -q "\"ok\":true" $G/remove.out'
check "audit verify passes" '$A audit verify'
sed "s/^/  | /" /tmp/gate-check.log; : > /tmp/gate-check.log
echo "fails=$fails"
EOF
  ;;
*) die "unknown scenario $s (install, lists, plan, reads, admission, maint or fill)" ;;
esac; done
echo 'systemctl poweroff' | root >/dev/null 2>&1 || :
while running; do sleep 2; done # a gate run next on this disk must not find the box still shutting down
grep -q '^[0-9:]* FAIL' "$OUT" && { echo "osplan gate: FAIL; see $OUT"; exit 1; }
grep -q 'ABORT' "$OUT" && exit 1
echo "osplan gate: all checks passed"
