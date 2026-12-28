#!/bin/sh
# Protected-floor gate (#126, milestone 7; ARCHITECTURE.md §3.3, §5.3, §15 row 11-12) on the local QEMU VM, UEFI,
# none mode, with internet: the Ubuntu archive and Tailscale's repository.
#   hack/osfloor-gate.sh [uefi|bios] [install|floor ...]      default: install floor (m7-osfloor)
# install  hack/gate.sh none: the unattended install and the release pipeline; debug-shell.service is masked.
# floor    asks: a task's os.pkg asks that would remove nftables, by its name or with libnftables1, each package that
#          the coreutils and sudo rewrites added, an Essential package, or e2fsprogs, which has only apt's older mark
#          (Important), downgrade an Essential package or install kdump-tools each get FLOOR_NEVER{protected_package}.
#          None leaves a pending row, a CAS reservation or object, or a download; the DENY record names what was
#          refused, and the agent's reply doesn't. A removal of an unprotected package asks. Root's own os apply meets
#          the same floor, and so does an ask once root's test hook AGENTBOX_TEST_OS_PROTECTED is set (#740).
#          builds: root's os apply of a change whose build runs a postinst that disables ssh.socket, unmasks
#          grub2-common.service, or unmasks and enables debug-shell.service discards the generation with one ALERT that
#          names the unit, and leaves nothing of it. The postinst is man-db's, which every package with a manual page
#          triggers: the gate adds a line to the running generation's copy, which the build clones. Then a build that
#          reinstalls the packages that own the protected and masked units, which only that hook lets root do, passes the
#          check, and its trial boots, commits and still has every one of them as it was.
# PASS/FAIL/ENV lines go to .vm/osfloor-gate.txt, command output to .vm/osfloor-gate.log; exit 1 on any FAIL or ABORT, and
# 3 before the install where Tailscale's repository, which floor needs, doesn't answer (hack/preflight.sh).
# AGENTBOX_VM_ID and AGENTBOX_ISO_DIR pass through to vm.sh and gate.sh. Test VMs only (password "x").
set -eu
ROOT=$(cd "$(dirname "$0")/.." && pwd)
cd "$ROOT"
VM="$ROOT/.vm"
BOOT=uefi; case ${1:-} in uefi|bios) BOOT=$1; shift ;; esac
G=none; [ "$BOOT" = uefi ] || G=none-bios
[ $# -gt 0 ] || set -- install floor
OUT="$VM/osfloor-gate.txt" LOG="$VM/osfloor-gate.log"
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
case " $* " in *" floor "*) tsrepo ;; esac
# guest: run the check script on stdin as root; its PASS/FAIL lines land in OUT, a missing "fails=" counts as a FAIL
guest() {
  root >"$VM/guest.out" 2>>"$LOG" || :
  while IFS= read -r l; do case $l in PASS*|FAIL*) log "$l" ;; *) printf '%s\n' "$l" >>"$LOG" ;; esac; done <"$VM/guest.out"
  grep -q '^fails=' "$VM/guest.out" || log "FAIL the check block on the VM did not finish (see $LOG)"
}
# The guest-side helpers every check block starts with: printf sends them, as dash's echo would read their \n and \1.
PRELUDE='fails=0
check() { if (eval "$2") >>/tmp/gate-check.log 2>&1; then echo "PASS $1"; else echo "FAIL $1"; fails=$((fails+1)); fi; }
done_() { sed "s/^/  | /" /tmp/gate-check.log; : > /tmp/gate-check.log; echo "fails=$fails"; }
M=/var/lib/agentbox A=$M/current/bin/agentbox G=/run/og
mkdir -p $G
sq() { python3 -c "import sqlite3,sys; r=sqlite3.connect(\"file:\"+sys.argv[1]+\"?mode=ro\",uri=True).execute(sys.argv[2],sys.argv[3:]).fetchone(); print(\"\" if r is None else r[0])" $M/rootd.db "$@"; }
# units: how many osbuild-fetch@ units have started this boot
units() { journalctl -b -o cat --no-pager -u "osbuild-fetch@*" | grep -c "^Started " || :; }
casls() { find $M/cas -mindepth 1 -printf "%P\n" | sort | sha256sum; }
rows() { sq "select (select count(*) from pending where agent=?) + (select count(*) from cas_reservations)" fa; }
# guards: the state of the units the floor protects or keeps masked, as systemctl says
guards() { systemctl list-unit-files --no-legend --plain "agentbox*" nftables.service ssh.service ssh.socket systemd-journald.service systemd-resolved.service \
  apt-daily.timer apt-daily-upgrade.timer snapd.socket snapd.service snapd.seeded.service snapd.snap-repair.timer lxd-installer.socket secureboot-db.service \
  grub2-common.service grub-initrd-fallback.service apport.service llama-server.service debug-shell.service | awk "{print \$1, \$2}" | sort; }
'

for s; do case $s in
install)
  hack/gate.sh none "$BOOT" >>"$LOG" 2>&1 || die "hack/gate.sh none failed; see $VM/gate-$G.txt"
  log "PASS install: hack/gate.sh none (install, release pipeline, firstboot, reconcile, no failed units)" ;;
floor)
  up
  { printf '%s\n' "$PRELUDE"; cat <<'EOF'; } | guest
# rootd starts tasks with no launch, so the gate drives their sockets
mkdir -p /run/systemd/system/agentbox-rootd.service.d /run/systemd/system/agentboxd.service.d
printf "[Service]\nEnvironment=AGENTBOX_TEST_NO_LAUNCH=1\n" > /run/systemd/system/agentbox-rootd.service.d/50-osfloor.conf
printf "[Service]\nEnvironment=AGENTBOX_TEST_CLI=sh\n" > /run/systemd/system/agentboxd.service.d/50-osfloor.conf
systemctl daemon-reload && systemctl restart agentbox-rootd.service agentboxd.service &&
  { $A agent list | grep -q '"name":"fa"' || $A agent add --name fa >/dev/null; } || echo "FAIL setup"
cat > $G/line.py <<'P'
import socket, sys
c = socket.socket(socket.AF_UNIX)
c.settimeout(90)
c.connect(sys.argv[1])
c.sendall(sys.argv[2].encode() + b"\n")
b = b""
while not b.endswith(b"\n"):
    d = c.recv(65536)
    if not d:
        break
    b += d
sys.stdout.write(b.decode())
P
# ask OP PACKAGE: a new task of fa's asks; its reply lands in $G/ask.out, and its id in T
ask() {
  T=$(echo "an osfloor gate task" | $A task new --agent fa --cli sh --asks 1 | sed -n 's/.*"task":"\(task_[0-9A-Z]*\)".*/\1/p')
  runuser -u ag-fa -- python3 $G/line.py "/run/agentbox-gate/t/$T/gate.sock" "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"$1\",\"params\":{\"packages\":[\"$2\"]}}" > $G/ask.out
  echo "$1 $2: $(cat $G/ask.out)"
}
never() { grep -q '"code":"FLOOR_NEVER"' $G/ask.out && grep -q '"what":"protected_package"' $G/ask.out; }
# denied TEXT: T's DENY record names TEXT in its detail
denied() { i=0; until grep -h "\"type\":\"DENY\"" $M/audit/*.jsonl | grep "\"task\":\"$T\"" | grep -qF "$1"; do i=$((i+1)); [ $i -lt 50 ] || return 1; sleep 0.2; done; }
check "debug-shell.service is masked" '[ "$(systemctl is-enabled debug-shell.service)" = masked ]'
check "the apt lists are refreshed" '$A maint | grep -q "\"lists\":\"refreshed\""'
C0=$(casls) R0=$(rows)
for p in nftables coreutils rust-coreutils coreutils-from-uutils sudo-rs base-files e2fsprogs; do
  check "os.pkg.remove $p: FLOOR_NEVER{protected_package}, before any osbuild-fetch@ unit" 'dpkg -s '$p' | grep -qx "Status: install ok installed" && u=$(units) && ask os.pkg.remove '$p' && never && [ "$(units)" = "$u" ] && denied "Remv '$p' "'
done
check "os.pkg.remove libnftables1, which takes nftables with it: FLOOR_NEVER{protected_package}, once a plan unit shows it" 'u=$(units); ask os.pkg.remove libnftables1 && never && [ "$(units)" -gt "$u" ] && denied "Remv nftables "'
check "  ... and the agent's denial does not name nftables" '! grep -q "[^b]nftables" $G/ask.out'
# an Essential package whose installed version is newer than one the lists still hold
python3 - $M/os/lists > $G/older <<'P'
import glob, json, re, subprocess, sys
d = sys.argv[1] + "/" + json.load(open(sys.argv[1] + "/current.json"))["id"] + "/lists/"
q = subprocess.run(["dpkg-query", "-W", "-f", "${Package} ${Version} ${Essential}\n"], capture_output=True, text=True, check=True).stdout
have = {n: v for n, v, e in (l.split() for l in q.splitlines()) if e == "yes"}
for f in sorted(glob.glob(d + "*Packages")):
    for s in open(f, encoding="utf-8").read().split("\n\n"):
        n, v = re.search(r"^Package: (.*)", s), re.search(r"^Version: (.*)", s, re.M)
        if n and v and n[1] in have and subprocess.run(["dpkg", "--compare-versions", v[1], "lt", have[n[1]]]).returncode == 0:
            print(n[1] + "=" + v[1])
            sys.exit()
P
check "os.pkg.install $(cat $G/older), a downgrade of an Essential package: FLOOR_NEVER{protected_package}" '[ -s $G/older ] && ask os.pkg.install "$(cat $G/older)" && never && denied "a downgrade"'
check "os.pkg.install kdump-tools: FLOOR_NEVER{protected_package}" 'ask os.pkg.install kdump-tools && never && denied "Inst kdump-tools"'
check "none left a pending row, a CAS reservation, an object or a download" '[ -n "$R0" ] && [ "$(rows)" = "$R0" ] && [ "$(casls)" = "$C0" ] &&
  ! journalctl -b -o cat --no-pager | grep -q "osbuild-fetch@debs-"'
for p in nano ed htop; do dpkg -s $p 2>/dev/null | grep -qx "Status: install ok installed" && break; done
check "os.pkg.remove $p, which nothing protects, asks: NEEDS_SIGNATURE" 'ask os.pkg.remove '$p' && grep -q "\"code\":\"NEEDS_SIGNATURE\"" $G/ask.out'
check "root's own os apply --remove nftables: FLOOR_NEVER too, with nothing built" 'n=$(sq "select count(*) from pending"); $A os apply --remove nftables --no-reboot > $G/apply.out 2>&1 && exit 1; cat $G/apply.out
  grep -q "^agentbox: os apply: FLOOR_NEVER: .*nftables" $G/apply.out && [ "$(sq "select count(*) from pending")" = "$n" ]'
printf "[Service]\nEnvironment=AGENTBOX_TEST_OS_PROTECTED=1\n" > /run/systemd/system/agentbox-rootd.service.d/60-osfloor.conf
systemctl daemon-reload && systemctl restart agentbox-rootd.service agentboxd.service || echo "FAIL the test hook for root's changes"
check "with root's test hook set, an agent's os.pkg.remove nftables is FLOOR_NEVER{protected_package} as before" 'ask os.pkg.remove nftables && never'
done_
EOF
  { printf '%s\n' "$PRELUDE"; cat <<'EOF'; } | guest
guards > $G/guards; cat $G/guards
C=$(cat /bootpart/agentbox/committed)
PI=/var/lib/dpkg/info/man-db.postinst
cp -p $PI $G/man-db.postinst
# refused UNIT CMDS IS: root's os apply --install hello, with CMDS in man-db's postinst, must discard the build because UNIT
# is now IS, with one ALERT that names it and nothing of the new generation left
refused() {
  sed "s|^set -e\$|set -e; $2|" $G/man-db.postinst > $PI
  r=0; $A os apply --install hello --no-reboot > $G/apply.out 2>&1 || r=$?
  cat $G/man-db.postinst > $PI
  cat $G/apply.out
  N=$(sed -n 's/^os: clone gen-[0-9]* -> \(gen-[0-9]*\)$/\1/p' $G/apply.out)
  check "$1: os apply ran the postinst that changes it, and discarded ${N:-the build} for it" '[ '$r' != 0 ] && [ -n "$N" ] && journalctl -b -o cat --no-pager -u "$N.scope" | grep -q "^Processing triggers for man-db" &&
    grep -Eqx "agentbox: ALERT: build $N discarded: unit check: '"$1 was [^;]* and is now $3"'" $G/apply.out'
  check "$1: one ALERT, sent to ntfy once" '[ "$(grep -c "^agentbox: ALERT:" $G/apply.out)" = 1 ] && [ "$(grep -cF "agentbox: alert sent: os apply discarded the generation it was building" $G/apply.out)" = 1 ]'
  check "$1: nothing left of $N, and $C still committed" '! btrfs subvolume list / | grep -qw "@$N" && [ ! -e /bootpart/agentbox/gens/$N ] && ! grep -qF "agentbox-$N-" /boot/grub/grub.cfg &&
    [ ! -e $M/os/pending.json ] && [ "$(cat /bootpart/agentbox/committed)" = "$C" ]'
}
refused ssh.socket 'systemctl disable ssh.socket' 'disabled'
refused grub2-common.service 'systemctl unmask grub2-common.service' '.*'
refused debug-shell.service 'systemctl unmask debug-shell.service; systemctl enable debug-shell.service' 'enabled by sysinit.target.wants/debug-shell.service'
check "the running generation's units did not change" 'guards | diff $G/guards -'
# the packages that own those units, at their newest: what their real maintainer scripts do passes
check "a reinstall of the packages that own the protected and masked units builds past the unit check" '$A os apply --reinstall --install openssh-server --install nftables --install systemd-resolved --install systemd \
    --install snapd --install grub2-common --install apport-core-dump-handler --install podman --install apt --install ntfy --no-reboot > $G/apply.out 2>&1; r=$?; cat $G/apply.out;
  [ $r = 0 ] && grep -qx "os: unit check" $G/apply.out && grep -q "^built gen-" $G/apply.out && ! grep -q "ALERT" $G/apply.out'
# for the block after the trial's boot, in /home, which the generations share
cp $G/guards /home/osfloor-guards
sed -n 's/.* tries \(agentbox-[^ ]*\) once.*/\1/p' $G/apply.out > /home/osfloor-entry
done_
EOF
  old=$(bootid); echo 'systemctl reboot' | root >/dev/null 2>&1 || :
  wait_boot "$old" 900 || die "no SSH after the trial's reboot"
  { printf '%s\n' "$PRELUDE"; cat <<'EOF'; } | guest
E=$(cat /home/osfloor-entry)
check "its trial boots and commits" 'i=0; until [ -n "$E" ] && [ "$(cat /bootpart/agentbox/committed)" = "$E" ] && [ ! -e $M/os/pending.json ]; do i=$((i+1)); [ $i -lt 42 ] || exit 1; sleep 10; done'
check "  ... with every protected and masked unit as it was" 'guards | diff /home/osfloor-guards -'
check "no failed units" '[ -z "$(systemctl --failed --no-legend --plain)" ]'
done_
EOF
  ;;
*) die "unknown scenario $s (install or floor)" ;;
esac; done
echo 'systemctl poweroff' | root >/dev/null 2>&1 || :
while running; do sleep 2; done # a gate run next on this disk must not find the box still shutting down
grep -q '^[0-9:]* FAIL' "$OUT" && { echo "osfloor gate: FAIL; see $OUT"; exit 1; }
grep -q 'ABORT' "$OUT" && exit 1
echo "osfloor gate: all checks passed"
