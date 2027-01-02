#!/bin/sh
# Install gates (PLAN.md weeks 1-2, ARCHITECTURE.md §15) on the local QEMU VM.
#   hack/gate.sh none|tpm2|tpm2+tang [uefi|bios]   build and serve test releases, render a test seed, install unattended,
#                                                  boot, check every gate item (bad releases refused, firstboot), reboot,
#                                                  check, power off
#   hack/gate.sh ask [uefi|bios]                   the same with a seed that has no --disk-serial (#997), on a VM with two
#                                                  disks and the installer on a USB stick: it lists the two disks and not
#                                                  the stick. A wrong serial number erases nothing, and the right one
#                                                  installs on that disk alone. UEFI: asked on the serial console, second
#                                                  disk, and the TPM found there encrypts it. BIOS: asked on the PC's
#                                                  screen, first disk, no TPM, so no encryption
#   hack/gate.sh dup-serial                        two disks with the same ID_SERIAL: the install must stop before any
#                                                  disk write
# uefi (default) is a VM of the host's own architecture with Secure Boot on (SECUREBOOT=0 turns it off); bios is the amd64
# VM, on the Mac under TCG, about five times slower. The installer is the image that `agentbox seed --usb` writes for a
# stick, and boots through the firmware unless DIRECT_KERNEL=1 (see vm.sh).
# tpm2+tang runs a throwaway Tang container (vm.sh tang) on 127.0.0.1:7500+ID; the VM reaches it as 10.0.2.2:7500+ID. It then
# boots with Tang down: no unlock and a reboot after the LUKS prompt times out, a typed recovery key unlocks, and the box
# unlocks by itself once Tang is back.
# hack/release-serve serves the test releases on 127.0.0.1:7600+ID; the --dev seed fetches from 10.0.2.2:7600+ID.
# vm.sh forwards only those two ports to the host's loopback: a listener on 127.0.0.1 and ::1 port 7700+ID, which has no
# forward, must see nothing from the guest.
# AGENTBOX_VM_ID, AGENTBOX_ISO_DIR and DISKBUS (nvme, sata or virtio) pass through to vm.sh: gates that run at once need
# distinct IDs and separate checkouts.
# SEED_SSH_FROM: space-separated prefixes for the seed's --ssh-from (hack/fw-gate.sh); unset, the box takes fw's default.
# SEED_SSH_KEY: one more OpenSSH public key line for the seed's --ssh-key (hack/cli-gate.sh's identity canary, #137).
# SEED_EDIT: a sed script for the finished seed's user-data (hack/archive-gate.sh, #891).
# OWN_IMAGE=1: last, the box builds its own task image, as a user's box does, and its tasks run that one (#970).
# Test seeds only: the admin password is "x"; the recovery and release-signing keys live in .vm/keys. Never use them for a real box.
# RELEASE_TAG=<tag> (#99): the published GitHub release <tag> instead of test releases, from a checkout of <tag>: seed,
# checks and release come from one commit, because firstboot starts the units its own commit's release ships. No make
# release and no release-serve. The seed is not --dev: the asset URL over HTTPS, keys/release-minisign.pub, and a wrong
# pin, so that firstboot refuses it; another key is refused too, with nothing installed. Then the env gets the pin from
# the release's SHA256SUMS and the release installs in a real boot. From any other commit the gate stops after the
# refusals. The install.sh link-switch and loopback-probe checks need release-serve; the --dev gate runs them.
set -eu
ROOT=$(cd "$(dirname "$0")/.." && pwd)
cd "$ROOT"
VM="$ROOT/.vm"
mkdir -p "$VM" # a fresh worktree has no .vm yet
MODE=${1:?usage: hack/gate.sh none|tpm2|tpm2+tang|ask [uefi|bios] | dup-serial} BOOT=${2:-uefi}
case "$MODE/$BOOT" in none/uefi|none/bios|tpm2/uefi|tpm2/bios|tpm2+tang/uefi|tpm2+tang/bios|ask/uefi|ask/bios|dup-serial/uefi) ;;
  *) echo "usage: hack/gate.sh none|tpm2|tpm2+tang|ask [uefi|bios] | dup-serial" >&2; exit 2 ;; esac
# ENC: how the box is encrypted, SN: the serial number of the disk that it is on
ENC=$MODE SN=QM00001
case $MODE/$BOOT in dup-serial/*|ask/bios) ENC=none ;; ask/uefi) ENC=tpm2 SN=QM00002 ;; esac
die() { echo "gate.sh: $*" >&2; exit 1; }
case ${AGENTBOX_VM_ID:-0} in [0-9]) ;; *) die "AGENTBOX_VM_ID must be 0-9" ;; esac
TANG_URL=http://10.0.2.2:$((7500 + ${AGENTBOX_VM_ID:-0})) # vm.sh tang up serves this instance on 127.0.0.1:7500+ID
RPORT=$((7600 + ${AGENTBOX_VM_ID:-0})) LPORT=$((7700 + ${AGENTBOX_VM_ID:-0})) REL="$VM/release" V=0.0.1-gate V0=0.0.0-gate
RTAG=${RELEASE_TAG:-}
[ -z "$RTAG" ] || [ "$MODE" != dup-serial ] || die "RELEASE_TAG does not apply to dup-serial"
command -v minisign >/dev/null || die "minisign not installed (brew install minisign)"
# vm.sh's default disk per boot mode, the factor for the waits below, and the watchdog the seed must find: vm.sh gives
# only the amd64 VM an i6300esb, so the arm64 one boots the softdog fallback
case $BOOT in uefi) SLOW=1 TAG=$MODE B=${DISKBUS:-nvme} WD=softdog WDID="Software Watchdog" ;;
  bios) TAG=$MODE-bios B=${DISKBUS:-sata} ;; esac
[ "$BOOT/$(hack/vm.sh arch)" = uefi/arm64 ] || SLOW=5 WD=i6300esb WDID="i6300ESB timer" # TCG, or a CI runner's nested KVM
case $BOOT/$(uname -sm) in "uefi/Linux aarch64") SLOW=20 ;; esac # vm.sh emulates the arm64 VM there
# the disk's udev ID_SERIAL, and the loadable modules of its driver chain that the seed records (virtio_blk is built in;
# on amd64 sd_mod and libata are too, ahci is not)
case $B in
  nvme) SER=QEMU_NVMe_Ctrl_${SN}_1 DRV=" nvme" ;;
  sata) SER=QEMU_HARDDISK_$SN DRV=" ahci" ;;
  virtio) SER=$SN DRV= ;;
  *) die "DISKBUS must be nvme, sata or virtio" ;;
esac
SB=${SECUREBOOT:-1}
# libxcrypt crypt("x"): yescrypt (Ubuntu's default) and sha512-crypt at the 100000-round floor, so both forms get installed, and with ask the bcrypt of agentbox password-hash
PW='$y$j9T$agentboxgatesalt0000$nVjZH1ZaNBH.vEdKjhLQLZVUy6bJDJKQOxEO8qRil23'
[ "$ENC" = tpm2 ] && PW='$6$rounds=100000$gatesalt$PJzNps4L0wTr6EuAOurqVB/VEVeGKeSEpNIR4BLw3eJyf2vEAyw2ETSqg5VBL1fNrlHAQO7p7ZzCYTHME6iRp1'
RPASS="agentbox gate" # recovery.key's passphrase
OUT="$VM/gate-$TAG.txt" QEMU=
vmroot() { { echo x; cat; } | hack/vm.sh ssh 'sudo -S -p "" sh -s'; } # stdin runs as root in the VM
ssh_up() { e=$(( $(date +%s) + $1 )); until hack/vm.sh ssh true 2>/dev/null; do [ "$(date +%s)" -lt "$e" ] || return 1; sleep 3; done; }
# vm_off: power the VM off; a box stuck in the initrd has no SSH, so kill QEMU after 90 s * SLOW
vm_off() { echo 'systemctl poweroff' | vmroot >/dev/null 2>&1 || :; i=0
  while [ -f "$VM/qemu.pid" ] && kill -0 "$(cat "$VM/qemu.pid")" 2>/dev/null; do i=$((i+1)); [ $i -lt $((45 * SLOW)) ] || kill "$(cat "$VM/qemu.pid")"; sleep 2; done
  [ -z "$QEMU" ] || wait "$QEMU" 2>/dev/null || :; } # not plain wait: release-serve runs until the trap
# verdict N: no FAIL line, and each of the N check blocks reached fails=0
verdict() { ! grep -q '^FAIL' "$OUT" || die "gate $TAG failed; see $OUT"
  [ "$(grep -c '^fails=0$' "$OUT")" -eq "$1" ] || die "gate $TAG did not finish its checks; see $OUT"
  echo "gate $TAG: all checks passed"; }
result() { if eval "$2"; then echo "PASS $1"; else echo "FAIL $1"; fi | tee -a "$OUT"; }
# seen <pattern> <count> <seconds>: wait until $LOG, a console's log, has that many lines with it
seen() { e=$(( $(date +%s) + $3 )); until [ "$(grep -ac "$1" "$LOG")" -ge "$2" ]; do [ "$(date +%s)" -lt "$e" ] || return 1; sleep 2; done; }
# console <text>: type it and Enter on the VM's serial console
console() { { printf '%s\r' "$1"; sleep 3; } | nc -U "$VM/console.sock" >/dev/null 2>&1 & k=$!; sleep 6; kill "$k" 2>/dev/null || :; }
# unwritten <image>...: the guest never wrote to these disks. Every extent that it wrote is "present", a zero write
# ("data": false) too; a map with no "present": false can't tell
unwritten() {
  for d; do
    if m=$(qemu-img map --output=json "$VM/$d.qcow2") && echo "$m" | grep -q '"present": false' && ! echo "$m" | grep -q '"present": true'; then echo "PASS $d.qcow2 never written"; else echo "FAIL $d.qcow2 written or unreadable"; n=1; fi
  done
}

go build -o bin/agentbox ./cmd/agentbox
[ -f "$VM/id_vm" ] || ssh-keygen -q -t ed25519 -N "" -C agentbox-vm -f "$VM/id_vm"
[ -f "$VM/keys/recovery.pub" ] || echo "$RPASS" | ./bin/agentbox recovery keygen --out "$VM/keys" >/dev/null
[ "$MODE" != ask ] || PW=$(echo x | ./bin/agentbox password-hash)
[ -f "$VM/keys/minisign.key" ] || minisign -G -W -p "$VM/keys/minisign.pub" -s "$VM/keys/minisign.key" >/dev/null

sha() { shasum -a 256 "$1" | cut -d ' ' -f 1; }
[ -d "$REL" ] && rm -r "$REL"
SRV='' LSN='' TYPIST=''
# tang_down: podman rm deletes the Tang container's log, so append it to .vm/gate-<tag>-tang.log first (ci.yml uploads it)
tang_down() { podman logs -t "agentbox-tang-${AGENTBOX_VM_ID:-0}" >>"$VM/gate-$TAG-tang.log" 2>&1 || :; hack/vm.sh tang down; }
cleanup() {
  [ -z "$SRV" ] || kill "$SRV" 2>/dev/null || :
  [ -z "$LSN" ] || kill "$LSN" 2>/dev/null || :
  [ -z "$TYPIST" ] || kill "$TYPIST" 2>/dev/null || :
  [ "$ENC" != tpm2+tang ] || tang_down >/dev/null 2>&1 || :
}
trap cleanup EXIT
if [ -n "$RTAG" ]; then
  # the published release, checked here first so that a draft or a bad tag fails in seconds, not after the install
  U=https://github.com/${AGENTBOX_REPO:-dbabi/agentbox}/releases/download/$RTAG
  mkdir -p "$REL"
  get() { curl -fsSL --proto =https --proto-redir =https --retry 3 -o "$REL/$1" "$U/$1" || die "could not fetch $U/$1"; }
  get BUILDINFO; get SHA256SUMS
  V=$(sed -n 's/^version //p' "$REL/BUILDINFO") RC=$(sed -n 's/^commit //p' "$REL/BUILDINFO")
  [ "v$V" = "$RTAG" ] && [ -n "$RC" ] && [ "$RC" = "$(git rev-parse -q --verify "$RTAG^{commit}")" ] || die "BUILDINFO names $V at $RC, not $RTAG at the tag's commit"
  SHA=$(awk -v f="agentbox-$V.tgz" '$2 == f {print $1}' "$REL/SHA256SUMS")
  get "agentbox-$V.tgz"; get "agentbox-$V.tgz.minisig"
  [ "$(sha "$REL/agentbox-$V.tgz")" = "$SHA" ] || die "agentbox-$V.tgz does not match $RTAG's SHA256SUMS"
  minisign -Vqm "$REL/agentbox-$V.tgz" -p keys/release-minisign.pub || die "$RTAG is not signed with keys/release-minisign.pub"
  minisign -G -W -p "$REL/other.pub" -s "$REL/other.key" >/dev/null
  URL=$U/agentbox-$V.tgz KEY=$(sed -n 2p keys/release-minisign.pub) NOPIN=$(printf '%064d' 0)
else
go build -o bin/release-serve ./hack/release-serve
# Test releases: V under test; V0, older and validly signed (a rollback that only the sha256 pin refuses); a tampered
# V whose install.sh would leave a marker; and V signed by another key.
mkdir -p "$REL/www/r" "$REL/x"
make -s release VERSION=$V0 MINISIGN_KEY="$VM/keys/minisign.key" DIST="$REL" >/dev/null
SHA=$(make -s release VERSION=$V MINISIGN_KEY="$VM/keys/minisign.key" DIST="$REL" | sed -n 's/.*--release-sha256 //p')
[ -n "$SHA" ] || die "make release printed no --release-sha256"
minisign -Vqm "$REL/agentbox-$V0.tgz" -p "$VM/keys/minisign.pub" || die "V0 must verify, so that only the pin refuses it"
tar -xzf "$REL/agentbox-$V.tgz" -C "$REL/x"
{ head -n 1 "$REL/x/install.sh"; echo 'touch /run/agentbox-tampered-ran'; tail -n +2 "$REL/x/install.sh"; } > "$REL/i"
mv "$REL/i" "$REL/x/install.sh" && chmod 0755 "$REL/x/install.sh"
tar -czf "$REL/tampered.tgz" -C "$REL/x" .
minisign -G -W -p "$REL/other.pub" -s "$REL/other.key" >/dev/null
minisign -S -s "$REL/other.key" -m "$REL/agentbox-$V.tgz" -x "$REL/other.minisig" -t "agentbox $V" >/dev/null
cp "$REL/agentbox-$V0.tgz" "$REL/agentbox-$V.tgz" "$REL/www/r/" # fetched by the check that installs one after the other
# serve <tgz> <minisig>: what the VM gets at the seed's release URL
serve() { cp "$1" "$REL/www/.t" && cp "$2" "$REL/www/.m" && mv "$REL/www/.t" "$REL/www/agentbox-$V.tgz" && mv "$REL/www/.m" "$REL/www/agentbox-$V.tgz.minisig"; }
serve "$REL/tampered.tgz" "$REL/agentbox-$V.tgz.minisig" # firstboot's first attempt at boot gets the tampered tarball
bin/release-serve -dir "$REL/www" -port "$RPORT" 2>"$REL/serve.log" &
SRV=$!
i=0; until curl -sf -o /dev/null "http://127.0.0.1:$RPORT/agentbox-$V.tgz.minisig"; do i=$((i+1)); [ $i -lt 20 ] || die "release-serve not answering on 127.0.0.1:$RPORT; see $REL/serve.log"; sleep 0.5; done
# the loopback probe: one log line per TCP connection or UDP datagram on 127.0.0.1 or ::1 port LPORT
probes() { echo $(($(wc -l < "$REL/probe.log"))); }
: > "$REL/probe.log"
python3 -c 'import select, socket as S, sys
p, log = int(sys.argv[1]), open(sys.argv[2], "a", buffering=1)
ss = []
for f, a in ((S.AF_INET, "127.0.0.1"), (S.AF_INET6, "::1")):
  for t in (S.SOCK_STREAM, S.SOCK_DGRAM):
    s = S.socket(f, t); s.setsockopt(S.SOL_SOCKET, S.SO_REUSEADDR, 1); s.bind((a, p)); t == S.SOCK_STREAM and s.listen(); ss.append(s)
while True:
  for s in select.select(ss, [], [])[0]:
    if s.type == S.SOCK_STREAM: c, a = s.accept(); c.close()
    else: a = s.recvfrom(512)[1]
    log.write("%s %s\n" % (s.type, a[0]))' "$LPORT" "$REL/probe.log" 2>"$REL/probe.err" &
LSN=$!
i=0; until [ "$(probes)" -ge 2 ]; do
  curl -s -m 1 -o /dev/null "http://127.0.0.1:$LPORT/" "http://[::1]:$LPORT/" || :
  i=$((i+1)); [ $i -lt 20 ] || die "loopback probe not answering on 127.0.0.1 and ::1 port $LPORT; see $REL/probe.err"; sleep 0.5; done
fi

SEED="$VM/gate-seed-$TAG"
[ -d "$SEED" ] && rm -r "$SEED"
set -- --ssh-key "$(cat "$VM/id_vm.pub")" --password-hash "$PW" --out "$SEED"
if [ "$MODE" = ask ]; then set -- "$@" --encryption auto --recovery-pub "$VM/keys/recovery.pub"
else set -- "$@" --disk-serial "$SER" --boot "$BOOT" --encryption "$ENC"; fi
if [ -n "$RTAG" ]; then set -- "$@" --minisign-pubkey "$KEY" --release-url "$URL" --release-sha256 "$NOPIN"
else set -- "$@" --minisign-pubkey "$(sed -n 2p "$VM/keys/minisign.pub")" --dev --release-url "http://10.0.2.2:$RPORT/agentbox-$V.tgz" --release-sha256 "$SHA"; fi
[ "$ENC" = none ] || set -- "$@" --recovery-pub "$VM/keys/recovery.pub"
for p in ${SEED_SSH_FROM:-}; do set -- "$@" --ssh-from "$p"; done
[ -z "${SEED_SSH_KEY:-}" ] || set -- "$@" --ssh-key "$SEED_SSH_KEY"
if [ "$ENC" = tpm2+tang ]; then
  : > "$VM/gate-$TAG-tang.log"
  hack/vm.sh tang up
  THP=$(hack/vm.sh tang thp)
  [ -n "$THP" ] || die "could not read the Tang signing-key thumbprint"
  set -- "$@" --tang-url "$TANG_URL" --tang-thp "$THP"
fi
./bin/agentbox seed "$@" >/dev/null 2>&1 || ./bin/agentbox seed "$@"
if [ -n "${SEED_EDIT:-}" ]; then
  UD=$(cat "$SEED/user-data"); printf '%s\n' "$UD" | sed "$SEED_EDIT" > "$SEED/user-data"
  [ "$(cat "$SEED/user-data")" != "$UD" ] || die "SEED_EDIT changed nothing in $SEED/user-data"
fi

hack/vm.sh reset >/dev/null
if [ "$MODE" = dup-serial ]; then
  # early-commands[0], the disk guard, must stop subiquity before storage runs: nothing may land on either disk
  ! INSTALL_TIMEOUT=900 DISK2=QM00001 hack/vm.sh install "$SEED" || die "the install with two same-serial disks went through"
  vm_off # QEMU must let go of the images before qemu-img reads them
  { n=0
    if grep -aqF "agentbox: --disk-serial $SER matched 2 disks, need exactly 1" "$VM/install.log"; then echo "PASS the disk guard refused two disks with ID_SERIAL=$SER"; else echo "FAIL no disk-guard refusal in install.log"; n=1; fi
    unwritten disk disk2
    echo "fails=$n"; } | tee "$OUT"
  verdict 1; exit 0
fi
if [ "$MODE" = ask ]; then
  # qmp: QEMU does the commands on stdin, one a line. writes: how often the guest has written to each disk, "d0=0 d1=0"
  qmp() { { echo '{"execute":"qmp_capabilities"}'; cat; } | nc -w 2 -U "$VM/qmp.sock"; }
  writes() { echo '{"execute":"query-blockstats"}' | qmp | python3 -c 'import json, sys
for l in sys.stdin:
  r = json.loads(l).get("return")
  if isinstance(r, list): print(*sorted("%s=%d" % (d["device"], d["stats"]["wr_operations"] + d["stats"]["unmap_operations"]) for d in r if d["device"] in ("d0", "d1")))'; }
  shot() { echo '{"execute":"screendump","arguments":{"filename":"'"$VM/gate-$TAG-$1.png"'","format":"png"}}' | qmp >/dev/null; }
  # types: what a person types at the question, one key a word, and Enter. asked N: the question is there for the Nth time;
  # on the VM's screen nothing but a picture of it says so
  if [ "$BOOT" = bios ]; then
    types() { for k in $1 ret; do echo '{"execute":"send-key","arguments":{"keys":[{"type":"qcode","data":"'"$k"'"}]}}'; done | qmp >/dev/null; }
    asked() { seen '^agentbox: asking on /dev/tty1 which disk to erase' 1 $((360 * SLOW)) && sleep 10 && shot "$1"; }
  else
    types() { console "$(echo "$1" | tr -d ' ')"; }
    asked() { seen '^> ' "$1" $((360 * SLOW)); }
  fi
  # the person at the PC, in the background of the install: once for each one, because vm.sh starts a second one after a
  # failed download. After a FAIL there is no install to wait for
  typist() {
    LOG="$VM/install.log" OUT="$VM/ask-typed.txt"
    while :; do
      : > "$OUT"
      asked 1 || :
      result "the installer came from a USB stick" 'grep -aq "usb-storage .*: USB Mass Storage device detected" "$LOG"'
      result "it asks which disk to erase, and has written to none" '[ "$(writes)" = "d0=0 d1=0" ]'
      [ "$BOOT" = bios ] || result "it lists the two disks, each once" '[ "$(grep -a " GB  .*  serial number " "$LOG" | tr -d "\r" | sed "s/.* //" | sort | paste -sd, -)" = QM00001,QM00002 ]'
      types "9 9 9 9"
      asked 2 || :
      result "the end of no disk's serial number: it asks again, and has still written to none" '[ "$(writes)" = "d0=0 d1=0" ] && ! grep -aq "^agentbox: installing on " "$LOG"'
      types "0 0 0 ${SN#QM0000}"
      result "the end of $SN: it installs on that disk, with --boot=$BOOT --encryption=$ENC" 'seen "^agentbox: installing on .*, serial number $SN, and erasing it (--boot=$BOOT --encryption=$ENC)" 1 60'
      ! grep -q '^FAIL' "$OUT" || { kill "$(cat "$VM/qemu.pid")"; return; }
      while grep -aq '^agentbox: installing on ' "$LOG"; do sleep 5; done
    done
  }
  export DISK2=QM00002 VM_BOOT="$BOOT" VM_USB=1
  [ "$BOOT" = uefi ] || export VM_TPM=0 VM_SCREEN=1
  : > "$VM/install.log"
  typist &
  TYPIST=$!
fi
hack/vm.sh install "$SEED"
: > "$OUT"
[ ! -f "$VM/gate-first-install.log" ] || # vm.sh installs once more after a failed package download
  echo "NOTE a package download stopped the first install; the results below are the second's (first console: $VM/gate-first-install.log)" | tee "$OUT"
hack/vm.sh boot &
QEMU=$!
# booted <boot_id>: wait until SSH answers from any other boot, then print its boot_id
booted() {
  end=$(( $(date +%s) + 720 * SLOW ))
  until b=$(hack/vm.sh ssh cat /proc/sys/kernel/random/boot_id 2>/dev/null) && [ "$b" != "$1" ]; do
    [ "$(date +%s)" -lt "$end" ] || die "no SSH after boot (LUKS or boot failure); see $VM/boot-*.log"; sleep 5; done
  echo "$b"
}
reboot_vm() { echo 'systemctl reboot' | vmroot >/dev/null 2>&1 || :; BID=$(booted "$BID"); }
BID=$(booted none)

# Every check prints PASS/FAIL; the script exits 1 if any fails.
{ cat <<EOF; } | vmroot | tee -a "$OUT"
fails=0
# subshell: a check that calls exit must not end the run
check() { if (eval "\$2") >/dev/null 2>&1; then echo "PASS \$1"; else echo "FAIL \$1"; fails=\$((fails+1)); fi; }
check "root is @gen-1"                   '[ "\$(findmnt -n -o FSROOT /)" = /@gen-1 ]'
check "booted via 09_agentbox"           'grep -q "BOOT_IMAGE=/agentbox/gens/gen-1/vmlinuz-" /proc/cmdline'
check "rootflags pick @gen-1"            'grep -q "rootflags=subvol=@gen-1" /proc/cmdline'
check "/boot is gen-1's boot dir"        '[ "\$(findmnt -n -o FSROOT /boot)" = /agentbox/gens/gen-1 ]'
check "/boot/grub is shared /grub"       '[ "\$(findmnt -n -o FSROOT /boot/grub)" = /grub ]'
check "agent data has its own subvol"    '[ "\$(findmnt -n -o FSROOT /var/lib/agentbox/data)" = /@var_lib_agentbox_data ]'
check "saved_entry is gen-1"             'grub-editenv /boot/grub/grubenv list | grep -q "^saved_entry=agentbox-gen-1-"'
check "committed names the booted gen-1" '[ "\$(cat /bootpart/agentbox/committed)" = "agentbox-gen-1-\$(uname -r)" ]'
check "grub.cfg boots committed on an empty or unknown saved_entry" 'grep -qxF "set agentbox_known=" /boot/grub/grub.cfg && grep -qF "agentbox_known}\" ]; then set default=\"agentbox-gen-1-\$(uname -r)\"; fi; fi" /boot/grub/grub.cfg'
check "boot deadline armed"              'systemctl is-active agentbox-boot-deadline.service'
# subiquity writes usr/ and var/ into the top level after late-commands; agentbox-firstboot removes them, so allow it 180 s * SLOW
check "top level holds only @* (firstboot cleanup)" 'mkdir -p /run/chk && mount -o subvolid=5 "\$(findmnt -n -v -o SOURCE /)" /run/chk || exit 1; i=0; while ls -A /run/chk | grep -qv "^@"; do i=\$((i+1)); [ \$i -lt $((36 * SLOW)) ] || { umount /run/chk; exit 1; }; sleep 5; done; umount /run/chk'
check "no nested subvolumes"             '[ -z "\$(btrfs subvolume list / | awk "{print \\\$NF}" | grep /)" ]'
check "initramfs bakes no root flags"    '! journalctl -b -o cat | grep -q "rootflags=[^ ]*subvolid=5"'
check "zram swap"                        'swapon --show=NAME --noheadings | grep -q zram0'
check "apt timers masked"                '[ "\$(systemctl is-enabled apt-daily.timer apt-daily-upgrade.timer | sort -u)" = masked ]'
check "nftables, snapd, lxd-installer, secureboot-db masked" '[ "\$(systemctl is-enabled nftables.service snapd.socket snapd.service snapd.seeded.service snapd.snap-repair.timer lxd-installer.socket secureboot-db.service | sort -u)" = masked ]'
# is-enabled says masked for any masked name, unit file or not: the vendor files pin the names, so a rename fails here
check "debug-shell masked (a root shell on tty9 with no login)" '[ -f /usr/lib/systemd/system/debug-shell.service ] && [ "\$(systemctl is-enabled debug-shell.service)" = masked ]'
check "grub2-common, grub-initrd-fallback masked (no in-place grubenv rewrites)" '[ -f /usr/lib/systemd/system/grub2-common.service ] && [ -f /usr/lib/systemd/system/grub-initrd-fallback.service ] && [ "\$(systemctl is-enabled grub2-common.service grub-initrd-fallback.service | sort -u)" = masked ]'
check "fwupd only refreshes metadata"    '[ "\$(systemctl is-enabled fwupd-refresh.timer)" = enabled ] && systemctl cat fwupd-refresh.service | grep -qx "ExecStart=/usr/bin/fwupdmgr refresh"'
check "kdump-tools purged, no grub.d snippet" '! dpkg -s kdump-tools && [ ! -e /etc/default/grub.d/kdump-tools.cfg ]'
check "no crashkernel= on the cmdline"   '! grep -q crashkernel= /proc/cmdline'
check "emergency reboots"                'grep -q FailureAction=reboot-force /etc/systemd/system/emergency.service.d/90-agentbox.conf'
check "watchdog: PID 1 drives $WD, 60 s" '[ "\$(cat /sys/class/watchdog/watchdog0/identity /sys/class/watchdog/watchdog0/state /sys/class/watchdog/watchdog0/timeout | paste -sd,)" = "$WDID,active,60" ]'
check "dracut: hostonly, forced modules, driver chain [$DRV ], watchdog driver" 'f=/etc/dracut.conf.d/90-agentbox.conf; grep -qx "hostonly=\"yes\"" \$f && grep -qx "hostonly_cmdline=\"no\"" \$f && grep -q "^add_dracutmodules+=\" btrfs " \$f && grep -qx "add_drivers+=\"$DRV \"" \$f && grep -qx "force_drivers+=\" $WD \"" \$f'
check "every kernel's initrd has btrfs$DRV $WD" 'for k in \$(ls /boot | sed -n "s/^vmlinuz-//p"); do l=\$(lsinitrd /boot/initrd.img-\$k) || exit 1; for m in btrfs $DRV $WD; do echo "\$l" | grep -q "/\$m\.ko" || exit 1; done; done'
check "installer logs persist in @var_log" '[ "\$(findmnt -n -o FSROOT -T /var/log/installer)" = /@var_log ] && [ -s /var/log/installer/installer-journal.txt ] && [ -s /var/log/installer/subiquity-server-debug.log ] && [ -s /var/log/installer/cloud-init.log ]'
# grep exits 2 on a missing path or a read error even after a match: PASS only on 1 (read everything, matched nothing)
check "no password hash under /var/log (installer, subiquity, cloud-init, journal)" 'grep -rqF -e gatesalt -e "\\\$2b\\\$12\\\$" /var/log; [ \$? = 1 ] && { grep -rqF -e "\\\$6\\\$" -e "\\\$y\\\$" /var/log/installer /var/log/cloud-init.log /var/log/cloud-init-output.log; [ \$? = 1 ]; }'
check "seed copy scrubbed"               '[ ! -e /var/log/installer/autoinstall-user-data ]'
check "disk guard saw exactly one $SER"  '[ "\$(grep -c "agentbox: disk [^ ]* ID_SERIAL=$SER\\\$" /var/log/installer/installer-journal.txt)" = 1 ]'
check "umount -R left the live installer's /dev/pts and /sys/fs/cgroup" 'grep -q "+ mountpoint -q /sys/fs/cgroup" /var/log/installer/installer-journal.txt'
check "firstboot script installed from stdin, 0755" '[ "\$(stat -c %a /usr/local/sbin/agentbox-firstboot)" = 755 ] && grep -q "touch /var/lib/agentbox/.firstboot-done" /usr/local/sbin/agentbox-firstboot'
screen() { script -qec "agetty --show-issue" /dev/null </dev/null | tr -d "\r"; } # what stands above the login prompt
check "#997 the PC's screen says that agentbox is still setting itself up" 'screen | grep -qxF "agentbox is setting itself up. This text changes when it is ready."'
bad=\$(systemctl --failed --no-legend --plain | awk '{print \$1}' | paste -sd' ' -) # the FAIL line names them (#919)
check "no failed units\${bad:+: \$bad}"  '[ -z "\$bad" ]'
check "dracut builds the initramfs"      'dpkg -s dracut | grep -q "Status: install ok installed"'
if [ "$BOOT" = bios ]; then
  check "booted by BIOS (no EFI)"        '[ ! -d /sys/firmware/efi ]'
elif [ "$SB" = 1 ]; then
  check "Secure Boot on (mokutil)"       'mokutil --sb-state | grep -q "SecureBoot enabled"'
else
  check "Secure Boot off (mokutil)"      'mokutil --sb-state | grep -q "SecureBoot disabled"'
fi
# #742: a boot-chain step finds the boot disk by this record, and a box whose ESP doesn't mount boots all the same
if [ "$BOOT" = bios ]; then
  check "control/boot-disk names the install disk, by its by-id link and its serial" 'read -r l s < /var/lib/agentbox/control/boot-disk; d=\$(readlink -f "\$l"); [ "\${l#/dev/disk/by-id/}" != "\$l" ] && [ "\$d" = "/dev/\$(lsblk -dno PKNAME "\$(findmnt -n -o SOURCE /bootpart)")" ] && [ -n "\$s" ] && [ "\$s" = "\$(lsblk -dno SERIAL "\$d")" ]'
else
  check "the ESP: mounted with nofail, and checked first" 'findmnt -n -o FSTYPE /boot/efi | grep -qx vfat && awk "\\\$1 !~ /^#/ && \\\$2 == \"/boot/efi\" {n++; ok = \\\$4 ~ /(^|,)nofail(,|\\\$)/ && \\\$6 > 0} END {exit !(n == 1 && ok)}" /etc/fstab && journalctl -b -o cat | grep -q "^fsck.fat "'
fi
# under Secure Boot shim refuses an unsigned kernel, so its menu entries can't boot (ARCHITECTURE §3.3 post-commit step 1)
[ "$BOOT" = bios ] || check "shim accepts every kernel (is-not-revoked)" 'for k in /bootpart/agentbox/gens/*/vmlinuz-*; do /usr/lib/shim/is-not-revoked "\$k" || exit 1; done'
if [ "$ENC" != none ]; then
  check "root on LUKS (croot)"           'findmnt -n -o SOURCE / | grep -q "^/dev/mapper/croot"'
  check "LUKS has a clevis token"        'cryptsetup luksDump "\$(cryptsetup status croot | awk "/device:/{print \\\$2}")" | grep -q ": clevis"'
  check "unlocked by clevis"             'journalctl -b -o cat | grep -q "Finished systemd-cryptsetup@croot.service" && journalctl -b -t clevis-luks-askpass -o cat | grep -q "^Unlocked "'
  check "recovery.bin present"           '[ -s /bootpart/agentbox/recovery.bin ]'
  check "09_agentbox sets rd.luks.uuid"  'u=\$(grep -o "rd.luks.uuid=[^ ]*" /proc/cmdline) && grep -q "^croot UUID=\${u#rd.luks.uuid=} " /etc/crypttab'
  check "crypttab: croot names no keyfile" 'grep -qE "^croot [^ ]+ none " /etc/crypttab'
  check "late-commands shredded the installer keyfile" 'grep -qF "+ shred -u /run/agentbox-luks.key" /var/log/installer/installer-journal.txt'
fi
if [ "$ENC" = tpm2+tang ]; then
  # sss with t=2 needs both pins, so "unlocked by clevis" above also proves the initramfs reached Tang. Every instance's
  # Tang serves the same keys, so the URL proves it was this instance's Tang.
  check "clevis binding is sss tpm2+tang at $TANG_URL" 'd=\$(cryptsetup status croot | awk "/device:/{print \\\$2}"); l=\$(clevis luks list -d "\$d"); echo "\$l" | grep -q sss && echo "\$l" | grep -q tpm2 && echo "\$l" | grep -qF "$TANG_URL\""'
  check "initramfs brings up network"     'grep -q "rd.neednet=1" /proc/cmdline'
fi
echo "fails=\$fails"
EOF

# useradd -U fails on any user or group name the box has, after the disk is wiped: the seed must refuse every one of
# them (ARCHITECTURE §3.1), including what an ISO bump or a seed package adds. "$@" still holds the gate seed's flags.
names=$(hack/vm.sh ssh 'cut -d: -f1 /etc/passwd /etc/group' | sort -u | grep -vx boxadmin) || :
took=
for u in $names; do ./bin/agentbox seed "$@" --admin "$u" --out "$VM/taken-seed" 2>&1 | grep -qF "admin user \"$u\"" || took="$took $u"; done
rm -rf "$VM/taken-seed"
if [ -n "$names" ] && [ -z "$took" ]; then echo "PASS the seed refuses --admin for every other user and group on the box"
else echo "FAIL the seed takes --admin${took:- (read no users from the box)}"; fi | tee -a "$OUT"

if [ "$ENC" != none ]; then # the offline recovery path: recovery.bin -> key -> opens LUKS
  W=$(mktemp -d "$VM/recov.XXXX")
  hack/vm.sh ssh cat /bootpart/agentbox/recovery.bin > "$W/recovery.bin"
  # the documented path, --out -: into a pipe or a file it writes the bare digits (cryptsetup --key-file - keeps a newline)
  (umask 077 && echo "$RPASS" | ./bin/agentbox recovery decrypt --key "$VM/keys/recovery.key" --in "$W/recovery.bin" --out - >"$W/luks.key")
  # tr -dc 0-9 | head -c 48 ran under the live installer's uutils: the key must be exactly 48 digits, typeable at the prompt
  if grep -qxE '[0-9]{48}' "$W/luks.key" && [ "$(wc -c <"$W/luks.key")" -eq 48 ]; then echo "PASS the LUKS key is 48 digits, with no newline"; else echo "FAIL the LUKS key is not 48 digits alone"; fi | tee -a "$OUT"
  # PASS/FAIL from the exit status, printed here: a failed ssh or sudo can't drop the line, and the key file goes either way
  if { echo x; cat "$W/luks.key"; } | hack/vm.sh ssh 'sudo -S -p "" sh -c "umask 077; head -c 48 > /run/rk.key; d=\$(cryptsetup status croot | awk \"/device:/{print \\\$2}\"); cryptsetup open --test-passphrase --key-file /run/rk.key \$d; r=\$?; shred -u /run/rk.key; exit \$r"'; then echo "PASS recovery key opens LUKS"; else echo "FAIL recovery key opens LUKS"; fi | tee -a "$OUT"
  # the key goes on stdin, never on a command line: no file the installer or the box wrote may hold it (THREAT-MODEL 7)
  g=$({ echo x; cat "$W/luks.key"; } | hack/vm.sh ssh 'sudo -S -p "" sh -c "grep -rqaF -f - /var/log /etc /bootpart /boot; echo grep=\$?"' || :)
  if [ "$g" = grep=1 ]; then echo "PASS the LUKS key is in no file under /var/log, /etc, /bootpart or /boot"; else echo "FAIL the LUKS key is in a file under /var/log, /etc, /bootpart or /boot, or the search failed ($g)"; fi | tee -a "$OUT"
fi

: > "$VM/gate-$TAG.log"
# vm_check <name>: run stdin as root in the VM (sudo's password "x" is a test-seed value); PASS if it exits 0
vm_check() {
  if vmroot >>"$VM/gate-$TAG.log" 2>&1; then r=PASS; else r=FAIL; fi
  echo "$r $1" | tee -a "$OUT"
}
# refused <what> <tgz> <minisig> <journal line> [<box shell>]: a firstboot attempt on that release logs the line, installs
# nothing and leaves nothing in /run (systemd removes the RuntimeDirectory before the restart job returns; the next try
# is 60 s off). RELEASE_TAG serves nothing: the box shell rewrites the firstboot env instead
refused() {
  [ -n "$RTAG" ] || serve "$2" "$3"
  vm_check "firstboot refuses $1" <<EOF
t=\$(date +%s)
${5:-}
if timeout $((300 * SLOW)) systemctl restart agentbox-firstboot.service; then exit 1; fi # returns when this attempt ends
journalctl -u agentbox-firstboot.service --since @\$t -o cat | grep -F "$4" &&
  [ ! -e /var/lib/agentbox/releases ] && [ ! -e /var/lib/agentbox/current ] && [ ! -e /etc/systemd/system/agentbox-reconcile.service ] && [ ! -e /run/agentbox-tampered-ran ] &&
  ! ls -d /run/agentbox-firstboot* 2>/dev/null
EOF
}
# fbenv <pin> <key>: the box shell that points firstboot at the published release with that pin and key
fbenv() { printf '%s\n' "printf '%s\\n' 'AGENTBOX_RELEASE_URL=$URL' 'AGENTBOX_RELEASE_SHA256=$1' 'AGENTBOX_MINISIGN_PUBKEY=$2' > /etc/agentbox-firstboot.env"; }
if [ -n "$RTAG" ]; then
  refused "$RTAG over HTTPS with the seed's wrong pin" - - "release sha256 $SHA does not match the seed's $NOPIN"
  refused "$RTAG over HTTPS with another key" - - "release signature does not verify" "$(fbenv "$SHA" "$(sed -n 2p "$REL/other.pub")")"
  # firstboot starts the units its own commit's release ships: only a checkout of the tag may install it. An untracked
  # file outside hack/ counts too: go build compiled it into the agentbox that rendered the seed
  if [ "$(git rev-parse HEAD)" != "$RC" ] || [ -n "$(git status --porcelain --untracked-files=normal -- . ':!hack')" ]; then
    vm_off; verdict 1 >/dev/null
    die "the refusals passed; installing $RTAG needs a checkout of it ($RC) with no changes outside hack/"
  fi
else
  refused "a tampered tarball" "$REL/tampered.tgz" "$REL/agentbox-$V.tgz.minisig" "release sha256 $(sha "$REL/tampered.tgz") does not match"
  refused "an older signed release (sha256 pin)" "$REL/agentbox-$V0.tgz" "$REL/agentbox-$V0.tgz.minisig" "release sha256 $(sha "$REL/agentbox-$V0.tgz") does not match"
  refused "a signature by another key" "$REL/agentbox-$V.tgz" "$REL/other.minisig" "release signature does not verify"
fi

# The good release, in a real boot: firstboot's nested `systemctl start agentbox-reconcile.service` runs inside the boot
# transaction, so a reconcile unit ordered after multi-user.target or firstboot would keep the boot from finishing.
echo 'systemctl stop agentbox-firstboot.service' | vmroot # no retry before the reboot
# #736: a gate's box is a test box. Only a gate install writes /etc/agentbox/test-box, and rootd, agentboxd, auditd, the
# proxy and keys refuse to start with a test hook set on a box without it, so a drop-in copied from a gate switches
# nothing off on a real box
# #757: a gate's box builds no task image by itself. The build fetches 1 GB and takes minutes of every CPU, which would
# change every other gate's box. Without an image no task's container and no attach session starts (#970): a gate that needs
# them sets OWN_IMAGE (below), and the others have rootd start tasks with no launch. rootd reads the hook at its first start,
# so both files are here before the release is. OWN_IMAGE and hack/taskimage-gate.sh remove the drop-in.
vmroot <<'EOF'
install -m 0644 /dev/null /etc/agentbox/test-box
d=/etc/systemd/system/agentbox-rootd.service.d
mkdir -p $d && printf '%s\n' '# hack/gate.sh (#757): a test box builds no task image unless its gate does' '[Service]' 'Environment=AGENTBOX_TEST_NO_IMAGE_BUILD=1' > $d/50-gate.conf
EOF
if [ -n "$RTAG" ]; then fbenv "$SHA" "$KEY" | vmroot; else serve "$REL/agentbox-$V.tgz" "$REL/agentbox-$V.tgz.minisig"; fi
reboot_vm
{ cat <<EOF; } | vmroot | tee -a "$OUT"
fails=0
check() { if (eval "\$2") >/dev/null 2>&1; then echo "PASS \$1"; else echo "FAIL \$1"; fails=\$((fails+1)); fi; }
check "boot finishes: firstboot's nested reconcile start returned" '[ "\$(timeout $((600 * SLOW)) systemctl is-system-running --wait)" = running ] && [ "\$(systemctl show -P SubState agentbox-firstboot.service)" != start ]'
check "firstboot installed release $V"   '[ "\$(readlink /var/lib/agentbox/current)" = releases/$V ]'
check "a non-root uid runs current/bin/agentbox" '[ "\$(runuser -u nobody -- /var/lib/agentbox/current/bin/agentbox version)" = $V ]'
check "#949 a login of that uid finds agentbox on its PATH, the same version" '[ "\$(runuser -l -s /bin/sh -c "agentbox version" nobody)" = $V ]'
check "reconcile ran, enabled for multi-user.target" '[ "\$(systemctl is-active agentbox-reconcile.service)" = active ] && [ "\$(systemctl is-enabled agentbox-reconcile.service)" = enabled ]'
# systemd-analyze verify passes even with either ordering (both tried by hand on 26.04.1), so check After= itself
check "reconcile not ordered after multi-user.target or firstboot" '! systemctl show -P After agentbox-reconcile.service | grep -Eq "multi-user.target|agentbox-firstboot"'
check "systemd-analyze verify: reconcile and firstboot units" 'systemd-analyze verify agentbox-reconcile.service agentbox-firstboot.service'
check "firstboot done, no retry loop"    '[ -e /var/lib/agentbox/.firstboot-done ] && [ "\$(systemctl show -P Result agentbox-firstboot.service)" = success ] && [ "\$(systemctl show -P SubState agentbox-firstboot.service)" = dead ]'
# #218: install.sh enables the units after this boot's transaction was built, so firstboot starts them itself
# #287: a unit whose ConditionPathExists= path is missing counts as started, as skipped: the local LLM's sockets and
# decide's instance, until agentbox-model-fetch puts the model in place
check "firstboot started what it enabled: every release unit with [Install], and ntfy, active or skipped for its missing path; the input chain loaded; no ordering cycle" 'for u in \$(grep -l "^\[Install\]" /var/lib/agentbox/current/systemd/* | sed "s|.*/||") ntfy.service; do systemctl is-active -q \$u && continue; c=\$(sed -n "s/^ConditionPathExists=//p" /var/lib/agentbox/current/systemd/\$u 2>/dev/null); case \$c in ""|"!"*) ;; *) [ -e "\$c" ] || continue ;; esac; echo "\$u not active"; exit 1; done && nft list chain inet agentbox input | grep -q "policy drop;" && ! journalctl -b -o cat | grep -qi "ordering cycle"'
# #218: they need nothing reconcile writes, so a failing reconcile, which ends firstboot until its next retry, leaves them up
check "firstboot started the firewall and the health timer before reconcile" 'f=\$(systemctl show -P ActiveEnterTimestampMonotonic agentbox-firewall.service) h=\$(systemctl show -P ActiveEnterTimestampMonotonic agentbox-health.timer) r=\$(systemctl show -P InactiveExitTimestampMonotonic agentbox-reconcile.service); [ "\$f" -gt 0 ] && [ "\$h" -gt 0 ] && [ "\$f" -lt "\$r" ] && [ "\$h" -lt "\$r" ]'
check "firstboot leaves no /run copies"  '! ls -d /run/agentbox-firstboot*'
[ "$ENC" = none ] || check "#967 memory/, the agents' facts, lies on the encrypted disk, and /bootpart doesn't" 'on() { lsblk -dno TYPE "\$(findmnt -nvo SOURCE -T "\$1")"; }; [ "\$(on /var/lib/agentbox/memory)" = crypt ] && [ "\$(on /bootpart)" = part ]'
bad=\$(systemctl --failed --no-legend --plain | awk '{print \$1}' | paste -sd' ' -) # the FAIL line names them (#919)
check "no failed units\${bad:+: \$bad}"  '[ -z "\$bad" ]'
# the boot has finished (first check), so any unit that rewrites grubenv in place has run; GRUB's own save_env moves no mtime
check "nothing rewrote grubenv during this boot" '[ "\$(stat -c %Y /boot/grub/grubenv)" -lt "\$(awk "/^btime/{print \\\$2}" /proc/stat)" ]'
echo "fails=\$fails"
EOF
# #997: a person reads the box's address from the PC's screen, so it has to stand below all lines that systemd and cloud-init write
# there. /dev/vcs1 is the screen's text with no line ends, and the second byte of /dev/vcsa1 is the length of a line
login_text() {
vm_check "$1: the PC's screen ends with how to log in: the box's address, its SSH key and the login prompt" <<'EOF'
# a character of the screen is one byte of /dev/vcs1, and one that isn't ASCII, such as the dots of a name that systemd
# has cut short, can be any byte
s() { tr -c ' -~' '?' < /dev/vcs1 | fold -w $(od -An -tu1 -j1 -N1 /dev/vcsa1) | sed 's/ *$//' | grep . | tail -n 3; }
w="agentbox is ready. On your own computer, run:  ssh boxadmin@$(ip -o route get 10.0.2.2 | sed 's/.* src //; s/ .*//')
This PC's SSH key: $(ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub | cut -d ' ' -f 2)
$(hostname) login:"
for i in $(seq 100); do [ "$(s)" = "$w" ] && break; sleep 0.2; done
s; [ "$(s)" = "$w" ] &&
  [ "$(systemctl show -P ExecMainExitTimestampMonotonic agentbox-screen.service)" -gt "$(systemctl show -P FinishTimestampMonotonic)" ]
EOF
}
login_text "firstboot"
[ "$MODE/$BOOT" != ask/bios ] || shot 3 # the PC's screen, now with the login prompt
# #287: a gate's box fetches no model by itself. The pinned model is 675 MB, and once it is in place decide's instance
# holds about 0.8 GB from boot, which would change every other gate's box. The fetch's timer first fires 15 min after
# boot, well after this drop-in; the model gates (hack/llm-gate.sh, hack/keys-gate.sh) remove it, or install the model
# themselves through the fetch unit's root step.
vmroot <<'EOF'
d=/etc/systemd/system/agentbox-model-fetch.service.d
mkdir -p $d && printf '%s\n' '# hack/gate.sh (#287): a test box fetches no model unless its gate does' '[Unit]' 'ConditionPathExists=/etc/agentbox/gate-model-fetch' > $d/50-gate.conf
systemctl daemon-reload
EOF
# #865: a gate's box forwards no alert to ntfy.sh, which takes 250 messages a day from one address: a day of gates used
# them up, and then hack/quota-ntfy-gate.sh, which checks that a publish arrives there, failed. That gate puts the
# upstream back for its own checks. ntfy.sh is not pointed at 192.0.2.1 in /etc/hosts instead: nft counts ntfy's dropped
# packets in the same rule as the brokers', which their gates want at 0. The reboot below restarts ntfy with this.
vmroot <<'EOF'
d=/etc/systemd/system/ntfy.service.d
mkdir -p $d && printf '%s\n' '# hack/gate.sh (#865): a test box forwards no alert to ntfy.sh unless its gate does' '[Service]' 'Environment=NTFY_UPSTREAM_BASE_URL=' > $d/50-gate.conf
systemctl daemon-reload
EOF
# #967: Ubuntu's fwupd-refresh asks the internet for firmware news twice a day, and also at a boot after a time that it
# missed. Now and then that fails, and one failed unit fails every later check that wants none. The check above holds
# that its timer is on, so a gate's box can do without it from here on. It stops before the mask: a masked timer that is
# still active has no unit to start any more, and fails for that.
vm_check "fwupd refreshes nothing from here on: its timer is stopped and masked" <<'EOF'
systemctl stop fwupd-refresh.timer fwupd-refresh.service && systemctl mask --quiet fwupd-refresh.timer || exit 1
systemctl reset-failed fwupd-refresh.service 2>/dev/null || :
[ "$(systemctl is-enabled fwupd-refresh.timer)" = masked ] && ! systemctl is-active -q fwupd-refresh.timer && ! systemctl is-failed -q fwupd-refresh.timer fwupd-refresh.service
EOF
# #219: a seed with no --ssh-from writes no ssh-from file, and the box takes SSH from the private LAN ranges and
# link-local only. 100.64.0.0/10 is not among them: ISPs also use it for carrier-grade NAT, and the tailnet's traffic
# arrives on tailscale0. tr joins the lines that nft may wrap a set's elements onto
if [ -z "${SEED_SSH_FROM:-}" ]; then
vm_check "no --ssh-from: no ssh-from file; ssh_from4/6 hold the private LAN ranges and link-local, not 100.64.0.0/10" <<'EOF'
e() { nft list set inet agentbox "$1" | tr -s ' \t\n' ' ' | grep -o 'elements = {[^}]*}'; }
[ ! -e /etc/agentbox/ssh-from ] && [ "$(e ssh_from4)" = "elements = { 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16 }" ] &&
  [ "$(e ssh_from6)" = "elements = { fc00::/7, fe80::/10 }" ]
EOF
fi
# #878: install.sh sets both in firstboot's boot, before the next check runs it again, and systemd-tmpfiles the disk's limits
# at each later one. journald says its cap when it starts
limits() {
vm_check "$1: the system log takes at most 2 GiB" <<'EOF'
journalctl --sync; journalctl -b -o cat -t systemd-journald | grep '^System Journal' | tail -n 1 | tee /run/logcap && grep -q 'max 2G,' /run/logcap
EOF
vm_check "$1: at most 32 MiB of unwritten data waits for the disk, in requests of at most 128 KiB, and the kernel looks at it every 0.5 s" <<'EOF'
set -- /proc/sys/vm/dirty_bytes /proc/sys/vm/dirty_background_bytes /proc/sys/vm/dirty_writeback_centisecs "/sys/block/$(lsblk -snlo NAME,TYPE "$(findmnt -n -v -o SOURCE /)" | awk '$2 == "disk" {print $1}')/queue/max_sectors_kb"
grep . "$@"; [ "$(cat "$@" | tr '\n' ' ')" = "33554432 16777216 50 128 " ]
EOF
}
limits "firstboot's boot"
if [ -z "$RTAG" ]; then
vm_check "install.sh switches current by rename, and writes whose data the box has and which release its root is for; reruns cleanly, refuses changed content" <<EOF
systemctl stop agentbox-firstboot.service # its retries would run install.sh at the same time
A=/var/lib/agentbox x=\$(mktemp -d)
for v in $V0 $V; do mkdir "\$x/\$v" && curl -fsS "http://10.0.2.2:$RPORT/r/agentbox-\$v.tgz" | tar -xz -C "\$x/\$v" || exit 1; done
l() { [ "\$(readlink \$A/current)" = "releases/\$1" ] && [ "\$(cat \$A/os/data-release)" = "release=\$1" ] && [ "\$(cat /etc/agentbox-release)" = "\$1" ]; }
l $V && "\$x/$V0/install.sh" --from-firstboot && l $V0 && "\$x/$V/install.sh" --from-firstboot && l $V &&
  "\$x/$V/install.sh" --from-firstboot && l $V || exit 1
echo '# changed' >> "\$x/$V/systemd/agentbox-reconcile.service"
! "\$x/$V/install.sh" --from-firstboot && l $V && [ "\$(ls -A \$A/releases | tr '\n' ' ')" = "$V0 $V " ] && [ -z "\$(ls -A \$A | grep '^\.' | grep -v '^\.firstboot-done\$')" ]
EOF
# The guest tries the probe port, TCP and UDP, on the gateway, on 10.0.2.2 and on the other addresses QEMU's slirp maps
# to the host's loopback (255.255.255.255, fec0::2). Then, as a task that got root could, it writes raw frames to the
# probe port at the host's own loopback and unspecified addresses: libslirp 4.9.1 connects to those as given, so vmnet
# must drop them. A failed connect is expected; a line in probe.log is the failure. The guest must still reach
# release-serve, and libslirp must answer a raw SYN to that forward, so the check can't pass on a dead network or on
# frames that libslirp drops as malformed.
n=$(probes)
vm_check "the guest reaches release-serve at 10.0.2.2:$RPORT and no other host loopback port (TCP/UDP $LPORT)" <<EOF
curl -fsS -o /dev/null "http://10.0.2.2:$RPORT/agentbox-$V.tgz.minisig" || exit 1
# the box takes no SLAAC address, so without one fec0::2 would fail in the guest and prove nothing
d=\$(ip -o -4 route show default | awk '{print \$5}') && ip -6 addr add fec0::15/64 dev "\$d" nodad || exit 1
a=\$(ip -o -4 addr show dev "\$d" | awk '{print \$4; exit}')
python3 - <<'PY'
import socket as S
for f, a in ((S.AF_INET, "10.0.2.1"), (S.AF_INET, "10.0.2.2"), (S.AF_INET, "255.255.255.255"), (S.AF_INET6, "fec0::2")):
  for t in (S.SOCK_STREAM, S.SOCK_DGRAM):
    s = S.socket(f, t); s.settimeout(5)
    if f == S.AF_INET: s.setsockopt(S.SOL_SOCKET, S.SO_BROADCAST, 1)
    try:
      if t == S.SOCK_STREAM: s.connect((a, $LPORT)); s.sendall(b"x")
      else: s.sendto(b"x", (a, $LPORT))
    except OSError as e: print(a, t, e)
    s.close()
PY
python3 - "\$d" "\${a%/*}" <<'PY'
import socket as S, struct, sys, time
def ck(b):
  b += b"\0" * (len(b) % 2); s = sum(struct.unpack("!%dH" % (len(b) // 2), b))
  while s >> 16: s = (s & 0xffff) + (s >> 16)
  return ~s & 0xffff or 0xffff  # the same sum as 0; UDP over IPv4 reads 0 as no checksum
def frame(dst, p, sport, dport):  # a TCP SYN, or (p 17) a 1-byte UDP datagram, from this guest to dst:dport
  f = S.AF_INET6 if ":" in dst else S.AF_INET
  s, d = S.inet_pton(f, sys.argv[2] if f == S.AF_INET else "fec0::15"), S.inet_pton(f, dst)
  l4, c = (struct.pack("!HHIIBBHHH", sport, dport, 1, 0, 0x50, 2, 65535, 0, 0), 16) if p == 6 else (struct.pack("!HHHHB", sport, dport, 9, 0, 120), 6)
  l4 = l4[:c] + struct.pack("!H", ck(s + d + struct.pack("!BBH", 0, p, len(l4)) + l4)) + l4[c + 2:]
  if f == S.AF_INET6: return b"\x86\xdd" + struct.pack("!IHBB", 6 << 28, len(l4), p, 64) + s + d + l4
  h = struct.pack("!BBHIBBH", 0x45, 0, 20 + len(l4), 0, 64, p, 0) + s + d
  return b"\x08\x00" + h[:10] + struct.pack("!H", ck(h)) + h[12:] + l4
r = S.socket(S.AF_PACKET, S.SOCK_RAW, S.htons(3)); r.bind((sys.argv[1], 0)); me = r.getsockname()[4]
for a in ("127.0.0.1", "0.0.0.0", "::1", "::", "::ffff:127.0.0.1"):
  for p in (6, 17): r.send(b"\xff" * 6 + me + frame(a, p, 40001, $LPORT))  # libslirp takes any destination MAC
r.send(b"\xff" * 6 + me + frame("10.0.2.2", 6, 40002, $RPORT)); r.settimeout(1); end = time.time() + 10
while time.time() < end:
  try: b = r.recv(2048)
  except S.timeout: continue
  if b[12:14] == b"\x08\x00" and b[23] == 6 and b[26:30] == S.inet_aton("10.0.2.2") and b[34:38] == struct.pack("!HH", $RPORT, 40002) and b[47] & 0x12 == 0x12: sys.exit()
sys.exit("libslirp sent no SYN-ACK for a raw SYN to 10.0.2.2:$RPORT")
PY
r=\$?; sleep 2; ip -6 addr del fec0::15/64 dev "\$d"; exit \$r
EOF
# the probe must still be up, or the check proves nothing: one connection from the host makes exactly one line
m=$(probes); curl -s -m 2 -o /dev/null "http://127.0.0.1:$LPORT/" || :
i=0; while [ "$(probes)" -le "$m" ] && [ $i -lt 20 ]; do sleep 0.5; i=$((i + 1)); done
if [ "$m" = "$n" ] && kill -0 "$LSN" 2>/dev/null && [ "$(probes)" = $((m + 1)) ]; then echo "PASS the host's loopback probe saw nothing from the guest, and still answers"
else echo "FAIL the guest reached the host's loopback probe on $LPORT, or the probe is down:"; tail -n +$((n + 1)) "$REL/probe.log"; fi | tee -a "$OUT"
fi
# #218: firstboot starts the health timer right after install.sh, and its steps after that take seconds, so the first
# run, 1 min later, sees firstboot's own boot finished (os health would call an unfinished boot unhealthy and alert).
# #741: it finds nothing wrong, or the first thing a new box tells its owner is a false alarm
vm_check "the health timer's first run, 1 min after firstboot started it, saw the boot finished and found nothing wrong" <<'EOF'
for i in $(seq 120); do [ "$(systemctl show -P ExecMainStartTimestampMonotonic agentbox-health.service)" != 0 ] && [ "$(systemctl show -P ActiveState agentbox-health.service)" = inactive ] && break; sleep 1; done
[ "$(systemctl show -P ExecMainStartTimestampMonotonic agentbox-health.service)" -gt "$(systemctl show -P FinishTimestampMonotonic)" ] &&
  ! journalctl -b -u agentbox-health.service -o cat | grep -e "^agentbox: health:" -e "^agentbox: ALERT:"
EOF
reboot_vm
limits "next boot"
vm_check "next boot finishes, reconcile started by multi-user.target, no failed units" <<EOF
[ "\$(timeout $((600 * SLOW)) systemctl is-system-running --wait)" = running ] && [ "\$(systemctl is-active agentbox-reconcile.service)" = active ]
EOF
login_text "next boot"
# #936: a process at its memory limit whose fsync needs a new page for the super block can leave the disk read-only
vm_check "next boot: rootd keeps the page of the disk's super block in memory, however often root drops it" <<'EOF'
python3 - "$(findmnt -n -v -o SOURCE /)" <<'PY'
import ctypes, os, struct, sys
f, r, s = os.open(sys.argv[1], os.O_RDONLY), struct.pack("2Q", 65536, 4096), ctypes.create_string_buffer(40)
for i in range(100):
  os.posix_fadvise(f, 65536, 4096, os.POSIX_FADV_DONTNEED)
  if ctypes.CDLL(None).syscall(451, f, r, s, 0) or not struct.unpack("5Q", s.raw)[0]: sys.exit("dropped")  # cachestat(2)
PY
EOF
vm_check "next boot: no ordering cycle, and the firewall was up before network-pre.target (#218)" <<'EOF'
f=$(systemctl show -P ActiveEnterTimestampMonotonic agentbox-firewall.service) n=$(systemctl show -P ActiveEnterTimestampMonotonic network-pre.target)
! journalctl -b -o cat | grep -qi "ordering cycle" && [ "$f" -gt 0 ] && [ "$f" -le "$n" ]
EOF
# a published release can be older than this check
[ -n "$RTAG" ] || vm_check "next boot: the check that the system and the data are for the same release ended before systemd-tmpfiles-setup and the firewall began (#1167)" <<'EOF'
at() { systemctl show -P "$1" "$2"; }
r=$(at ExecMainExitTimestampMonotonic agentbox-release.service) t=$(at ExecMainStartTimestampMonotonic systemd-tmpfiles-setup.service) f=$(at ExecMainStartTimestampMonotonic agentbox-firewall.service)
echo "$r $t $f"; [ "$(systemctl is-active agentbox-release.service)" = active ] && [ "$r" -gt 0 ] && [ "$r" -le "$t" ] && [ "$r" -le "$f" ] && [ ! -e /run/issue.d/agentbox-release.issue ]
EOF
vm_check "firstboot does not run again" <<'EOF'
[ "$(systemctl show -P ConditionResult agentbox-firstboot.service)" = no ]
EOF
# A build that fails runs again after 5 minutes, then after 10 and 20: a package server that is away for a while costs time and not the run
[ -z "${OWN_IMAGE:-}" ] || vm_check "without that test setting, the box builds its own task image" <<'EOF'
B=/var/lib/agentbox/current/bin/agentbox
rm /etc/systemd/system/agentbox-rootd.service.d/50-gate.conf && systemctl daemon-reload && systemctl restart agentbox-rootd.service || exit 1
i=0; until $B status | sed -n '/^image$/,/^[^ ]/p' | grep -qx '  state: ready'; do
  i=$((i+1)); [ $i -lt 540 ] || { $B status; journalctl -b -u agentbox-rootd.service -o cat --no-pager | grep 'task image'; exit 1; }; sleep 10
done
EOF
echo 'journalctl -u agentbox-firstboot.service -u agentbox-reconcile.service -u multi-user.target -o short-precise --no-pager' |
  vmroot > "$VM/gate-$TAG-journal.txt" 2>&1 || :
vm_off

if [ "$ENC" = tpm2+tang ]; then
  # Tang down, no input: clevis can't unlock, so the LUKS prompt waits out crypttab's timeout=300s, dracut's rd.retry
  # (180 s) runs out and rd.emergency=reboot reboots. Type the recovery key at the next prompt. Then reboot and bring Tang
  # back while the prompt waits: clevis keeps retrying and unlocks with no input.
  P='Please enter passphrase for disk'
  tang_down
  last=$(ls -t "$VM"/boot-*.log | head -n 1)
  hack/vm.sh boot &
  QEMU=$!
  until LOG=$(ls -t "$VM"/boot-*.log | head -n 1) && [ "$LOG" != "$last" ]; do sleep 1; done
  t1=0 t2=0
  seen "$P" 1 $((180 * SLOW)) && t1=$(date +%s) && seen 'reboot: Restarting system' 1 $((720 * SLOW)) && t2=$(date +%s)
  result "Tang down: no unlock; the box rebooted $((t2 - t1)) s after the LUKS prompt (timeout=300s, then rd.retry)" \
    '[ "$t1" -gt 0 ] && [ $((t2 - t1)) -ge 300 ] && grep -aq "Could not boot" "$LOG"'
  if seen "$P" 2 $((180 * SLOW)); then sleep 2; console "$(cat "$W/luks.key")"; fi
  ssh_up $((240 * SLOW)) || :
  result "typed recovery key unlocks (Tang down, clevis did not)" '! podman container exists "agentbox-tang-${AGENTBOX_VM_ID:-0}" &&
    echo "journalctl -b -o cat" | vmroot | grep -q "Finished systemd-cryptsetup@croot.service" &&
    ! echo "journalctl -b -t clevis-luks-askpass -o cat" | vmroot | grep -q "^Unlocked " && ! grep -aqF -f "$W/luks.key" "$LOG"'
  echo 'systemctl reboot' | vmroot >/dev/null 2>&1 || :
  seen "$P" 3 $((300 * SLOW)) && hack/vm.sh tang up >/dev/null
  ssh_up $((240 * SLOW)) || :
  result "unlocks once Tang is back (clevis, no input, no reboot)" 'echo "journalctl -b -t clevis-luks-askpass -o cat" | vmroot | grep -q "^Unlocked " &&
    [ "$(grep -ac "reboot: Restarting system" "$LOG")" -eq 2 ]'
  vm_off
fi
[ "$ENC" = none ] || { rm -P "$W/luks.key" 2>/dev/null || rm -f "$W/luks.key"; }
# neither the install nor the box has written to the disk that nobody picked
[ "$MODE" != ask ] || { cat "$VM/ask-typed.txt"; case $SN in *1) unwritten disk2 ;; *) unwritten disk ;; esac; } | tee -a "$OUT"
verdict 2
