#!/bin/sh
# Local QEMU test VM for agentbox (PLAN.md weeks 1-2). The seed's boot mode picks the machine:
#   uefi: the host's own architecture, resolute's UEFI firmware with Secure Boot on (SECUREBOOT=0: no keys enrolled), NVMe
#         disk: arm64 virt + HVF on Apple Silicon, amd64 q35 + KVM on a PC or a CI runner. On an arm64 Linux machine it is
#         arm64 virt with an emulated processor (TCG), and one install takes about 2.5 hours
#   bios: amd64 q35 + SeaBIOS under TCG (KVM where the host has it), SATA disk; slow on the Mac
#   hack/vm.sh install <seed-dir>   unattended install; fails on installer errors or after INSTALL_TIMEOUT s
#                                   with the host awake (host sleep does not count)
#                                   (DISK2=<serial>: also attach a second disk with that serial number)
#                                   a seed without --disk-serial fits both machines: VM_BOOT=bios picks the second one and
#                                   VM_TPM=0 leaves the TPM out. It asks which disk to erase on .vm/console.sock, and with
#                                   VM_SCREEN=1 on the VM's screen, as on a PC: a gate types with QMP's send-key
#                                   VM_USB=1: the installer is a USB stick, as on a PC; else a virtio disk, which is faster
#                                   an install that a failed package download stopped (#891) is run once more, from a
#                                   fresh disk; the first one's console stays in .vm/gate-first-install.log
#   hack/vm.sh boot                 boot the installed disk (SSH on 127.0.0.1:2222+ID; console also on .vm/console.sock)
#   hack/vm.sh tang up|down|thp     Tang for tpm2+tang seeds on 127.0.0.1:7500+ID, guest URL http://10.0.2.2:7500+ID (needs podman)
#   hack/vm.sh ssh [cmd]            SSH into the VM as boxadmin with the throwaway key in .vm/id_vm
#   hack/vm.sh cut                  power-cut the running VM (QMP system_reset)
#   hack/vm.sh slow <bytes>         the running VM's disk writes at most so many bytes a second and reads twice as many, 0: no limit
#   hack/vm.sh arch                 the architecture of the VM that a uefi seed gets on this host: arm64 or amd64
#   hack/vm.sh reset                delete the VM disk, UEFI vars and TPM state
# install makes the image for one USB stick from the seed, as `agentbox seed --usb` does for a PC (hack/usb), and boots it
# through the firmware, as real hardware does: shim and GRUB on UEFI, GRUB on BIOS. DIRECT_KERNEL=1 boots its kernel with
# -kernel instead; on UEFI it needs SECUREBOOT=0, because Secure Boot refuses a kernel that shim did not load.
# The UEFI firmware comes from resolute's .deb (qemu-efi-aarch64 or ovmf-generic), fetched into .vm/fw once and checked
# against hack/SHA256SUMS on every install. SeaBIOS is QEMU's own.
# AGENTBOX_VM_ID (0-9, default 0) picks the host ports and the Tang container agentbox-tang-ID. Everything else lives in
# this checkout's .vm, so VMs that run at once need distinct IDs and separate checkouts (git worktrees).
# AGENTBOX_ISO_DIR (default .vm) holds the stock ISOs, so worktrees can share one copy. Every install checks its stock
# ISO against hack/SHA256SUMS, with or without DIRECT_KERNEL.
# AGENTBOX_VM_MEM (default 4096) is the VM's RAM in MiB.
# AGENTBOX_VM_CACHE is the disk's cache mode in QEMU, and QEMU's own default is writeback. With none, nothing of the VM's
# writes waits in this host's memory, so the disk is as a real one is: a flush doesn't pay for gigabytes there (#878).
# AGENTBOX_BLKLOG=<file>: QEMU logs every guest disk write and flush to <file>, dm-log-writes format (hack/powercut.sh).
# A TPM is attached in both phases whenever the seed is encrypted. Logs go to .vm/<phase>*.log (serial console).
# The network is hack/vmnet: QEMU's user network with the host loopback cut off. The guest reaches the internet, and the
# host's 127.0.0.1 only on Tang's port 7500+ID and release-serve's 7600+ID, both as 10.0.2.2. Host ports listen on
# 127.0.0.1 only. AGENTBOX_VM_FWD (space-separated ports) forwards more, for one boot: a gate's stub upstream.
set -eu
die() { echo "vm.sh: $*" >&2; exit 1; }
ROOT=$(cd "$(dirname "$0")/.." && pwd)
VM="$ROOT/.vm"
ID=${AGENTBOX_VM_ID:-0}
case $ID in [0-9]) ;; *) die "AGENTBOX_VM_ID must be 0-9" ;; esac
SSH_PORT=$((2222 + ID)) TANG_PORT=$((7500 + ID)) REL_PORT=$((7600 + ID)) TANG=agentbox-tang-$ID
DISK="$VM/disk.qcow2"
SERIAL=QM00001
# a uefi seed's VM: the host's own architecture. uname -m says x86_64 on Apple Silicon too, to a shell under Rosetta.
# EMULATED: on arm64 Linux, since GitHub's machines, the only ones of that kind that this has run on, have no KVM (#1161)
UEFI=arm64 EMULATED=
case $(uname -sm) in "Linux x86_64") UEFI=amd64 ;; Linux*) EMULATED=1 ;; esac
mkdir -p "$VM"

running() { [ -f "$VM/qemu.pid" ] && kill -0 "$(cat "$VM/qemu.pid")" 2>/dev/null; }
# QEMU splits key=value options (-drive file=, path=, unix:) on single commas and reads ",," as one.
# -pidfile, -kernel and -initrd take the path as is.
qopt() { printf '%s' "$1" | sed 's/,/,,/g'; }
tang_thp() { podman exec "$TANG" tang-show-keys 7500 | head -1; }
pinned() { [ -f "$1" ] && [ "$(sha256sum < "$1" | cut -d' ' -f1)" = "$(awk -v f="${1##*/}" '$2 == f {print $1}' "$ROOT/hack/SHA256SUMS")" ]; }

# firmware: $ARCH's UEFI firmware in resolute-updates. CODE is the Secure Boot build; VARSB enrolls Microsoft's keys and
# turns Secure Boot on, VARNO enrolls none.
firmware() {
  case $ARCH in
  arm64) FWDEB=qemu-efi-aarch64_2025.11-3ubuntu7.3_all.deb FWDIR=AAVMF CODE=AAVMF_CODE.ms.fd VARSB=AAVMF_VARS.ms.fd VARNO=AAVMF_VARS.fd ;;
  amd64) FWDEB=ovmf-generic_2025.11-3ubuntu7.4_all.deb FWDIR=OVMF CODE=OVMF_CODE_4M.ms.fd VARSB=OVMF_VARS_4M.ms.fd VARNO=OVMF_VARS_4M.fd ;;
  esac
}
# fw: those three files in .vm/fw
fw() {
  set -- "$CODE" "$VARSB" "$VARNO"
  ok=1; for f; do pinned "$VM/fw/$f" || ok=; done
  [ -n "$ok" ] && return 0
  t=$(mktemp -d "$VM/fw.XXXXXX")
  # launchpad.net keeps every version, the archive pool only the current one; the pin below checks either (#307)
  get() { curl -fsSL --retry 3 --connect-timeout 30 --speed-limit 1024 --speed-time 30 -o "$t/$FWDEB" "$1"; }
  get "https://launchpad.net/ubuntu/+archive/primary/+files/$FWDEB" || get "http://archive.ubuntu.com/ubuntu/pool/main/e/edk2/$FWDEB" ||
    die "could not download $FWDEB"
  pinned "$t/$FWDEB" || die "$FWDEB does not match hack/SHA256SUMS"
  (cd "$t" && ar x "$FWDEB" data.tar.zst && tar -xf data.tar.zst "./usr/share/$FWDIR") || die "could not unpack $FWDEB"
  mkdir -p "$VM/fw"
  for f; do cp "$t/usr/share/$FWDIR/$f" "$VM/fw/$f"; pinned "$VM/fw/$f" || die "$VM/fw/$f does not match hack/SHA256SUMS"; done
  rm -rf "$t"
}

# vmnet: build .vm/vmnet from hack/vmnet/vmnet.c when it is missing or older
vmnet() {
  [ "$VM/vmnet" -nt "$ROOT/hack/vmnet/vmnet.c" ] && return 0
  f=$(pkg-config --cflags --libs slirp) || die "libslirp not found (brew install libslirp pkg-config; apt install libslirp-dev libglib2.0-dev pkgconf)"
  # shellcheck disable=SC2086 # $f is pkg-config's flag list
  cc -O2 -Wall -o "$VM/vmnet" "$ROOT/hack/vmnet/vmnet.c" $f || die "could not build hack/vmnet/vmnet.c"
}

tpm_start() {
  [ -f "$VM/tpm.on" ] || return 0
  command -v swtpm >/dev/null || die "swtpm not installed (brew install swtpm)"
  mkdir -p "$VM/tpm"
  pkill -F "$VM/tpm/pid" -x swtpm 2>/dev/null || : # only a process that is really swtpm
  while pgrep -F "$VM/tpm/pid" -x swtpm >/dev/null 2>&1; do sleep 0.2; done
  # terminate: swtpm exits with QEMU instead of holding the state lock.
  # Relative paths: swtpm splits its options on every comma, with no escape, and keeps this working directory.
  (cd "$VM/tpm" && swtpm socket --tpm2 --tpmstate dir=. --ctrl type=unixio,path=sock,terminate --pid file=pid --daemon)
}

# run_qemu <console log> <phase args>: QEMU for $ARCH with this instance's firmware, disks, network and TPM. It execs
# vmnet, which execs QEMU, so after `run_qemu ... &`, $! is QEMU. The console is also a socket, so a gate can type at a
# prompt: the installer's question which disk to erase, the recovery key at the LUKS prompt.
run_qemu() {
  log=$1; shift
  set -- "$@" -chardev "socket,id=con,path=$(qopt "$VM/console.sock"),server=on,wait=off,logfile=$(qopt "$log")" -serial chardev:con
  case "$DISKBUS" in nvme) dev=nvme ;; sata) dev=ide-hd,bus=ide.0 ;; virtio) dev=virtio-blk-pci ;; *) die "DISKBUS must be nvme, sata or virtio" ;; esac
  if [ -f "$VM/tpm.on" ]; then
    case $ARCH in
    # ppi=off: the 0x400-byte PPI RAM region is not 16 KiB aligned, and HVF refuses to map it (QEMU aborts)
    arm64) set -- -device tpm-tis-device,tpmdev=tpm0,ppi=off "$@" ;;
    amd64) set -- -device tpm-tis,tpmdev=tpm0 "$@" ;;
    esac
    set -- -chardev "socket,id=chrtpm,path=$(qopt "$VM/tpm/sock")" -tpmdev emulator,id=tpm0,chardev=chrtpm "$@"
  fi
  if [ -f "$VM/disk2.qcow2" ]; then
    s2=$(cat "$VM/disk2.serial")
    case "$DISKBUS" in
      # its own NVMe subsystem: with the default NQN (made from the serial) Linux would reject a second controller of the
      # same serial. It also gives this disk a hidden second device in /sys/block, as a disk with several paths has
      nvme) set -- -device nvme-subsys,id=dupsys,nqn=nqn.2019-08.org.qemu:agentbox-dup -device "nvme,id=dupctl,serial=$s2,subsys=dupsys" \
              -drive "if=none,id=d1,format=qcow2,file=$(qopt "$VM/disk2.qcow2")" -device nvme-ns,drive=d1,bus=dupctl,nsid=1 "$@" ;;
      sata) set -- -drive "if=none,id=d1,format=qcow2,file=$(qopt "$VM/disk2.qcow2")" -device "ide-hd,bus=ide.1,drive=d1,serial=$s2" "$@" ;;
      virtio) set -- -drive "if=none,id=d1,format=qcow2,file=$(qopt "$VM/disk2.qcow2")" -device "virtio-blk-pci,drive=d1,serial=$s2" "$@" ;;
    esac
  fi
  disk="format=qcow2,file=$(qopt "$DISK")${AGENTBOX_VM_CACHE:+,cache=$AGENTBOX_VM_CACHE}"
  [ -z "${AGENTBOX_BLKLOG:-}" ] ||
    disk="driver=blklogwrites,file.driver=qcow2,file.file.filename=$(qopt "$DISK"),log.driver=file,log.filename=$(qopt "$AGENTBOX_BLKLOG")"
  firmware
  set -- -smp 4 -m "${AGENTBOX_VM_MEM:-4096}" -display none \
    -drive "if=none,id=d0,$disk" -device "$dev,drive=d0,serial=$SERIAL" \
    -netdev stream,id=n0,addr.type=fd,addr.str=3 -device virtio-net-pci,netdev=n0 \
    -device virtio-rng-pci -pidfile "$VM/qemu.pid" -qmp "unix:$(qopt "$VM/qmp.sock"),server=on,wait=off" "$@"
  case $ARCH in
  # virt-11.0: from 11.1 on, virt under HVF uses the in-kernel GICv3, where resolute's AAVMF hangs before its boot
  # manager runs. 11.0 keeps QEMU's emulated GICv2.
  arm64) set -- -drive "if=pflash,format=raw,readonly=on,file=$(qopt "$VM/fw/$CODE")" \
      -drive "if=pflash,format=raw,file=$(qopt "$VM/vars.fd")" "$@"
    if [ -n "$EMULATED" ]; then set -- -machine virt -accel tcg,thread=multi -cpu neoverse-n1 "$@"
    else set -- -machine virt-11.0 -accel hvf -cpu host "$@"; fi
    set -- qemu-system-aarch64 "$@" ;;
  # SeaBIOS is QEMU's default x86 firmware: only a uefi install leaves a vars.fd. The Secure Boot build of OVMF needs SMM,
  # and keeps its variables from everything outside it. KVM where the host has it (Linux CI), else TCG. The i6300esb is
  # amd64's only: arm64 virt has no watchdog device, so that VM boots the seed's softdog fallback (ARCHITECTURE §3.3)
  amd64) [ ! -f "$VM/vars.fd" ] || set -- -machine smm=on -global driver=cfi.pflash01,property=secure,value=on \
      -drive "if=pflash,format=raw,readonly=on,file=$(qopt "$VM/fw/$CODE")" -drive "if=pflash,format=raw,file=$(qopt "$VM/vars.fd")" "$@"
    set -- qemu-system-x86_64 -machine q35 -accel kvm -accel tcg -cpu max -device i6300esb "$@" ;;
  *) die "unknown VM arch $ARCH" ;;
  esac
  for p in ${AGENTBOX_VM_FWD:-}; do case $p in *[!0-9]*) die "AGENTBOX_VM_FWD: $p is not a port" ;; esac; done
  # shellcheck disable=SC2086 # the extra ports, one word each
  exec "$VM/vmnet" "$SSH_PORT" "$TANG_PORT" "$REL_PORT" ${AGENTBOX_VM_FWD:-} -- "$@"
}

cmd=${1:-}; [ $# -gt 0 ] && shift
case "$cmd" in
install)
  SEED=${1:-}; [ -n "$SEED" ] || die "usage: vm.sh install <seed-dir>"
  [ -f "$SEED/user-data" ] && [ -f "$SEED/meta-data" ] || die "$SEED needs user-data and meta-data (agentbox seed --out)"
  [ -f "$DISK" ] && die "$DISK exists; run 'vm.sh reset' first"
  running && die "a VM is running"
  MODE=$(sed -n 3p "$SEED/user-data") DK=${DIRECT_KERNEL:-0}
  case $DK in 0|1) ;; *) die "DIRECT_KERNEL must be 0 or 1" ;; esac
  # nvme shows the model-prefixed udev ID_SERIAL that real NVMe disks have, sata the one of the old PC's SATA disk;
  # virtio hides it. SeaBIOS cannot read NVMe once q35 maps RAM above 4 GiB, which it does from 2.75 GiB of RAM.
  case $MODE in *boot=auto*) FW=${VM_BOOT:-uefi} ;; *boot=bios*) FW=bios ;; *) FW=uefi ;; esac
  case $FW in
  bios) ARCH=amd64 DISKBUS=${DISKBUS:-sata} T=14400 ;;
  uefi) ARCH=$UEFI DISKBUS=${DISKBUS:-nvme} T=5400; [ -z "$EMULATED" ] || T=19000 ;;
  *) die "VM_BOOT must be uefi or bios" ;;
  esac
  case $ARCH in arm64) CONSOLES=ttyAMA0 ;; *) CONSOLES=ttyS0 ;; esac
  [ -z "${VM_SCREEN:-}" ] || CONSOLES="$CONSOLES tty0" # the installer asks on the last one
  case $FW/$ARCH/$DISKBUS in bios/*/nvme) die "the BIOS VM needs DISKBUS=sata or virtio: SeaBIOS cannot read NVMe here" ;;
    */arm64/sata) die "DISKBUS=sata needs an amd64 VM (q35's AHCI)" ;; esac
  case $DISKBUS in nvme) WANT="QEMU_NVMe_Ctrl_${SERIAL}_1" ;; sata) WANT="QEMU_HARDDISK_$SERIAL" ;; virtio) WANT=$SERIAL ;;
    *) die "DISKBUS must be nvme, sata or virtio" ;; esac
  case $MODE in *boot=auto*) ;; *)
    /usr/bin/grep -q "serial: \"$WANT\"" "$SEED/user-data" || die "seed --disk-serial must be $WANT for DISKBUS=$DISKBUS" ;; esac
  ISO="${AGENTBOX_ISO_DIR:-$VM}/ubuntu-26.04.1-live-server-$ARCH.iso"
  [ -f "$ISO" ] || die "missing $ISO"
  pinned "$ISO" || die "$ISO does not match hack/SHA256SUMS"
  case $MODE/${VM_TPM:-1} in *encryption=none*|*/0) rm -f "$VM/tpm.on" ;; *) : > "$VM/tpm.on" ;; esac
  command -v xorriso >/dev/null || die "xorriso not installed (brew install xorriso)"
  rm -f "$VM/vars.fd"
  if [ "$FW" = uefi ]; then
    firmware
    case ${SECUREBOOT:-1} in 1) VARS=$VARSB ;; 0) VARS=$VARNO ;; *) die "SECUREBOOT must be 0 or 1" ;; esac
    [ "$DK" = 0 ] || [ "$VARS" = "$VARNO" ] ||
      die "DIRECT_KERNEL=1 needs SECUREBOOT=0: Secure Boot refuses a kernel that shim did not load"
    fw
    cp "$VM/fw/$VARS" "$VM/vars.fd"
  fi
  go build -C "$ROOT" -o "$VM/usb" ./hack/usb || die "could not build hack/usb"
  # shellcheck disable=SC2086 # one word for each console
  "$VM/usb" "$SEED" "$ISO" "$VM/usb.iso" $CONSOLES || die "could not make the installer's image"
  set -- -drive "if=none,id=usb,format=raw,readonly=on,file=$(qopt "$VM/usb.iso")"
  if [ "$DK" = 1 ]; then
    xorriso -osirrox on -indev "$VM/usb.iso" -extract /casper/vmlinuz "$VM/vmlinuz" -extract /casper/initrd "$VM/initrd" >/dev/null
    set -- "$@" -device virtio-blk-pci,drive=usb -kernel "$VM/vmlinuz" -initrd "$VM/initrd" \
      -append "autoinstall ds=nocloud;s=/cdrom/agentbox/ console=$(echo "$CONSOLES" | sed 's/ / console=/g')"
  elif [ -n "${VM_USB:-}" ]; then set -- "$@" -device qemu-xhci -device usb-storage,drive=usb,bootindex=0,removable=on
  else set -- "$@" -device virtio-blk-pci,drive=usb,bootindex=0; fi
  echo "$ARCH" > "$VM/arch"
  echo "$DISKBUS" > "$VM/diskbus"
  vmnet
  tpm_start
  qemu-img create -q -f qcow2 "$DISK" 40G
  [ -z "${DISK2:-}" ] || { echo "$DISK2" > "$VM/disk2.serial"; qemu-img create -q -f qcow2 "$VM/disk2.qcow2" 40G; }
  : > "$VM/install.log"
  [ -n "${VM_SECOND_INSTALL:-}" ] || rm -f "$VM/gate-first-install.log"
  run_qemu "$VM/install.log" -no-reboot "$@" &
  # A host that sleeps (a laptop lid) freezes QEMU and the guest clock with it, so a poll gap over a minute is host sleep:
  # it does not count against the timeout, and a failure after it says so (apt then fails on the stale guest clock).
  q=$! left=${INSTALL_TIMEOUT:-$T} last=$(date +%s) slept=0
  while kill -0 "$q" 2>/dev/null; do
    now=$(date +%s); gap=$((now - last)); last=$now
    if [ "$gap" -gt 60 ]; then slept=$((slept + gap)); else left=$((left - gap)); fi
    if /usr/bin/grep -aqE 'An error occurred|Continue with autoinstall' "$VM/install.log" || [ "$left" -lt 0 ]; then
      sleep 3 # the installer may still be writing its last lines
      kill "$q" 2>/dev/null || :
      # what the seed's own commands said, last what failed (internal/seed/install-error.sh). LC_ALL=C: else a Mac's tr stops
      # at the first byte that is not UTF-8
      LC_ALL=C tr -d '\r' < "$VM/install.log" | /usr/bin/grep -a '^agentbox: ' >&2 || :
      [ "$slept" = 0 ] || die "install failed or timed out, and the host slept ${slept} s mid-install, which leaves the guest" \
        "clock behind: rerun on AC power with the lid open; see $VM/install.log"
      # once, and for no other failure: the second install needs the same seed to work
      if [ -z "${VM_SECOND_INSTALL:-}" ] && /usr/bin/grep -aq '^agentbox: a package download failed' "$VM/install.log"; then
        wait "$q" || :
        "$0" reset >/dev/null
        mv "$VM/install.log" "$VM/gate-first-install.log"
        echo "vm.sh: a package download stopped the first install (its console: $VM/gate-first-install.log); installing once more"
        export VM_SECOND_INSTALL=1
        exec "$0" install "$SEED"
      fi
      die "install failed or timed out${VM_SECOND_INSTALL:+, the second time}; see $VM/install.log"
    fi
    sleep 5
  done
  wait "$q" || die "qemu failed; see $VM/install.log"
  /usr/bin/grep -aq 'reboot: Restarting system' "$VM/install.log" || die "QEMU exited without the installer reboot; see $VM/install.log"
  # BOOT_IMAGE= is set by GRUB, never by -kernel
  [ "$DK" = 1 ] || /usr/bin/grep -aq 'Kernel command line: BOOT_IMAGE=/casper/vmlinuz .*autoinstall ds=nocloud' "$VM/install.log" ||
    die "the installer's kernel did not come from the image's GRUB; see $VM/install.log"
  echo "install ok"
  ;;
boot)
  [ -f "$DISK" ] || die "no disk; run install first"
  running && die "a VM is running"
  [ -f "$VM/arch" ] || die "no $VM/arch: this disk predates the pinned firmware; run 'vm.sh reset' and install again"
  ARCH=$(cat "$VM/arch") DISKBUS=$(cat "$VM/diskbus")
  vmnet
  tpm_start
  run_qemu "$VM/boot-$(date +%Y%m%dT%H%M%S).log"
  ;;
tang)
  command -v podman >/dev/null || die "podman not installed (brew install podman && podman machine init && podman machine start)"
  case "${1:-}" in
  up)
    # Built once, keys included: they survive tang down/up and every instance serves the same ones. After editing
    # hack/tang/Containerfile, run `podman rmi agentbox-tang`.
    podman image exists agentbox-tang || podman build -q -t agentbox-tang "$ROOT/hack/tang" >/dev/null
    podman run -d --replace --name "$TANG" -p "127.0.0.1:$TANG_PORT:7500" agentbox-tang >/dev/null # loopback only
    i=0; until curl -sf "http://127.0.0.1:$TANG_PORT/adv" >/dev/null; do i=$((i+1)); [ $i -lt 20 ] || die "Tang not answering on 127.0.0.1:$TANG_PORT"; sleep 1; done
    echo "seed flags: --tang-url http://10.0.2.2:$TANG_PORT --tang-thp $(tang_thp)"
    ;;
  thp) tang_thp ;;
  down) podman rm -f "$TANG" >/dev/null ;;
  *) die "usage: vm.sh tang up|down|thp" ;;
  esac
  ;;
cut)
  # Models a disk with no volatile write cache only: writes QEMU already handed to the host survive the reset.
  printf '%s\n' '{"execute":"qmp_capabilities"}' '{"execute":"system_reset"}' | nc -w 2 -U "$VM/qmp.sock" >/dev/null
  ;;
slow)
  # Models a slow disk, an SD card's say (#926). It lasts until the next one, over a reboot too.
  case ${1:-} in ""|*[!0-9]*) die "usage: vm.sh slow <bytes a second>" ;; esac
  printf '%s\n' '{"execute":"qmp_capabilities"}' '{"execute":"block_set_io_throttle","arguments":{"device":"d0","bps":0,"bps_rd":'"$(($1 * 2))"',"bps_wr":'"$1"',"iops":0,"iops_rd":0,"iops_wr":0}}' |
    nc -w 2 -U "$VM/qmp.sock" | grep -c '"return"' | grep -qx 2 || die "the disk's speed: QEMU did not take it"
  ;;
arch) echo "$UEFI" ;;
ssh)
  # Every reinstall makes a new host key, so this throwaway VM never records one. IdentitiesOnly: an agent holding
  # other checkouts' VM keys would otherwise use up sshd's MaxAuthTries before .vm/id_vm is offered. ServerAlive:
  # a guest that reboots or is reset under a session never closes it, and slirp keeps the host side open.
  # ForwardAgent=no whatever ssh_config says: the sign gate turns the box's refusal off for a while (#343).
  exec ssh -q -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o ConnectTimeout=5 \
    -o ServerAliveInterval=5 -o ServerAliveCountMax=6 -o IdentitiesOnly=yes -o AddKeysToAgent=no -o ForwardAgent=no \
    -i "$VM/id_vm" -p "$SSH_PORT" "${VM_USER:-boxadmin}@127.0.0.1" "$@"
  ;;
reset)
  running && die "a VM is running"
  pkill -F "$VM/tpm/pid" -x swtpm 2>/dev/null || :
  rm -rf "$DISK" "$VM/disk2.qcow2" "$VM/disk2.serial" "$VM/vars.fd" "$VM/tpm" "$VM/tpm.on" "$VM/diskbus" "$VM/arch" "$VM/usb.iso" "$VM/vmlinuz" "$VM/initrd" \
    "$VM/known_hosts" # the next VM has another host key
  echo "reset: removed VM disk, UEFI vars and TPM state (ISOs and firmware kept)"
  ;;
*) die "usage: vm.sh install <seed-dir> | boot | ssh [cmd] | tang up|down|thp | cut | slow <bytes> | arch | reset" ;;
esac
