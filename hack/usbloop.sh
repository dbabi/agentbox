#!/bin/sh
# usbloop.sh: does the installer's stick start each time under the new vmnet? (diag of #997, never merged)
# KINDS, in turns: main's vmnet, and this branch's, which takes io_uring from QEMU.
# TRACE=1: QEMU writes down each USB transfer. The files of the first four boots that took over 20 s stay.
set -u
VM=$PWD/.vm; KINDS=${KINDS:-old new}
ISO=$VM/ubuntu-26.04.1-live-server-amd64.iso
mkdir -p "$VM/loop"; OUT=$VM/gate-usbloop.txt; : > "$OUT"
(cd .vm && grep ' ubuntu-26.04.1-live-server-amd64.iso$' ../hack/SHA256SUMS | sha256sum -c) | tee -a "$OUT"
go build -o bin/agentbox ./cmd/agentbox && go build -o "$VM/usb" ./hack/usb || exit 1
ssh-keygen -q -t ed25519 -N "" -C x -f "$VM/id_vm"
echo "agentbox gate" | ./bin/agentbox recovery keygen --out "$VM/keys" >/dev/null || exit 1
minisign -G -W -p "$VM/keys/minisign.pub" -s "$VM/keys/minisign.key" >/dev/null
./bin/agentbox seed --ssh-key "$(cat "$VM/id_vm.pub")" --password-hash "$(echo x | ./bin/agentbox password-hash)" --out "$VM/seed" --encryption auto \
  --recovery-pub "$VM/keys/recovery.pub" --minisign-pubkey "$(sed -n 2p "$VM/keys/minisign.pub")" --dev --release-url "http://10.0.2.2:7600/agentbox-0.0.1-gate.tgz" \
  --release-sha256 "$(printf '%064d' 1)" >/dev/null || exit 1
"$VM/usb" "$VM/seed" "$ISO" "$VM/usb.iso" ttyS0 || exit 1
grep -m1 'model name' /proc/cpuinfo | tee -a "$OUT"; qemu-system-x86_64 --version | head -1 | tee -a "$OUT"
for k in old new; do
  src=hack/vmnet/vmnet.c; [ $k = new ] || src=hack/vmnet/old.c
  cc -O2 -Wall -o "$VM/vmnet-$k" $src $(pkg-config --cflags --libs slirp) || exit 1
done
grep -c 'io_uring' hack/vmnet/old.c hack/vmnet/vmnet.c | tee -a "$OUT"; cat /proc/sys/kernel/io_uring_disabled | tee -a "$OUT"
kept=0
# one KIND I: boots once, and says what came first and after how long
one() {
  kind=$1 i=$2 log=$VM/loop/$1-$2.log trace=$VM/loop/$1-$2.trace
  set -- -device qemu-xhci -device usb-storage,drive=usb,bootindex=0,removable=on
  [ -z "${TRACE:-}" ] || set -- "$@" -msg timestamp=on -D "$trace" -trace 'usb_msd_*' -trace 'usb_xhci_*' -trace 'scsi_req_*'
  vars=$VM/loop/vars-$kind.fd; cp /usr/share/OVMF/OVMF_VARS_4M.ms.fd "$vars"; : > "$log"
  "$VM/vmnet-$kind" 2222 -- qemu-system-x86_64 -machine q35 -accel kvm -cpu max -device i6300esb -machine smm=on -global driver=cfi.pflash01,property=secure,value=on \
    -drive "if=pflash,format=raw,readonly=on,file=/usr/share/OVMF/OVMF_CODE_4M.ms.fd" -drive "if=pflash,format=raw,file=$vars" \
    -smp 4 -m 4096 -display none -device virtio-rng-pci -nic none -serial "file:$log" \
    -drive "if=none,id=usb,format=raw,readonly=on,file=$VM/usb.iso" "$@" >"$log.qemu" 2>&1 &
  q=$! t0=$(date +%s) r=nothing b=-
  while [ $(($(date +%s) - t0)) -lt 120 ]; do
    [ "$b" != - ] || ! grep -aq 'BdsDxe: starting' "$log" || b=$(($(date +%s) - t0))
    if grep -aq 'Security Violation' "$log"; then r=REFUSED; break; fi
    if grep -aqE 'GNU GRUB|EFI stub|Linux version' "$log"; then r=ok; break; fi
    kill -0 $q 2>/dev/null || { r=qemu-ended; cat "$log.qemu"; break; }
    sleep 0.3
  done
  kill $q 2>/dev/null; wait $q 2>/dev/null
  t=$(($(date +%s) - t0))
  echo "$kind $i $r $t s, the firmware started it at $b s" | tee -a "$OUT"
  if [ -n "${TRACE:-}" ] && [ "$t" -gt 20 ] && [ $kept -lt 4 ]; then kept=$((kept + 1)); mv "$trace" "$VM/gate-trace-$kept-$r.txt"; fi
  rm -f "$log" "$log.qemu" "$trace"
}
end=$(($(date +%s) + ${MAX:-1500})) i=0
while [ "$(date +%s)" -lt "$end" ]; do
  i=$((i + 1))
  for k in $KINDS; do [ "$(date +%s)" -lt "$end" ] && one $k "$i"; done
done
for k in $KINDS; do
  echo "$k: $(grep -c "^$k .* ok " "$OUT") ok, $(grep -c "^$k .* REFUSED " "$OUT") refused, $(grep "^$k " "$OUT" | grep -vc ' ok \| REFUSED ') other; $(grep "^$k " "$OUT" | awk '$4 > 10' | wc -l) took over 10 s"
done | tee -a "$OUT"
