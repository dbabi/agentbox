#!/bin/sh
# usbloop.sh: how often does the firmware or shim refuse the installer's image? (diag of #997, never merged)
# Three ways, in turns: our image on a USB stick, Ubuntu's own image on a USB stick, our image on a virtio disk.
set -u
VM=$PWD/.vm; N=${N:-40}
ISO=$VM/ubuntu-26.04.1-live-server-amd64.iso
mkdir -p "$VM/loop"; OUT=$VM/gate-usbloop.txt; : > "$OUT"
(cd .vm && grep ' ubuntu-26.04.1-live-server-amd64.iso$' ../hack/SHA256SUMS | sha256sum -c) | tee -a "$OUT"
go build -o bin/agentbox ./cmd/agentbox && go build -o "$VM/usb" ./hack/usb || exit 1
ssh-keygen -q -t ed25519 -N "" -C x -f "$VM/id_vm"
echo "agentbox gate" | ./bin/agentbox recovery keygen --out "$VM/keys" >/dev/null || ./bin/agentbox recovery keygen --out "$VM/keys" >/dev/null || exit 1
minisign -G -W -p "$VM/keys/minisign.pub" -s "$VM/keys/minisign.key" >/dev/null
./bin/agentbox seed --ssh-key "$(cat "$VM/id_vm.pub")" --password-hash "$(echo x | ./bin/agentbox password-hash)" --out "$VM/seed" --encryption auto \
  --recovery-pub "$VM/keys/recovery.pub" --minisign-pubkey "$(sed -n 2p "$VM/keys/minisign.pub")" --dev --release-url "http://10.0.2.2:7600/agentbox-0.0.1-gate.tgz" \
  --release-sha256 "$(printf '%064d' 1)" >/dev/null || exit 1
"$VM/usb" "$VM/seed" "$ISO" "$VM/usb.iso" ttyS0 || exit 1
sha256sum "$VM/usb.iso" | tee -a "$OUT"
grep -m1 'model name' /proc/cpuinfo | tee -a "$OUT"; uname -r | tee -a "$OUT"; qemu-system-x86_64 --version | head -1 | tee -a "$OUT"
sha256sum /usr/share/OVMF/OVMF_CODE_4M.ms.fd /usr/share/OVMF/OVMF_VARS_4M.ms.fd | tee -a "$OUT"
# one KIND I: boots once, and says what came first
one() {
  kind=$1 i=$2 log=$VM/loop/$1-$2.log
  case $kind in
    ours-usb) img=$VM/usb.iso; set -- -device qemu-xhci -device usb-storage,drive=usb,bootindex=0,removable=on ;;
    ubuntu-usb) img=$ISO; set -- -device qemu-xhci -device usb-storage,drive=usb,bootindex=0,removable=on ;;
    ours-virtio) img=$VM/usb.iso; set -- -device virtio-blk-pci,drive=usb,bootindex=0 ;;
  esac
  vars=$VM/loop/vars-$kind.fd; cp /usr/share/OVMF/OVMF_VARS_4M.ms.fd "$vars"; : > "$log"
  qemu-system-x86_64 -machine q35 -accel kvm -cpu max -device i6300esb -machine smm=on -global driver=cfi.pflash01,property=secure,value=on \
    -drive "if=pflash,format=raw,readonly=on,file=/usr/share/OVMF/OVMF_CODE_4M.ms.fd" -drive "if=pflash,format=raw,file=$vars" \
    -smp 4 -m 4096 -display none -device virtio-rng-pci -nic none -serial "file:$log" \
    -drive "if=none,id=usb,format=raw,readonly=on,file=$img" "$@" >"$log.qemu" 2>&1 &
  q=$! t0=$(date +%s) r=nothing
  while [ $(($(date +%s) - t0)) -lt 120 ]; do
    if grep -aq 'Security Violation' "$log"; then r=REFUSED; break; fi
    if grep -aqE 'GNU GRUB|EFI stub|Linux version' "$log"; then r=ok; break; fi
    kill -0 $q 2>/dev/null || { r=qemu-ended; break; }
    sleep 0.3
  done
  kill $q 2>/dev/null; wait $q 2>/dev/null
  echo "$kind $i $r $(($(date +%s) - t0)) s" | tee -a "$OUT"
  [ "$r" != ok ] && cp "$log" "$VM/gate-usbloop-$kind-$i.log"
  rm -f "$log" "$log.qemu"
}
end=$(($(date +%s) + ${MAX:-2400}))
for i in $(seq "$N"); do
  for k in ours-usb ubuntu-usb ours-virtio; do [ "$(date +%s)" -lt "$end" ] && one $k "$i"; done
done
for k in ours-usb ubuntu-usb ours-virtio; do echo "$k: $(grep -c "^$k .* ok " "$OUT") ok, $(grep -c "^$k .* REFUSED " "$OUT") refused, $(grep "^$k " "$OUT" | grep -vc ' ok \| REFUSED ') other"; done | tee -a "$OUT"
sha256sum "$VM/usb.iso" "$ISO" | tee -a "$OUT"
