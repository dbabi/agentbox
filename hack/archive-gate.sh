#!/bin/sh
# Failed install gate (#891; ARCHITECTURE.md §3.1) on the local QEMU VM: what the console says when an install stops,
# and hack/vm.sh's one second install.
#   hack/archive-gate.sh [seed|cut ...]   default: both, in that order
# seed   hack/gate.sh none with a package in the seed that Ubuntu doesn't have: the gate fails on the first install, and its
#        output names the package. To get there, the install has to get through a network step that takes 30 s longer than usual,
#        as on a slow PC (hack/archive-gate/slow-network.yaml, #1162).
# cut    hack/gate.sh tpm2 with an apt proxy in the seed, hack/archive-gate/proxy on 127.0.0.1:8100+ID, which breaks the first
#        package download off half way and then answers nothing until that install has failed. Its console names the step and
#        apt's errors, and holds neither the LUKS key, which is 48 digits, nor the password hash. The gate says that it
#        installed twice, and passes on the second.
# PASS/FAIL lines go to .vm/archive-gate.txt, command output to .vm/archive-gate.log, the proxy's log to
# .vm/archive-gate-proxy.log; exit 1 on any FAIL. cut's first console stays in .vm/gate-first-install.log.
# AGENTBOX_VM_ID and AGENTBOX_ISO_DIR pass through to gate.sh. Test VMs only (password "x").
set -eu
ROOT=$(cd "$(dirname "$0")/.." && pwd)
cd "$ROOT"
VM="$ROOT/.vm"
[ $# -gt 0 ] || set -- seed cut
OUT="$VM/archive-gate.txt" LOG="$VM/archive-gate.log" PLOG="$VM/archive-gate-proxy.log" FIRST="$VM/gate-first-install.log"
PORT=$((8100 + ${AGENTBOX_VM_ID:-0})) PROXY=
mkdir -p "$VM"
: > "$OUT"
! command -v caffeinate >/dev/null || { caffeinate -i -w $$ & }
trap '[ -z "$PROXY" ] || kill "$PROXY" 2>/dev/null || :' EXIT
log() { printf '%s %s\n' "$(date +%H:%M:%S)" "$*" | tee -a "$OUT"; }
# LC_ALL=C: a console can hold bytes that are not UTF-8, and a Mac's tr and grep miss what comes after one
check() { if (export LC_ALL=C; eval "$2") >>"$LOG" 2>&1; then log "PASS $1"; else log "FAIL $1"; fi; }
said() { grep -aqE "$1" "$VM/gate.out"; }
# gate MODE SED: hack/gate.sh MODE with the seed edited; its output lands in gate.out, its exit code in R
# shellcheck disable=SC2034 # the checks read R
gate() { R=0; SEED_EDIT=$2 hack/gate.sh "$1" >"$VM/gate.out" 2>&1 || R=$?; cat "$VM/gate.out" >>"$LOG"; }

for s; do case $s in
seed)
  gate none "s/^  packages: \[/&agentbox-no-such-package, /
    /^  early-commands:\$/r hack/archive-gate/slow-network.yaml"
  check "seed: with a package that Ubuntu doesn't have, the gate fails and names it" \
    '[ $R != 0 ] && said "^agentbox: the install failed at subiquity/Install/" && said "^agentbox: apt: E: Unable to locate package agentbox-no-such-package\$"'
  check "seed: on the way there its network step took longer than a D-Bus call gets by default (#1162)" 'grep -aq "slow network: 30 s more" "$VM/install.log"'
  check "seed: it installed once" '! said "installing once more" && [ ! -e "$FIRST" ]' ;;
cut)
  go build -o bin/archive-proxy ./hack/archive-gate/proxy
  rm -f "$FIRST" # vm.sh keeps the first console there before it installs again: the archive is back from then on
  bin/archive-proxy -port "$PORT" -cut '/pool/.*\.deb$' -until "$FIRST" 2>"$PLOG" &
  PROXY=$!
  sleep 1; kill -0 "$PROXY" || { log "ABORT no proxy on 127.0.0.1:$PORT: $(tail -n 1 "$PLOG")"; exit 1; }
  export AGENTBOX_VM_FWD="$PORT" # for the installed box's boots too: subiquity leaves it the seed's proxy
  gate tpm2 "s|^  version: 1\$|&\\
  proxy: \"http://10.0.2.2:$PORT\"|"
  check "cut: the archive went away in the middle of a package, and came back" \
    'grep -q " cut http://.*[.]deb after " "$PLOG" && awk "/ gone http/{g=1; p=0} / pass http/{p=1} END{exit !(g && p)}" "$PLOG"'
  check "cut: the first install's console names the step and apt's error, and asks for another install" \
    'tr -d "\r" <"$FIRST" >"$VM/first.txt" && grep -aqE "^agentbox: the install failed at subiquity/Install/install/.*/cmd-curthooks/[a-z-]+\$" "$VM/first.txt" &&
     grep -aqE "^agentbox: apt: E: Failed to fetch http://[a-z.]+[.]ubuntu[.]com/ubuntu(-ports)?/pool/[^ ]*[.]deb  (Connection failed|Error reading from server)" "$VM/first.txt" &&
     grep -aqx "agentbox: a package download failed; start the install again" "$VM/first.txt"'
  check "cut: that console has no 48 digits in a row, not even over the ends of lines, and no password hash" \
    '[ -s "$FIRST" ] && ! tr -d "\r\n" <"$FIRST" | grep -aqE "[0-9]{48}" && ! grep -aqF gatesalt "$FIRST"'
  check "cut: the gate says that it installed once more, and passes" \
    '[ $R = 0 ] && said "installing once more" && head -n 1 "$VM/gate-tpm2.txt" | grep -q "^NOTE a package download stopped the first install" && said "^gate tpm2: all checks passed\$"'
  kill "$PROXY"; wait "$PROXY" 2>/dev/null || :; PROXY= ;;
*) log "ABORT unknown stage $s (seed, cut)"; exit 1 ;;
esac; done
! grep -q '^[0-9:]* FAIL' "$OUT" || { log "failed install gate: FAILED; see $OUT and $LOG"; exit 1; }
log "failed install gate: all checks passed"
