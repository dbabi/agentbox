# shellcheck shell=sh
# Sourced by the gates that need a live public host (#147): hack/rootd-gate.sh (FLOW), hack/quota-ntfy-gate.sh (ntfy.sh),
# hack/osfloor-gate.sh and hack/osexec-gate.sh (Tailscale's repository) on the Mac, and by the first two's check scripts
# on the box, whose traffic goes out through slirp.
# preflight HOST PORT URL: curl fetches URL; any HTTP answer will do. If it fails, preflight prints
#   ENV HOST:PORT unreachable: resolved [IPS]: ERROR
# with python3's getaddrinfo answers for HOST and curl's error, and returns 3. A gate with an ENV line exits 3, not 1:
# the network failed, not the code, so rerun it when HOST answers.
preflight() {
  pf_err=$(curl -sS -m 10 -o /dev/null "$3" 2>&1) && return 0
  # || : python3 fails for a name that doesn't resolve, and the gates run under set -e: no ENV line, no stop
  pf_ips=$(python3 -c 'import socket, sys
print(" ".join(sorted({a[4][0] for a in socket.getaddrinfo(sys.argv[1], sys.argv[2], type=socket.SOCK_STREAM)})))' "$1" "$2" 2>/dev/null) || :
  echo "ENV $1:$2 unreachable: resolved [$pf_ips]: $pf_err"
  return 3
}
