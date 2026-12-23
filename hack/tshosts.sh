# shellcheck shell=sh
# Sourced by the gates whose VM runs os plan or the lists refresh (#739): hack/osplan-gate.sh, hack/osfloor-gate.sh,
# hack/osexec-gate.sh, hack/apply-gate.sh, hack/keys-gate.sh and hack/app-gate.sh. The lists unit fetches every origin of
# the release, Tailscale's repository too, and the VM's DNS is this host's. Some networks' resolvers hide
# pkgs.tailscale.com. TSHOSTS is then the shell line that names it in the VM's /etc/hosts, with an address from DNS over
# HTTPS, for root on the VM to run before the first plan. It is empty where this host resolves the name, or finds no
# address.
TSHOSTS=
if ! python3 -c 'import socket; socket.getaddrinfo("pkgs.tailscale.com", 443)' 2>/dev/null; then
  ts_ip=$(curl -s --max-time 15 -H 'accept: application/dns-json' 'https://cloudflare-dns.com/dns-query?name=pkgs.tailscale.com&type=A' |
    python3 -c 'import ipaddress, json, sys
print(next(str(ipaddress.IPv4Address(a["data"])) for a in json.load(sys.stdin).get("Answer", []) if a["type"] == 1))' 2>/dev/null) || :
  # shellcheck disable=SC2034 # the gates read it
  [ -z "$ts_ip" ] || TSHOSTS="getent hosts pkgs.tailscale.com >/dev/null || echo '$ts_ip pkgs.tailscale.com # agentbox gate: this network hides it' >> /etc/hosts"
fi
