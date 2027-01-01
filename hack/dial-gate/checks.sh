#!/bin/sh
# TEST FIXTURE: hack/dial-gate.sh copies this into the test VM as /run/dg/checks.sh and runs each phase as root.
#   checks.sh setup | main | cleanup
# Every check prints PASS or FAIL; each phase ends with fails=N.
# The test network lives in the VM: a veth LAN (dgl0 here, dgl1 in the netns dg-up) whose router is the box's default
# route for both families, ahead of the uplink's. dg-up also holds the test upstreams, TLS servers on public-looking
# addresses (/run/dg/probe serve). gate-dns answers the dial.test names for resolved, and is also a resolve hook.
# /run/dg/probe stands in for a broker: it dials through internal/dial on rootd's resolve-keys.sock, as agentbox-keys
# under the broker units' sandbox (no resolved Varlink or D-Bus, ARCHITECTURE.md §6.1). The real units dial too (#296):
# a sh task's model request goes through the release's agentbox-keys, and `remote set` through agentbox-git, to the
# upstreams for api.anthropic.com and api.github.com, which dg-dns answers afresh for each step. The units trust the
# upstreams' certificates by SSL_CERT_FILE drop-ins; cleanup removes them and agent dg. The fake key and token stay
# set: secret.set has no unset.
# shellcheck disable=SC2034 # the check strings read the variables set for them, in eval
set -u
A=/var/lib/agentbox/current/bin/agentbox
D=/run/dg
P=$D/probe
S=/run/agentbox-rootd/resolve-keys.sock
HOOK=/run/systemd/resolve.hook/dial-gate
RS=/run/systemd/system
WS=/var/lib/agentbox/data/workspaces
SLAAC=2600:ffff:200::ff:fe00:201 # EUI-64 of dgl0's MAC 02:00:00:00:02:01 under the LAN prefix 2600:ffff:200::/64
OFFL=2600:ffff:201::ff:fe00:201  # the same under 2600:ffff:201::/64, which the router announces off-link
NAMES="pub pub6 alt two dead drop wrong hook own4 ownif slaac dad lan6 lan4 nat64 sixto4 e hosts offlink nat64own nat64lan gw4 gw6"
fails=0
# subshell: a check that calls exit must not end the phase
check() { if (eval "$2") >>$D/check.log 2>&1; then echo "PASS $1"; else echo "FAIL $1"; fails=$((fails+1)); fi; }
note() { echo "NOTE $*"; }
# broker CMD...: CMD as agentbox-keys, with the broker units' InaccessiblePaths=
broker() { systemd-run -q --wait --pipe --collect -p User=agentbox-keys -p 'InaccessiblePaths=/run/systemd/resolve /run/dbus/system_bus_socket' "$@"; }
pdial() { broker $P dial $S "$1"; }
pres() { broker $P resolve $S "$1"; }
pget() { broker $P get $S "$1" $D/ca.pem; }
in_sets() { nft list table inet agentbox | grep -qF "$1"; }
# mark: later checks read only the journal from now on
mark() { t0=$(date +%s.%N); }
# logs UNIT: UNIT's journal since the mark, after a moment for journald to take in what was just written
logs() { sleep 1; journalctl -u "$1" --since "@$t0" -o cat; }
# den NAME DETAIL: rootd's DENY log line for NAME:443 since the mark starts its detail with DETAIL
den() { logs agentbox-rootd.service | grep -qF "entry=$1:443 code=non_public detail=\"$2"; }
up_log() { logs dg-up.service; }
# kd: packets the output chain dropped in the rules that name agentbox-keys (the broker-wide local, private4 and
# private6 drops, and keys' own catch-all). A lookup attempt lands here (§6.3), and so does a dial outside keys_dst.
kd() { u=$(id -u agentbox-keys); nft list chain inet agentbox output | grep -E "agentbox-keys|[ {]${u}[ ,}]" | grep -E 'counter packets [0-9]+ bytes [0-9]+ drop' |
  grep -o 'packets [0-9]*' | awk '{s += $2} END {print s + 0}'; }
# dgdns [ARG...]: dg-dns afresh, gate-dns with the dial.test records and ARGs (more -a records, the hook); resolved then
# forgets what it cached, so the next lookup asks the new one (hack/proxy-gate.sh's dns())
dgdns() { systemctl stop dg-dns.service 2>/dev/null; systemctl reset-failed dg-dns.service 2>/dev/null
  systemd-run -q --unit=dg-dns $D/gate-dns -listen 127.0.0.153:53 -upstream 10.0.2.3:53 -zone dial.test \
    -a pub.dial.test=192.88.96.1,2600:ffff:96::1 -a pub6.dial.test=2600:ffff:96::1 -a alt.dial.test=192.88.96.2 \
    -a two.dial.test=192.88.96.3,192.88.96.1 -a dead.dial.test=192.88.96.3 -a drop.dial.test=192.88.96.4 \
    -a wrong.dial.test=192.88.96.1 -a hook.dial.test=192.88.96.2 -a own4.dial.test=192.88.95.15 \
    -a ownif.dial.test=192.88.95.16 -a slaac.dial.test=$SLAAC -a dad.dial.test=2600:ffff:95::77 \
    -a lan6.dial.test=2600:ffff:200::99 -a lan4.dial.test=192.168.1.10 -a nat64.dial.test=64:ff9b::c0a8:10a \
    -a sixto4.dial.test=2002:c0a8:10a::1 -a e.dial.test=240.0.0.1 -a ipv4only.arpa=192.0.0.170,192.0.0.171 \
    -a offlink.dial.test=2600:ffff:201::99 -a nat64own.dial.test=64:ff9b::c058:5f0f -a nat64lan.dial.test=64:ff9b::c058:6102 \
    -a gw4.dial.test=192.88.94.7 -a gw6.dial.test=2600:ffff:94::7 \
    "$@" || return 1
  for n in $(seq 50); do resolvectl flush-caches; resolvectl query -4 alt.dial.test >/dev/null 2>&1 && return 0; sleep 0.2; done; return 1; }
ended() { $A task list | python3 -c 'import json,sys; sys.exit(not [t for t in json.load(sys.stdin)["tasks"] if t["task"]==sys.argv[1] and t.get("end_reason")])' "$1"; }
# post: one sh task of agent dg sends a model request through its keys.sock (the in-task forwarder on 127.0.0.1:8081),
# which agentbox-keys sends on to api.anthropic.com; prints the reply's status and curl's total seconds
post() { rm -f $WS/dg/.dg-out; $A task new --agent dg --cli sh --deadline 5m < $D/post.sh > $D/new.out || { cat $D/new.out; return 1; }
  t=$(sed -n 's/.*"task":"\(task_[0-9A-Z]*\)".*/\1/p' $D/new.out)
  i=0; until [ -e $WS/dg/.dg-out ]; do i=$((i+1)); [ $i -lt 1500 ] || { echo "task $t: no result" >&2; return 1; }
    # a task that ended without writing it (it never started, say) fails the step now, not after the wait
    [ $((i % 10)) != 0 ] || ! ended "$t" || [ -e $WS/dg/.dg-out ] || { echo "task $t ended with no result" >&2; return 1; }; sleep 0.2; done
  i=0; until ended "$t"; do i=$((i+1)); [ $i -lt 150 ] || break; sleep 0.2; done
  cat $WS/dg/.dg-out; }
# hookalerts: the resolve hook alerts in ntfy's cache since setup planted the gate's hook (#297). A health run
# (systemctl start agentbox-health.service) runs fwcheck --repair, and never alongside the timer's own run.
hookalerts() { python3 -c 'import sqlite3,sys; c=sqlite3.connect("file:/var/lib/ntfy/cache.db?mode=ro", uri=True)
print(c.execute("select count(*) from messages where topic=? and title=? and time>=?", (sys.argv[2], "agentbox: resolve hook", int(sys.argv[1]))).fetchone()[0])' \
  "$(cat $D/hook-t0)" "$(cat /var/lib/agentbox/control/ntfy/alerts.topic)"; }
# resets: the packets that reached 192.88.96.3:443, where nothing listens: a dialer's SYN there gets a reset
resets() { ip netns exec dg-up nft list chain inet dg input | sed -n 's/.*counter packets \([0-9]*\) .*/\1/p'; }
# secs T MIN MAX: MIN <= T <= MAX, in seconds
secs() { awk -v t="$1" -v a="$2" -v b="$3" 'BEGIN {exit !(t >= a && t <= b)}'; }

case $1 in
setup)
  # hack/gate.sh turns the box's own task image off, as the other gates on the box of host-gates.yml need it. A build that fails runs again
  # after 5 minutes, then after 10 and 20
  check "without the test setting against it, the box builds its own task image (#970)" '
    f=/etc/systemd/system/agentbox-rootd.service.d/50-gate.conf
    [ ! -e $f ] || { rm $f && systemctl daemon-reload && systemctl restart agentbox-rootd.service; } || exit 1
    i=0; until $A status | sed -n "/^image\$/,/^[^ ]/p" | grep -qx "  state: ready"; do i=$((i+1)); [ $i -lt 540 ] || exit 1; sleep 10; done'
  check "the release's firewall is up and fwcheck passes" 'systemctl is-active -q agentbox-firewall.service && $A fwcheck'
  check "rootd is up" 'systemctl is-active -q agentbox-rootd.service'
  ip -o route show default | awk '{print $5; exit}' > $D/uplink
  ip netns add dg-up
  ip link add dgl0 address 02:00:00:00:02:01 type veth peer name dgl1 netns dg-up
  # kernel SLAAC on dgl0 (no networkd .network names it): EUI-64, no temporary address
  sysctl -qw net.ipv6.conf.dgl0.accept_ra=2 net.ipv6.conf.dgl0.autoconf=1 net.ipv6.conf.dgl0.addr_gen_mode=0 net.ipv6.conf.dgl0.use_tempaddr=0
  ip addr add 100.127.200.1/30 dev dgl0
  ip link set dgl0 up
  ip netns exec dg-up sh -e <<'EOF'
sysctl -qw net.ipv6.conf.dgl1.addr_gen_mode=1
ip link set lo up
ip addr add 100.127.200.2/30 dev dgl1
ip -6 addr add fe80::64:1/64 dev dgl1 nodad
ip -6 addr add 2600:ffff:200::1/64 dev dgl1 nodad
for a in 192.88.96.1 192.88.96.2 192.88.96.3 192.88.96.5; do ip addr add $a/32 dev lo; done
ip -6 addr add 2600:ffff:96::1/128 dev lo
ip link set dgl1 up
ip route add default via 100.127.200.1
ip -6 route add default via fe80::ff:fe00:201 dev dgl1
# counts what reaches 192.88.96.3:443, where nothing listens, so a dialer that tries it leaves a count (resets)
echo 'table inet dg { chain input { type filter hook input priority 0; ip daddr 192.88.96.3 tcp dport 443 counter; }; }' | nft -f -
EOF
  ip route add default via 100.127.200.2 dev dgl0 metric 1
  ip -6 route add default via fe80::64:1 dev dgl0 metric 1
  check "the LAN router is the default route for both families" 'ip route get 192.88.96.1 | grep -q "via 100.127.200.2 dev dgl0" && ip -6 route get 2600:ffff:96::1 | grep -q "via fe80::64:1 dev dgl0"'
  # SLAAC: the router announces 2600:ffff:200::/64 with router lifetime 0, so it adds no second default route
  check "the box takes its SLAAC address $SLAAC from the router's announcement" 'i=0; until ip -6 -o addr show dev dgl0 | grep " $SLAAC/64 " | grep -qv tentative; do ip netns exec dg-up $P ra dgl1 2600:ffff:200::/64; i=$((i+1)); [ $i -lt 20 ] || exit 1; sleep 1; done'
  check "  ... with an on-link route for the prefix, as a LAN gives" 'ip -6 route get 2600:ffff:200::99 | grep -q "dev dgl0" && ! ip -6 route get 2600:ffff:200::99 | grep -q via'
  # some routers announce their prefix off-link (A=1, L=0): the box takes a SLAAC address but gets no route for the
  # prefix, so the default route carries its neighbors and only rootd's own-prefix check sees them (#314)
  check "the box takes $OFFL from a second prefix the router announces off-link" 'i=0; until ip -6 -o addr show dev dgl0 | grep " $OFFL/64 " | grep -qv tentative; do ip netns exec dg-up $P ra dgl1 2600:ffff:201::/64 offlink; i=$((i+1)); [ $i -lt 20 ] || exit 1; sleep 1; done'
  check "  ... with no route for that prefix: a neighbor in it goes out the default route, through the router" 'ip -6 route get 2600:ffff:201::99 | grep -q "via fe80::64:1 dev dgl0"'
  # a public-looking on-link IPv4 LAN, for a NAT64 answer that wraps a neighbor in it
  ip addr add 192.88.97.1/24 dev dgl0
  # a second router on the LAN, 192.88.97.254 and fe80::64:2, and a route through each: out of the default route's
  # interface, but through another gateway, as a static route, a DHCP option 121 route or an RA route option gives (#219)
  ip route add 192.88.94.0/24 via 192.88.97.254 dev dgl0
  ip -6 route add 2600:ffff:94::/64 via fe80::64:2 dev dgl0
  check "routes through a second LAN router: 192.88.94.0/24 via 192.88.97.254 and 2600:ffff:94::/64 via fe80::64:2, out of dgl0" '
    ip route get 192.88.94.7 | grep -q "via 192.88.97.254 dev dgl0" && ip -6 route get 2600:ffff:94::7 | grep -q "via fe80::64:2 dev dgl0"'
  # the box's own public-looking IPv4 addresses: one on the default route's interface, one on another
  ip addr add 192.88.95.15/32 dev dgl0
  ip link add dgo0 type dummy && ip link set dgo0 up && ip addr add 192.88.95.16/32 dev dgo0
  grep -q dial.test /etc/hosts || printf '192.168.1.10 hosts.dial.test\n192.88.96.2 pub.dial.test\n' >> /etc/hosts
  mkdir -p /run/systemd/resolve.hook /run/systemd/resolved.conf.d
  printf '[Resolve]\nDNS=127.0.0.153\nDomains=~.\n' > /run/systemd/resolved.conf.d/90-dial-gate.conf
  systemctl restart systemd-resolved.service
  # #297: fwcheck --repair alerts on a resolve hook that is not systemd's own; the box's own hooks raise none
  note "resolve hooks before the gate's: $(ls -A /run/systemd/resolve.hook | tr '\n' ' ')"
  check "a health run raises no resolve hook alert for the box's own hooks" '
    systemctl start agentbox-health.service && mark && systemctl start agentbox-health.service &&
    [ ! -e /run/agentbox-alerts/resolve-hook ] && ! logs agentbox-health.service | grep -F "ALERT: resolve hook"'
  date +%s > $D/hook-t0
  # gate-dns answers *.dial.test and relays everything else to slirp's DNS; resolved uses only it for this boot. Its hook
  # answers hook.dial.test with 192.88.96.1, where an upstream listens; DNS has 192.88.96.2 for that name.
  dgdns -hook $HOOK -hook-a hook.dial.test=192.88.96.1
  # the upstreams, with one certificate for the names that answer 192.88.96.1 or .2 (wrong.dial.test is not among them)
  # and the real units' API names; 192.88.96.5's certificate names only other.dial.test
  systemd-run -q --unit=dg-up ip netns exec dg-up $P serve $D pub.dial.test,pub6.dial.test,alt.dial.test,two.dial.test,hook.dial.test,api.anthropic.com,api.github.com \
    192.88.96.1:443 '[2600:ffff:96::1]:443' 192.88.96.2:443
  mkdir -p $D/wrong
  systemd-run -q --unit=dg-wrong ip netns exec dg-up $P serve $D/wrong other.dial.test 192.88.96.5:443
  # a stand-in rootd that answers every name with 192.88.96.3, so the dialer can be sent to an address in no set
  systemd-run -q --unit=dg-answer $P answer $D/answer.sock 192.88.96.3
  sleep 2
  check "gate-dns answers through resolved" 'resolvectl query -4 alt.dial.test | grep -q 192.88.96.2'
  check "the upstreams answer root over IPv4 and IPv6 (curl, unconfined)" 'curl -fsSk https://192.88.96.1/ | grep -qx "pinned 192.88.96.1:443" && curl -fsSk "https://[2600:ffff:96::1]/" | grep -qxF "pinned [2600:ffff:96::1]:443"'
  for n in $NAMES; do $A egress allow --svc keys --entry $n.dial.test:443 >/dev/null; done
  check "the 23 dial.test names are on keys' allowlist" '[ "$(grep -c "^keys .*\.dial\.test:443$" /var/lib/agentbox/control/egress/service.list)" = 23 ]'
  # the real units (#296): agent dg's sh tasks (AGENTBOX_TEST_CLI=sh, as hack/keys-gate.sh has it) send a model request
  # through agentbox-keys, which trusts the upstreams' certificate and 192.88.96.5's; agentbox-git does too. A fake key
  # and token, so each broker dials: with none, keys answers KEYS_UPSTREAM{auth} and git makes no REST call
  cat > $D/post.sh <<'S'
curl -sS -o /dev/null -w '%{http_code} %{time_total}\n' -H 'x-api-key: agentbox-placeholder' -H 'anthropic-version: 2023-06-01' \
  -H 'content-type: application/json' -d '{"model":"claude-haiku-5-5","max_tokens":16,"messages":[{"role":"user","content":"hi"}]}' \
  http://127.0.0.1:8081/anthropic/v1/messages > /workspace/.dg-tmp 2>&1
mv /workspace/.dg-tmp /workspace/.dg-out
S
  mkdir -p $RS/agentbox-keys.service.d $RS/agentbox-git.service.d $RS/agentboxd.service.d
  for u in agentbox-keys agentbox-git; do printf '[Service]\nEnvironment=SSL_CERT_FILE=%s/units-ca.pem\n' $D > $RS/$u.service.d/50-dial-gate.conf; done
  printf '[Service]\nEnvironment=AGENTBOX_TEST_CLI=sh\n' > $RS/agentboxd.service.d/50-dial-gate.conf
  systemctl daemon-reload
  check "the real units trust the upstreams' certificate and 192.88.96.5's (SSL_CERT_FILE), and agentboxd runs sh tasks" '
    cat $D/ca.pem $D/wrong/ca.pem > $D/units-ca.pem && [ "$(grep -c "BEGIN CERTIFICATE" $D/units-ca.pem)" = 2 ] &&
    systemctl restart agentboxd.service && systemctl is-active -q agentboxd.service'
  check "secret set, on stdin, stores a fake anthropic-api-key and github-token, and restarts agentbox-keys (and agentbox-git if it runs)" '
    { printf dialgate-fake-key-; od -An -N24 -tx1 /dev/urandom | tr -d " \n"; echo; } | $A secret set --name anthropic-api-key | grep -q "\"restarted\":true" &&
    { printf dialgate-fake-token-; od -An -N24 -tx1 /dev/urandom | tr -d " \n"; echo; } | $A secret set --name github-token | grep -q "\"restarted\":true" &&
    systemctl is-active -q agentbox-keys.service'
  check "api.anthropic.com:443 on service.list for keys and api.github.com:443 for git; agent dg, with its copy of the box's own task image" '
    $A egress allow --svc keys --entry api.anthropic.com:443 >/dev/null && $A egress allow --svc git --entry api.github.com:443 >/dev/null &&
    { $A agent add --name dg >/dev/null || $A agent list | grep -q "\"name\":\"dg\",\"active\":true"; } && u=$(id -u ag-dg) &&
    i=0 && until systemctl is-active -q user@$u.service; do i=$((i+1)); [ $i -lt 50 ] || exit 1; sleep 0.2; done
    i=0; until $A status | grep -q "^  agents: .*\"dg\""; do i=$((i+1)); [ $i -lt 600 ] || exit 1; sleep 1; done'
  nft list chain inet agentbox output > $D/output-chain.txt
  ;;

main)
  echo "== refused answers (Appendix B): the box's own addresses and networks, LAN, a second LAN router, private, NAT64- and 6to4-wrapped, 240/4, /etc/hosts"
  mark
  check "a public answer resolves for keys" '[ "$(pres alt.dial.test:443)" = "addrs 192.88.96.2" ] && nft list set inet agentbox keys_dst4 | grep -qF "192.88.96.2 . 443"'
  # an address in DAD has no local route yet, and with no prefix route (as SLAAC gives under a prefix the router marks
  # off-link) the default route carries it: only rootd's own-address check sees it
  sysctl -qw net.ipv6.conf.dgl0.dad_transmits=300
  ip -6 addr add 2600:ffff:95::77/128 dev dgl0 noprefixroute
  check "2600:ffff:95::77 is the box's, still in DAD (tentative), with no prefix route" 'ip -6 -o addr show dev dgl0 | grep " 2600:ffff:95::77/128 " | grep -q tentative'
  check "  ... and the kernel routes it out the default route, through the router" 'ip -6 route get 2600:ffff:95::77 | grep -q "via fe80::64:1 dev dgl0"'
  before=$(nft list table inet agentbox | grep -c ' \. 443')
  for n in own4 ownif slaac dad lan6 offlink gw4 gw6 lan4 nat64 sixto4 nat64own nat64lan e; do
    check "$n.dial.test is refused non_public before any dial" "[ \"\$(pdial $n.dial.test:443)\" = 'refused non_public' ]"
  done
  check "hosts.dial.test, which only /etc/hosts names, is refused no_such_name" '[ "$(pdial hosts.dial.test:443)" = "refused no_such_name" ]'
  check "none of their addresses reached any set" '[ "$(nft list table inet agentbox | grep -c " \. 443")" = "$before" ] && for a in 192.88.95.15 192.88.95.16 $SLAAC 2600:ffff:95::77 2600:ffff:200::99 2600:ffff:201::99 192.88.94.7 2600:ffff:94::7 192.168.1.10 64:ff9b::c0a8:10a 2002:c0a8:10a::1 64:ff9b::c058:5f0f 64:ff9b::c058:6102 240.0.0.1; do ! in_sets "$a . 443" || exit 1; done'
  check "the box's own IPv4 on the default route's interface: the route check (local)" 'den own4.dial.test "192.88.95.15: route_not_unicast"'
  check "the box's own IPv4 on another interface: the route check (local)" 'den ownif.dial.test "192.88.95.16: route_not_unicast"'
  check "the box's own SLAAC IPv6: the route check (local)" 'den slaac.dial.test "$SLAAC: route_not_unicast"'
  check "the box's own IPv6 in DAD: the own-address check" 'den dad.dial.test "2600:ffff:95::77: own_address"'
  check "a LAN host's global IPv6: the route check (on-link, no gateway)" 'den lan6.dial.test "2600:ffff:200::99: route_on_link"'
  check "a LAN host's global IPv6 under the off-link prefix, which the route check passes: the own-prefix check" 'den offlink.dial.test "2600:ffff:201::99: own_prefix"'
  check "an address a second LAN router routes, out of the default route's interface: the route check (another gateway)" 'den gw4.dial.test "192.88.94.7: route_other_gateway"'
  check "  ... and an IPv6 one" 'den gw6.dial.test "2600:ffff:94::7: route_other_gateway"'
  check "192.168.1.10: private4" 'den lan4.dial.test "192.168.1.10: private4"'
  check "NAT64-wrapped 192.168.1.10: nat64_private" 'den nat64.dial.test "64:ff9b::c0a8:10a: nat64_private"'
  check "6to4-wrapped 192.168.1.10: 6to4_private" 'den sixto4.dial.test "2002:c0a8:10a::1: 6to4_private"'
  check "NAT64-wrapped 192.88.95.15, the box's own IPv4: the route check on the IPv4 it carries (local)" 'den nat64own.dial.test "64:ff9b::c058:5f0f: wraps 192.88.95.15 route_not_unicast"'
  check "NAT64-wrapped 192.88.97.2, an on-link IPv4 neighbor: the route check on the IPv4 it carries" 'den nat64lan.dial.test "64:ff9b::c058:6102: wraps 192.88.97.2 route_on_link"'
  check "240.0.0.1: private4" 'den e.dial.test "240.0.0.1: private4"'
  check "resolved never read /etc/hosts for rootd: gate-dns was asked for hosts.dial.test" 'logs dg-dns.service | grep -q "query hosts.dial.test$"'
  ip -6 addr del 2600:ffff:95::77/128 dev dgl0
  check "with that address gone, dad.dial.test resolves: rootd reads the box's addresses at each resolution" '[ "$(pres dad.dial.test:443)" = "addrs 2600:ffff:95::77" ]'

  echo "== the route check's default routes (#451): a backup IPv6 router while the preferred one is down, multipath, nexthop groups"
  mark
  # networkd gives an IPv6 router's default route a metric by the router's preference (512, 1024, 2048), so a LAN with
  # a backup router has two. The kernel sends by the higher one while no router at the lower is usable (find_rr_leaf).
  # Here fe80::64:3, which no host has, takes metric 1 as the preferred router, and the LAN router moves to 2 as the
  # backup. UDP to a public address sends neighbor solicitations to fe80::64:3, which no one answers.
  ip -6 route del default via fe80::64:1 dev dgl0 metric 1
  ip -6 route add default via fe80::64:3 dev dgl0 metric 1
  ip -6 route add default via fe80::64:1 dev dgl0 metric 2
  python3 -c 'import socket; s = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM); [s.sendto(b"x", ("2600:ffff:96::1", 9)) for i in range(3)]'; sleep 5
  check "the preferred router fe80::64:3 answers no neighbor solicitation: its entry failed, and the kernel routes through the backup, fe80::64:1" '
    ip -6 neigh show fe80::64:3 dev dgl0 | grep -q FAILED && ip -6 route get 2600:ffff:96::1 | grep -q "via fe80::64:1 dev dgl0 .*metric 2"'
  check "  ... a public name resolves for keys through the backup router, whose metric is not the lowest" '[ "$(pres pub6.dial.test:443)" = "addrs 2600:ffff:96::1" ]'
  check "  ... and a GET through the dialer reaches it" '[ "$(pget https://pub6.dial.test/)" = "status 200 pinned [2600:ffff:96::1]:443" ]'
  check "  ... while an address a second LAN router routes is still refused (another gateway)" '[ "$(pdial gw6.dial.test:443)" = "refused non_public" ] && den gw6.dial.test "2600:ffff:94::7: route_other_gateway"'
  ip -6 route del default via fe80::64:3 dev dgl0 metric 1; ip -6 route del default via fe80::64:1 dev dgl0 metric 2
  ip -6 neigh del fe80::64:3 dev dgl0 2>/dev/null; ip -6 route add default via fe80::64:1 dev dgl0 metric 1
  # the other forms of a default route, which only unit tests covered: RTA_MULTIPATH, through the LAN router and
  # 192.88.97.253 on the LAN, and routes that name only a nexthop group (nexthop_compat_mode=0: the dump lists no path)
  ip route replace default metric 1 nexthop via 100.127.200.2 dev dgl0 nexthop via 192.88.97.253 dev dgl0
  mark
  check "a multipath IPv4 default route: the dump lists both paths" 'ip route show default | grep -q "nexthop via 192.88.97.253 dev dgl0"'
  check "  ... a public name resolves for keys, and an address a second LAN router routes is still refused (another gateway)" '
    [ "$(pres alt.dial.test:443)" = "addrs 192.88.96.2" ] && [ "$(pdial gw4.dial.test:443)" = "refused non_public" ] && den gw4.dial.test "192.88.94.7: route_other_gateway"'
  cat /proc/sys/net/ipv4/nexthop_compat_mode > $D/nhcompat; sysctl -qw net.ipv4.nexthop_compat_mode=0
  ip nexthop add id 9101 via 100.127.200.2 dev dgl0; ip nexthop add id 9102 via 192.88.97.253 dev dgl0; ip nexthop add id 9100 group 9101/9102
  ip nexthop add id 9201 via fe80::64:1 dev dgl0; ip nexthop add id 9200 group 9201
  ip route del default metric 1; ip route add default nhid 9100 metric 1
  ip -6 route del default via fe80::64:1 dev dgl0 metric 1; ip -6 route add default nhid 9200 metric 1
  mark
  check "default routes that name only a nexthop group, for both families: the dump lists no path of their own" '
    ip route show default | grep -q "^default nhid 9100 " && ! ip route show default | grep -q "nexthop via" && ip -6 route show default | grep -q "^default nhid 9200 "'
  check "  ... public names resolve for keys through the groups' members, over IPv4 and IPv6" '[ "$(pres alt.dial.test:443)" = "addrs 192.88.96.2" ] && [ "$(pres pub6.dial.test:443)" = "addrs 2600:ffff:96::1" ]'
  check "  ... and addresses a second LAN router routes are still refused (another gateway)" '[ "$(pdial gw4.dial.test:443)" = "refused non_public" ] && [ "$(pdial gw6.dial.test:443)" = "refused non_public" ] &&
    den gw4.dial.test "192.88.94.7: route_other_gateway" && den gw6.dial.test "2600:ffff:94::7: route_other_gateway"'
  ip route del default nhid 9100 metric 1; ip -6 route del default nhid 9200 metric 1
  for i in 9100 9200 9101 9102 9201; do ip nexthop del id $i; done; sysctl -qw net.ipv4.nexthop_compat_mode="$(cat $D/nhcompat)"
  ip route add default via 100.127.200.2 dev dgl0 metric 1; ip -6 route add default via fe80::64:1 dev dgl0 metric 1
  check "the plain default routes are back, for both families" 'ip route get 192.88.96.1 | grep -q "via 100.127.200.2 dev dgl0" && ip -6 route get 2600:ffff:96::1 | grep -q "via fe80::64:1 dev dgl0"'

  echo "== a resolve hook's answer (systemd 259, #145)"
  mark
  check "hook.dial.test, which the hook answers with 192.88.96.1, is refused non_public before any dial" '[ "$(pdial hook.dial.test:443)" = "refused non_public" ]'
  check "  ... rootd's detail names the hook" 'den hook.dial.test "from_hook (answers [192.88.96.1])"'
  check "  ... resolved asked the hook, and never asked DNS" 'q=$(logs dg-dns.service); echo "$q" | grep -q " hook hook.dial.test$" && ! echo "$q" | grep -q "query hook.dial.test$"'
  check "  ... and no upstream saw a connection" '! up_log | grep -q "^accept"'
  # #297: the health timer's fwcheck --repair alerts on the gate's hook once, however many runs see it. Both runs below
  # start after the plant: a timer run that one of them joins started seconds ago, and setup planted the hook minutes ago.
  check "fwcheck --repair alerts on the gate's hook: two more health runs name it, and ntfy got one resolve hook alert in all" '
    systemctl start agentbox-health.service && systemctl start agentbox-health.service && sleep 1 &&
    [ "$(journalctl -u agentbox-health.service --since "@$(cat $D/hook-t0)" -o cat | grep -F "ALERT: resolve hooks the box does not expect" | grep -cF "[\"dial-gate\"]")" -ge 2 ] &&
    i=0 && until [ "$(hookalerts)" -ge 1 ]; do i=$((i+1)); [ $i -lt 20 ] || exit 1; sleep 1; done && [ "$(hookalerts)" = 1 ]'
  rm -f $HOOK
  check "with the hook gone, the same name resolves over DNS, and a GET reaches DNS's 192.88.96.2" '[ "$(pget https://hook.dial.test/)" = "status 200 pinned 192.88.96.2:443" ]'
  check "  ... and a health run raises no resolve hook alert, and fwcheck clears the condition" '
    systemctl start agentbox-health.service && mark && systemctl start agentbox-health.service &&
    [ ! -e /run/agentbox-alerts/resolve-hook ] && ! logs agentbox-health.service | grep -F "ALERT: resolve hook" && [ "$(hookalerts)" = 1 ]'

  echo "== pinned dialing: rootd's addresses, in order, and nothing else"
  mark
  check "/etc/hosts gives the system resolver 192.88.96.2 for pub.dial.test, which keys_dst4 lets keys reach" '[ "$(getent hosts pub.dial.test | awk "{print \$1}")" = 192.88.96.2 ] && nft list set inet agentbox keys_dst4 | grep -qF "192.88.96.2 . 443"'
  note "rootd's answer for pub.dial.test: $(pres pub.dial.test:443)"
  k0=$(kd)
  out=$(pget https://pub.dial.test/); at=${out#status 200 pinned }
  check "a GET of https://pub.dial.test/ through the dialer reaches one of rootd's addresses ($at)" 'case $out in "status 200 pinned 192.88.96.1:443"|"status 200 pinned [2600:ffff:96::1]:443") ;; *) exit 1 ;; esac'
  check "  ... with SNI and Host pub.dial.test" 'up_log | grep -qxF "get $at sni=pub.dial.test host=pub.dial.test"'
  check "  ... and nothing reached 192.88.96.2, the /etc/hosts answer" '! up_log | grep -q "192.88.96.2:443"'
  check "  ... and no drop counter that names keys moved: no lookup, no dial outside keys_dst" '[ "$(kd)" = "$k0" ]'
  check "a lookup attempt would show there: the system resolver gives the sandboxed keys user nothing, and the counter moves" '! broker getent ahosts nope.dial.test && [ "$(kd)" -gt "$k0" ]'
  check "an IPv6-only name: the GET goes over IPv6, through keys_dst6" '[ "$(pget https://pub6.dial.test/)" = "status 200 pinned [2600:ffff:96::1]:443" ] && nft list set inet agentbox keys_dst6 | grep -qF "2600:ffff:96::1 . 443"'
  check "two.dial.test: rootd answers 192.88.96.3 (it resets) before 192.88.96.1, and the dialer goes on to 192.88.96.1" '[ "$(pres two.dial.test:443)" = "addrs 192.88.96.3 192.88.96.1" ] && [ "$(pdial two.dial.test:443)" = "connected 192.88.96.1:443" ]'
  check "dead.dial.test (192.88.96.3 resets): failed refused, in under 2 s" 'set -- $(pdial dead.dial.test:443); [ "$1 $2" = "failed refused" ] && [ "$3" -lt 2000 ]'
  check "drop.dial.test (192.88.96.4 drops the SYN): failed timeout, after the 10 s budget and within 11 s" 'set -- $(pdial drop.dial.test:443); [ "$1 $2" = "failed timeout" ] && [ "$3" -ge 9500 ] && [ "$3" -le 11000 ]'
  # an address in no set: dg-answer answers 192.88.96.3, whose port 8443 resets, and keys_dst4 holds only its 443.
  # nft's catch-all drop is a timeout, never EPERM or blocked: TCP resends the SYN it dropped (#290)
  note "SYN retries without a dial budget (git push's libcurl, §6.1): tcp_syn_retries $(sysctl -n net.ipv4.tcp_syn_retries), tcp_syn_linear_timeouts $(sysctl -n net.ipv4.tcp_syn_linear_timeouts)"
  check "root gets 192.88.96.3:8443's reset at once" 'curl -sS --connect-timeout 3 -o /dev/null https://192.88.96.3:8443/; [ $? = 7 ]'
  check "the dialer to 192.88.96.3:8443, in no set: failed timeout after the 10 s budget, and keys' drop counter moved" 'k1=$(kd); set -- $(broker $P dial $D/answer.sock any.dial.test:8443); [ "$1 $2" = "failed timeout" ] && [ "$3" -ge 9500 ] && [ "$3" -le 11000 ] && [ "$(kd)" -gt "$k1" ] && ! in_sets "192.88.96.3 . 8443"'
  check "wrong.dial.test answers 192.88.96.1, whose certificate does not name it: the TLS check fails" 'pget https://wrong.dial.test/ | grep -q "certificate is valid for .*, not wrong.dial.test"'
  check "a redirect is not followed: rootd is never asked for its target" '[ "$(pget https://pub.dial.test/moved)" = redirect ] && ! logs agentbox-rootd.service | grep -q "entry=moved.dial.test"'
  check "the port is part of the entry: pub.dial.test:8443 is refused not_allowlisted" '[ "$(pdial pub.dial.test:8443)" = "refused not_allowlisted" ]'

  echo "== the real units (#296): agentbox-keys for a task, and agentbox-git for remote set, dial only rootd's answers"
  k0=$(kd)
  dgdns -a api.anthropic.com=192.88.96.3,192.88.96.1; mark; r0=$(resets)
  check "rootd answers api.anthropic.com with 192.88.96.3, which resets, then 192.88.96.1" '[ "$(pres api.anthropic.com:443)" = "addrs 192.88.96.3 192.88.96.1" ]'
  check "  ... a task's POST /v1/messages through agentbox-keys gets 200: keys' SYN met .3's reset first, then .1 answered, SNI and Host api.anthropic.com" '
    set -- $(post) && echo "reply $*" && [ "$1" = 200 ] && [ "$(resets)" -gt "$r0" ] && up_log | grep -qxF "post 192.88.96.1:443 sni=api.anthropic.com host=api.anthropic.com"'
  dgdns -a api.anthropic.com=2600:ffff:96::1; mark
  check "an IPv6-only answer: keys reaches [2600:ffff:96::1]:443 over IPv6, through keys_dst6, SNI and Host api.anthropic.com" '
    set -- $(post) && echo "reply $*" && [ "$1" = 200 ] && up_log | grep -qxF "post [2600:ffff:96::1]:443 sni=api.anthropic.com host=api.anthropic.com" &&
    nft list set inet agentbox keys_dst6 | grep -qF "2600:ffff:96::1 . 443"'
  dgdns -a api.anthropic.com=192.88.96.4; mark
  check "192.88.96.4 drops the SYN: 504 KEYS_UPSTREAM{timeout} after the 10 s budget, within 11 s" '
    set -- $(post) && echo "reply $*" && [ "$1" = 504 ] && secs "$2" 9.5 11 && logs agentbox-keys.service | grep -q " code=KEYS_UPSTREAM what=timeout "'
  dgdns -a api.anthropic.com=192.88.96.4,192.88.96.1; mark
  check "192.88.96.4, then 192.88.96.1: the first gets half the budget, and .1 answers 200 after 5 s, within 6 s" '
    set -- $(post) && echo "reply $*" && [ "$1" = 200 ] && secs "$2" 4.5 6 && up_log | grep -qxF "post 192.88.96.1:443 sni=api.anthropic.com host=api.anthropic.com"'
  echo '192.88.96.2 api.anthropic.com # dial.test' >> /etc/hosts
  dgdns -a api.anthropic.com=192.88.96.1; mark
  check "/etc/hosts gives the system resolver 192.88.96.2 for api.anthropic.com, DNS 192.88.96.1: keys reaches .1, and nothing reaches .2" '
    [ "$(getent hosts api.anthropic.com | awk "{print \$1}")" = 192.88.96.2 ] && set -- $(post) && echo "reply $*" && [ "$1" = 200 ] &&
    up_log | grep -qxF "post 192.88.96.1:443 sni=api.anthropic.com host=api.anthropic.com" && ! up_log | grep -q "192.88.96.2:443"'
  sed -i '/ api.anthropic.com /d' /etc/hosts
  dgdns -a api.anthropic.com=192.88.96.5; mark
  check "192.88.96.5's certificate, which keys trusts, names other.dial.test: 502 KEYS_UPSTREAM{unreachable}, and no request reached its handler" '
    set -- $(post) && echo "reply $*" && [ "$1" = 502 ] && logs agentbox-keys.service | grep -q "certificate is valid for other.dial.test, not api.anthropic.com" &&
    logs dg-wrong.service | grep -qx "accept 192.88.96.5:443" && ! logs dg-wrong.service | grep -q "^post "'
  check "  ... and through those six requests no drop counter that names keys moved: no lookup, no dial outside keys_dst" '[ "$(kd)" = "$k0" ]'
  dgdns -a api.github.com=192.88.96.1; mark
  # a redirect the client does not follow is not_found, with GitHub's status and its target (ARCHITECTURE.md §6.3, #472)
  check "agentbox-git follows no redirect: remote set of a repo whose GitHub answer redirects fails not_found, and rootd is never asked for the target" '
    ! $A remote set --id dg-moved --agent dg --project moved --url https://github.com/acme/moved > $D/moved.out 2>&1 && cat $D/moved.out &&
    grep -qF not_found $D/moved.out && grep -qF "GET /repos/acme/moved: 302 Found to https://moved.dial.test/" $D/moved.out &&
    up_log | grep -qxF "get 192.88.96.1:443 sni=api.github.com host=api.github.com" && ! logs agentbox-rootd.service | grep -q "entry=moved.dial.test"'
  ;;

cleanup)
  for n in $NAMES; do $A egress remove --svc keys --entry $n.dial.test:443 >/dev/null 2>&1; done
  $A egress remove --svc keys --entry api.anthropic.com:443 >/dev/null 2>&1; $A egress remove --svc git --entry api.github.com:443 >/dev/null 2>&1
  # agent dg goes too, so a rerun of checks on this box starts from an agent's first task again
  $A agent remove --name dg >/dev/null 2>&1
  systemctl stop dg-dns.service dg-up.service dg-answer.service dg-wrong.service 2>/dev/null
  systemctl reset-failed dg-dns.service dg-up.service dg-answer.service dg-wrong.service 2>/dev/null
  # the units as the release runs them
  rm -f $RS/agentbox-keys.service.d/50-dial-gate.conf $RS/agentbox-git.service.d/50-dial-gate.conf $RS/agentboxd.service.d/50-dial-gate.conf
  systemctl daemon-reload; systemctl restart agentboxd.service agentbox-keys.service; systemctl try-restart agentbox-git.service
  rm -f $HOOK /run/systemd/resolved.conf.d/90-dial-gate.conf; systemctl restart systemd-resolved.service
  ip route del default via 100.127.200.2 dev dgl0 metric 1 2>/dev/null; ip -6 route del default via fe80::64:1 dev dgl0 metric 1 2>/dev/null
  # a main phase that stopped in #451's checks: its nexthops go with dgl0, the sysctl goes back here
  [ ! -e $D/nhcompat ] || sysctl -qw net.ipv4.nexthop_compat_mode="$(cat $D/nhcompat)"
  ip link del dgl0 2>/dev/null; ip link del dgo0 2>/dev/null; ip netns del dg-up 2>/dev/null
  sed -i '/dial.test/d' /etc/hosts
  check "the uplink is the default route again" '[ "$(ip -o route show default | awk "{print \$5; exit}")" = "$(cat $D/uplink)" ]'
  check "agentboxd, agentbox-keys and agentbox-git run with no drop-in of the gate's, and agent dg is removed" '
    ! systemctl cat agentboxd.service agentbox-keys.service agentbox-git.service | grep -q dial-gate && systemctl is-active -q agentboxd.service && systemctl is-active -q agentbox-keys.service &&
    ! $A agent list | grep -q "\"name\":\"dg\",\"active\":true"'
  check "no failed units"                         '[ -z "$(systemctl --failed --no-legend --plain)" ]'
  ;;
esac
echo "fails=$fails"
