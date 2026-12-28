#!/bin/sh
# Phone path gate (PLAN.md row 9-10; ARCHITECTURE.md §2, §5.4; issues #344, #353, #25, #354) on the local QEMU VM, none
# mode, with hack/phone-gate/tailscale standing in for the tailscale CLI: no tailnet, no login, and no keys of anyone's.
#   hack/phone-gate.sh [install|release|serve|passkeys|phone|undo|page ...]   default: install serve passkeys phone undo page
# install  hack/gate.sh none: the unattended install and the release pipeline, so the ntfy front, ntfy's config and
#          rootd's serve check arrive the real way.
# release  installs this checkout as a new release on the running VM with its own install.sh, then runs reconcile,
#          starts the ntfy front's and approvald's sockets and restarts rootd and agentboxd on it, for iterating on a box
#          install made.
# serve    #344. With no tailscale CLI the phone path is off and phone setup refuses; with the stand-in's tailscaled up
#          and an empty serve config it is off too. Setup refuses, writing nothing, with tailscaled down, Tailscale SSH or
#          the web client on, an operator user, MagicDNS or certificates off, a name outside the grammar, and a serve
#          entry that isn't agentbox's. A clean setup writes exactly the two entries, points ntfy's base URL at the box,
#          records it, and phone status says ready; the token and topic it prints are in no journal line, audit record
#          or file but ntfy's user.db. Through the ntfy front, which only root reaches, the phone token reads its topic
#          (the one in alerts.topic), can't publish, and gets 403 on every other topic. The front's unit is a dynamic
#          user with PrivateNetwork=yes, which reaches ntfy's socket and nothing else. Each of 11 tampers (a /x mount, a
#          Text or Path handler, another target, a third port, Funnel, a Service, an operator, Tailscale SSH, the web
#          client, a rename) fails os health with one ALERT phone_serve, and ntfy gets one alert for all 11. Undone, a
#          tamper that served content on the box's name leaves it bad, origin_tainted, naming it, until phone setup
#          runs again, which says to clear the box's website data in the phone's browser (#646); the others, ready.
#          --rotate-token gives a new token and the old one stops working; serve reset gives off. After a reboot setup's
#          state holds: ready, the base URL, the token through the front.
# passkeys #353, approve.sock. PID 1 binds it root:agentbox-approve 0660 in its 0750 dir, for rootd. As uid
#          agentbox-approve, as approvald would, the three calls get their fixed words (pending.get not_found,
#          pending.approve_webauthn refused, passkey.finish of no window no_window). PLAN-G12: pending.approve,
#          pending.list, task.new, passkey.confirm, approver.add, an unknown name, a malformed line and a line of 64 KiB
#          and 1 byte are each bad_request, and the long line ends the connection. rootd.db is unchanged but for the
#          tables rootd's timers refresh, the ALERT approve_method counts in the audit chain add up to the 8 lines, at
#          least a minute apart, and ntfy gets one alert for them all. agentbox-approve can't use rootd-admin.sock, even
#          with agentbox-admin from setpriv --groups, root and nobody can't use approve.sock, and the admin still can.
#          Then registration, after serve, on its stand-in tailscale's ready phone path, with approvald running (a request
#          to its socket starts it) and an approve.sock connection held, and a software authenticator
#          (hack/phone-gate/authn, built here, that sends passkey.finish as approvald would). passkey register stops
#          approvald, ends the held connection, and its URL goes out as an ntfy Click; a finish makes
#          the credential, in probation, which passkey list shows with its AAGUID. The Mac's own agentbox passkey
#          confirm, built from this checkout, with stub git, less, more and vi and a logging ssh-keygen on PATH, shows
#          the AAGUID and createdAt and signs once with the VM key, boxadmin's, and the passkey is confirmed. gate2, a
#          second approver that root adds with a throwaway key, registers an EdDSA passkey: boxadmin's signature over
#          its confirm is refused NOT_FOUND_OR_NOT_OWNED at the claim, and gate2's own confirms it. A second finish
#          contests a window, with one ALERT and one ntfy alert, and its confirm is contested; a finish for :8443 is
#          refused and closes its window; a rootd restart expires an open window; with auditd stopped, register opens
#          no window, a finish still lands, confirm makes no P and revoke changes nothing. revoke and approver remove
#          revoke passkeys. A credential left in probation reads discarded 15 min after its finish, its confirm is
#          no_window, and the timer writes its PASSKEY discarded record.
# phone    #25, phone approvals, after serve, on its stand-in's ready phone path: rootd with its test file.write
#          effect (AGENTBOX_TEST_GATE_EFFECT) and agent ph's app ph (AGENTBOX_TEST_APPS, #746), which its writes name,
#          tasks with no launch and its runner held on request
#          (AGENTBOX_TEST_CLAIM_HOLD); a throwaway approver root adds, whose SSH signatures the stage makes on the box;
#          and the software authenticator, which keeps a passkey's key in a file and approves a row as approvald would
#          (authn assert: pending.get, then pending.approve_webauthn). A tainted task's file.write gets cli_or_phone,
#          and ntfy's alert carries its view link https://<box>/#<id> as its Click; pending.get returns exactly its P, H,
#          text, rpId and the allow list, with no label and tainted true (#31). Assertions for :8443 and :10001 are refused, and so are a probation and a
#          contested passkey's, with ALERT phone_assertion records that count all four, and the row stays as it was;
#          the passkey in probation, once confirmed, approves it, and the effect runs once, its INTENT signed
#          <approver>:pk:<credIdHash> with a webauthn sig, and ntfy gets the settle alert "file.write <id>: executed".
#          PLAN-G3 and G4: a task's repo.push, gh.pr.comment and gh.issue.comment and the humans' passkey.confirm and
#          approver.add rows are not_found to pending.get, and a valid assertion over each H is refused, each row keeping
#          its state, nonce and signer with no INTENT, with ALERT phone_ineligible records that count all five; then an
#          SSH signature approves the push, held before its claim, which a human denies, so no push leaves. PLAN-G8's
#          passkey half: passkey revoke after a held phone approval leaves it denied STALE:signer_revoked, no INTENT, and
#          the released runner claims nothing. PLAN-G7 through the phone: an approved row and an expired one are
#          approval_stale to the phone and to an SSH signature, unchanged. While the stand-in reports a second handler
#          on :443, pending.get is not_found and the phone's approval refused, and an SSH signature still approves;
#          undone, the path stays bad, origin_tainted, until phone setup runs again (#646).
# undo     #360, v5.3 B-G3's phone half, after serve, on its stand-in's ready phone path: rootd starting tasks with no
#          launch, which still take their start snapshots, and a new agent's tasks, whose writes the stage makes as it;
#          a throwaway approver root adds, whose SSH signatures the stage makes on the box, with a passkey of the
#          software authenticator it confirms. agentbox task undo of a task whose start snapshot is clean, and of one
#          whose snapshot is tainted, each make a P that approve.sock's pending.get calls not_found, and that a valid
#          assertion over its H is refused for, the row as it was, with no INTENT and ALERT phone_ineligible records
#          that count both. Then an SSH signature approves each, and its restore runs: what the task wrote is gone,
#          and after the tainted one the workspace is tainted, at a new epoch.
# memory   #965, shared memory and the clear, after serve, set up as undo is: the release of one fact, the purge of another and the clear of
#          a workspace wait. For each of them approve.sock's pending.get says not_found, and a valid assertion over its H is refused, the
#          row as it was, with no INTENT and ALERT phone_ineligible records that count all three. No message of ntfy names one or links
#          to it. Then an SSH signature releases the fact. The same passkey approves a clean task's restore, whose message has a link.
# page     #354, the review page, after serve, through a browser: pinned Chrome for Testing on the Mac (downloaded once
#          beside the ISOs and checked against its SHA-256), headless, driven over a DevTools pipe by
#          hack/phone-gate/cdp, with a virtual authenticator as its passkey. On the box, hack/phone-gate/front stands in
#          for tailscaled's HTTPS front: as root, it serves https://<box>/ as the stand-in tailscale's serve.json says,
#          with a certificate it makes, whose key Chrome takes; an SSH tunnel on the Mac's loopback is the box's name, and
#          no other name resolves. Only uid 0 reaches 43100. Registration through the page makes the browser's passkey,
#          in probation, which the Mac's agentbox passkey confirm confirms. The page shows a task's file.write as
#          render.Single's lines, and its one button approves it: the effect runs once, signed boxadmin:pk:<credIdHash>,
#          by approvald under its unit, on its inherited 43100 listener, with only lo in its network namespace. A
#          file.write holding <img onerror>, <script>, a markdown link, ESC/CSI and U+202E shows as render.Single's lines,
#          FLAGGED; no img, a or iframe element, no request for /canary, and innerHTML throws under Trusted Types.
#          PLAN-G14: with an assertion held in the browser, the stand-in gains /x, a hostile page; the held assertion and
#          the hostile page's own one, at the exact origin, are refused, /api/get is not_found, and P2 stays pending with
#          an ALERT phone_serve; the Mac's agentbox approve signs it. With /x gone the path stays bad, origin_tainted,
#          and approvald answers the worker's script URL with a worker that unregisters itself (#646): the hostile
#          worker, which answers navigations itself, serves its page for the box's link to P3, and its own approval of
#          P3 is refused; the browser's update check then removes it, and after phone setup, which says to clear the
#          box's website data, the page approves P3.
# PASS/FAIL lines go to .vm/phone-gate.txt, command output to .vm/phone-gate.log; exit 1 on any FAIL. Neither file
# gets the token: the checks read it on the VM. AGENTBOX_VM_ID and AGENTBOX_ISO_DIR pass through to vm.sh and gate.sh.
# Test VMs only (password "x").
set -eu
ROOT=$(cd "$(dirname "$0")/.." && pwd)
cd "$ROOT"
VM="$ROOT/.vm"
[ $# -gt 0 ] || set -- install serve passkeys phone undo memory page
OUT="$VM/phone-gate.txt" LOG="$VM/phone-gate.log"
A=/var/lib/agentbox/current/bin/agentbox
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
settle() { echo '[ "$(timeout 600 systemctl is-system-running --wait)" = running ] || systemctl --failed --no-pager' | root >>"$LOG" 2>&1 || :; }
up() { running || { hack/vm.sh boot >>"$LOG" 2>&1 & }; wait_boot none 900 || die "no SSH (see $VM/boot-*.log)"; settle; }
# guest: stdin is a check block for the VM, after lib.sh; its PASS/FAIL lines land in OUT, a missing "fails=" is a FAIL
guest() {
  { cat hack/phone-gate/lib.sh; cat; } | root >"$VM/guest.out" 2>>"$LOG" || :
  while IFS= read -r l; do case $l in PASS*|FAIL*) log "$l" ;; *) printf '%s\n' "$l" >>"$LOG" ;; esac; done <"$VM/guest.out"
  grep -q '^fails=' "$VM/guest.out" || log "FAIL the check block on the VM did not finish (see $LOG)"
}
# hcheck, standin, guestbin, laptop, mac, confirm, lapprove and the browser: the Mac's half, app-gate.sh's too
# shellcheck source=hack/phone-gate/host.sh
. hack/phone-gate/host.sh

for s; do case $s in
install)
  hack/gate.sh none >>"$LOG" 2>&1 || die "hack/gate.sh none failed; see $VM/gate-none.txt"
  log "PASS install: hack/gate.sh none (install, release pipeline, firstboot, no failed units)" ;;
release)
  up
  V=0.0.2-dev$(date +%s)
  R=$(mktemp -d "$VM/rel.XXXXXX")
  make -s release VERSION="$V" MINISIGN_KEY="$VM/keys/minisign.key" DIST="$R" >/dev/null
  hack/vm.sh ssh 'rm -rf /tmp/rel && mkdir /tmp/rel && tar -xz -C /tmp/rel' < "$R/agentbox-$V.tgz"
  rm -rf "$R"
  # install.sh only enables: run the new reconcile (ntfy's config), start the new socket, restart the daemons on the new binary
  echo "sh /tmp/rel/install.sh --from-firstboot && $A reconcile && systemctl start agentbox-ntfy-front.socket agentbox-rootd-approve.socket agentbox-approvald.socket && systemctl restart agentbox-rootd.service agentboxd.service ntfy.service" |
    root >>"$LOG" 2>&1 || die "install.sh $V failed; see $LOG"
  log "installed release $V" ;;
serve)
  up
  CHECKED=1
  # a box an earlier serve run used goes back to no tailscale CLI and no phone record; reconcile rewrites server.yml
  root >>"$LOG" 2>&1 <<'EOF' || die "could not reset the box for the serve checks"
set -e
rm -rf /var/lib/agentbox/test-tailscale /var/lib/agentbox/control/phone.json /etc/systemd/system/agentbox-rootd.service.d/90-phone-gate.conf
systemctl daemon-reload && systemctl restart agentbox-rootd.service && /var/lib/agentbox/current/bin/agentbox reconcile
EOF
  guest <<'EOF'
no_health_timer
check "#344 no tailscale CLI on the box" '[ ! -e /usr/bin/tailscale ] && [ ! -e $TS ]'
check "  ... phone status says off: no tailscale CLI" '[ "$(state)" = "off " ] && $A phone status | grep -q "no tailscale CLI at /usr/bin/tailscale"'
check "  ... os health passes it" 'healthy'
check "  ... phone setup refuses, naming the missing CLI" '! $A phone setup >$G/s.out 2>&1 && grep -q "no tailscale CLI" $G/s.out'
echo "fails=$fails"
EOF
  standin
  guest <<'EOF'
no_health_timer
check "#344 the stand-in's tailscaled runs, with an empty serve config: off" '[ "$(state)" = "off " ] && $A phone status | grep -q "the serve config is empty"'
check "  ... rootd logged the start check" 'journalctl -u agentbox-rootd -b -o cat | grep -q "phone: off "'
cp /etc/ntfy/server.yml $G/server.yml.0
# refuse NAME WANT: with the change just made, phone setup refuses naming WANT, and writes nothing
refuse() {
  want=$2; cp $TS/serve.json $G/serve.0
  check "#344 setup refuses, writing nothing: $1" '! $A phone setup >$G/s.out 2>&1; cat $G/s.out; err $G/s.out | grep -qF "$want" && [ ! -e $TS/calls ] &&
    cmp $TS/serve.json $G/serve.0 && [ ! -e $M/control/phone.json ] && cmp /etc/ntfy/server.yml $G/server.yml.0 && ! grep -rqF phone.setup $M/audit'
  for f in status prefs serve; do cp $TS/$f.ok $TS/$f.json; done; rm -f $TS/down
}
touch $TS/down; refuse "tailscaled not running" "tailscaled is not running"
tsed prefs.json 'm["RunSSH"] = True'; refuse "Tailscale SSH on" "Tailscale SSH is on"
tsed prefs.json 'm["RunWebClient"] = True'; refuse "the web client on" "web client is on"
tsed prefs.json 'm["OperatorUser"] = "boxadmin"'; refuse "an operator user" "operator user"
tsed status.json 'm["CurrentTailnet"]["MagicDNSEnabled"] = False'; refuse "MagicDNS off" "MagicDNS is off"
tsed status.json 'm["CertDomains"] = []'; refuse "certificates off" "HTTPS certificates are off"
tsed status.json 'm["Self"]["DNSName"] = "agentbox.example.com."'; refuse "a name outside the grammar" "is not <name>.<tailnet>.ts.net"
tsed serve.json 'm.update({"TCP": {"10443": {"HTTPS": True}}, "Web": {B + ":10443": {"Handlers": {"/": {"Proxy": "http://127.0.0.1:45001"}}}}})'
refuse "another serve entry" "more than agentbox's own entries"
NT0=$(systemctl show -P ActiveEnterTimestampMonotonic ntfy)
check "#344 a clean setup succeeds" '$A phone setup >$G/setup.out 2>&1'
TOK=$(sed -n 's/^token:  //p' $G/setup.out) TOPIC=$(sed -n 's/^topic:  //p' $G/setup.out)
check "  ... it prints a token and the box's alert topic, the one in alerts.topic" 'echo "$TOK" | grep -Eqx "tk_[0-9a-z]{29}" && [ "$TOPIC" = "$(cat $M/control/ntfy/alerts.topic)" ] &&
  grep -qx "server: https://$BOX:8443" $G/setup.out'
rm -f $G/setup.out # it holds the token, which the file check below must find nowhere
check "  ... it wrote exactly the two serve entries" '[ "$(cat $TS/calls)" = "serve --bg --yes --https=443 http://127.0.0.1:43100
serve --bg --yes --https=8443 http://127.0.0.1:43200" ]'
check "  ... the serve config is exactly approvald on 443 and the ntfy front on 8443" 'serve_exact'
check "  ... control/phone.json records the box, root-only" '[ "$(cat $M/control/phone.json)" = "{\"box\":\"$BOX\"}" ] && [ "$(stat -c %U:%a $M/control/phone.json)" = root:600 ]'
check "  ... ntfy's base URL is the box's :8443, and ntfy restarted on it" 'grep -qx "base-url: \"https://$BOX:8443\"" /etc/ntfy/server.yml &&
  systemctl is-active -q ntfy && [ "$(systemctl show -P ActiveEnterTimestampMonotonic ntfy)" -gt "$NT0" ]'
check "  ... phone status says ready on the box, and os health passes" '[ "$(state)" = "ready " ] && $A phone status | grep -qF "\"box\":\"$BOX\"" && healthy'
check "  ... audit holds its INTENT and its RESULT with the box" 'grep -rqF "\"phone.setup\"" $M/audit && grep -rqF "\"box\":\"$BOX\"" $M/audit'
check "#344 the token and the topic are in no journal line, audit record or file but ntfy's user.db" '[ -n "$TOK" ] && [ -n "$TOPIC" ] &&
  ! journalctl -b -o cat | grep -qF "$TOK" && ! journalctl -b -o cat -u agentbox-rootd -u agentbox-health -u agentbox-reconcile | grep -qF "$TOPIC" &&
  ! grep -rqF "$TOPIC" $M/audit && [ -z "$(grep -rlF --devices=skip "$TOK" /etc /var/lib/agentbox /run /var/log /root /home /tmp /var/tmp)" ] &&
  grep -qF "$TOK" /var/lib/ntfy/user.db && [ "$(phone_token)" = "$TOK" ]'
NT=$(cat $M/control/ntfy/notify.token)
curl -s -o /dev/null -m 10 --unix-socket /run/ntfy/ntfy.sock -H "Authorization: Bearer $NT" -d gate-phone-alert "http://localhost/$TOPIC"
check "#344 through the front, the phone token reads its topic, alerts and all" '[ "$(c -H "Authorization: Bearer $TOK" "$FRONT/$TOPIC/json?poll=1")" = 200 ] &&
  curl -s -m 10 -H "Authorization: Bearer $TOK" "$FRONT/$TOPIC/json?poll=1" | grep -q gate-phone-alert'
check "  ... it can't publish there (403)" '[ "$(c -H "Authorization: Bearer $TOK" -d x "$FRONT/$TOPIC")" = 403 ]'
check "  ... it gets 403 on every other topic: another alert topic, agentbox-gate, other" 'for tp in agentbox-alerts-AAAAAAAAAAAAAAAAAAAAAAAAAA agentbox-gate other; do
  [ "$(c -H "Authorization: Bearer $TOK" "$FRONT/$tp/json?poll=1")" = 403 ] && [ "$(c -H "Authorization: Bearer $TOK" -d x "$FRONT/$tp")" = 403 ] || exit 1; done'
check "  ... with no token, its topic gets 403" '[ "$(c "$FRONT/$TOPIC/json?poll=1")" = 403 ]'
check "#344 the front serves root only: nobody can't connect" '! runuser -u nobody -- curl -s -m 5 -o /dev/null $FRONT/v1/health'
check "#344 the front's unit: a dynamic user, PrivateNetwork=yes" '[ "$(systemctl show -P DynamicUser agentbox-ntfy-front.service)" = yes ] &&
  [ "$(systemctl show -P PrivateNetwork agentbox-ntfy-front.service)" = yes ] && systemctl is-active -q agentbox-ntfy-front.service'
check "  ... it reaches only ntfy's socket: lo alone, no route out, rootd-admin.sock refused, ntfy.sock taken" 'front_ns && echo "front pid $p uid $u gid $g" &&
  [ "$(nsenter -t $p -n ip -o link | awk "{print \$2}")" = "lo:" ] &&
  ! as_front python3 -c "import socket; socket.create_connection((\"1.1.1.1\", 443), timeout=3)" &&
  ! as_front python3 -c "import socket; socket.socket(socket.AF_UNIX).connect(\"/run/agentbox-rootd/rootd-admin.sock\")" &&
  as_front python3 -c "import socket; socket.socket(socket.AF_UNIX).connect(\"/run/ntfy/ntfy.sock\")"'
# tamper NAME REASON FILE CODE: the tamper fails os health with one ALERT phone_serve naming REASON; undone, ready. A
# tamper that serves content on the box's name, undone, is bad origin_tainted, naming it, until phone setup runs
# again, which says to clear the box's website data in the phone's browser (#646). The ALERTs count from a journal
# cursor taken first: a whole-second --since could take in the one before it.
TA=$(date +%s)
tamper() {
  reason=$2; cur=$(journalctl -u agentbox-rootd -n 1 -o cat --show-cursor | sed -n "s/^-- cursor: //p"); tsed "$3" "$4"
  check "#344 tamper, $1: os health fails on it" '! healthy && grep -qF "health: phone: the Tailscale serve config failed its check ($reason)" $G/h.err'
  check "#344   ... phone status says bad ($reason)" '[ "$(state)" = "bad $reason" ]'
  check "#344   ... one ALERT phone_serve" '[ -n "$cur" ] && [ "$(journalctl -u agentbox-rootd --after-cursor "$cur" -o cat | grep -c "ALERT phone_serve: $reason: ")" = 1 ]'
  for f in status prefs serve; do cp $G/$f.ready $TS/$f.json; done
  case $reason in
  mount|handler|target|funnel|service)
    check "#646   ... undone: bad origin_tainted, naming it, and os health fails" '[ "$(state)" = "bad origin_tainted" ] &&
      $A phone status 2>/dev/null | grep -qF "($reason: " && ! healthy'
    check "#646   ... phone setup again: ready, and it says to clear the box's website data in the phone's browser" '$A phone setup >$G/t.out 2>&1 &&
      grep -qF "clear the website data of https://$BOX in its browser" $G/t.out && [ "$(state)" = "ready " ]'
    : > $G/t.out ;; # it held the token
  *) check "#344   ... undone: ready again" '[ "$(state)" = "ready " ]' ;;
  esac
}
for f in status prefs serve; do cp $TS/$f.json $G/$f.ready; done
tamper "a /x mount on 443" mount serve.json 'm["Web"][B + ":443"]["Handlers"]["/x"] = {"Proxy": "http://127.0.0.1:43100"}'
tamper "a Text handler" handler serve.json 'm["Web"][B + ":443"]["Handlers"]["/"] = {"Text": "hello"}'
tamper "a Path handler" handler serve.json 'm["Web"][B + ":443"]["Handlers"]["/"] = {"Path": "/srv"}'
tamper "another target" target serve.json 'm["Web"][B + ":443"]["Handlers"]["/"]["Proxy"] = "http://127.0.0.1:45001"'
tamper "a third port" port serve.json 'm["TCP"]["10443"] = {"HTTPS": True}; m["Web"][B + ":10443"] = {"Handlers": {"/": {"Proxy": "http://127.0.0.1:45001"}}}'
tamper "Funnel" funnel serve.json 'm["AllowFunnel"] = {B + ":443": True}'
tamper "a Service" service serve.json 'm["Services"] = {"svc:gate": {"TCP": {"443": {"HTTPS": True}}}}'
tamper "an operator" operator prefs.json 'm["OperatorUser"] = "boxadmin"'
tamper "Tailscale SSH on" ssh prefs.json 'm["RunSSH"] = True'
tamper "the web client on" webclient prefs.json 'm["RunWebClient"] = True'
tamper "a rename" renamed status.json 'm["Self"]["DNSName"] = "renamed.tail1234.ts.net."; m["CertDomains"] = ["renamed.tail1234.ts.net"]'
check "#344 ntfy got one phone alert for the 11 tampers: one an hour" 'for i in $(seq 30); do [ "$(phone_alerts $TA)" -ge 1 ] && break; sleep 1; done; [ "$(phone_alerts $TA)" = 1 ]'
OLD=$TOK
check "#344 phone setup --rotate-token gives a new token, and the old one stops working" '$A phone setup --rotate-token >$G/setup2.out 2>&1 &&
  TOK=$(sed -n "s/^token:  //p" $G/setup2.out) && [ -n "$TOK" ] && [ "$TOK" != "$OLD" ] && [ "$(phone_token)" = "$TOK" ] &&
  [ "$(c -H "Authorization: Bearer $TOK" "$FRONT/$TOPIC/json?poll=1")" = 200 ] &&
  case $(c -H "Authorization: Bearer $OLD" "$FRONT/$TOPIC/json?poll=1") in 401|403) ;; *) exit 1 ;; esac'
check "#344 tailscale serve reset: phone status says off, and os health passes" '$TS/tailscale serve reset && [ "$(state)" = "off " ] && healthy'
check "  ... setup again: ready, with the token it had" 'T=$(phone_token) && $A phone setup >$G/setup3.out 2>&1 && [ "$(state)" = "ready " ] &&
  [ "$(sed -n "s/^token:  //p" $G/setup3.out)" = "$T" ]'
rm -f $G/*.out
systemctl start agentbox-health.timer
check "no failed units" '[ -z "$(systemctl --failed --no-legend --plain)" ]'
echo "fails=$fails"
EOF
  old=$(bootid)
  echo 'systemctl reboot' | root >/dev/null 2>&1 || :
  wait_boot "$old" 900 || die "no SSH after the reboot"
  settle
  guest <<'EOF'
no_health_timer
TOK=$(phone_token) TOPIC=$(cat $M/control/ntfy/alerts.topic)
check "after a reboot: #344 phone status says ready on the box" '[ "$(state)" = "ready " ]'
check "  ... reconcile ran and kept ntfy's base URL on the box" 'systemctl is-active -q agentbox-reconcile.service && grep -qx "base-url: \"https://$BOX:8443\"" /etc/ntfy/server.yml'
check "  ... the phone token still reads its topic through the front, and still can't publish" '[ -n "$TOK" ] &&
  [ "$(c -H "Authorization: Bearer $TOK" "$FRONT/$TOPIC/json?poll=1")" = 200 ] && [ "$(c -H "Authorization: Bearer $TOK" -d x "$FRONT/$TOPIC")" = 403 ]'
check "  ... the front: sockets check passes, and its unit is a dynamic user with PrivateNetwork=yes" '$A sockets check &&
  [ "$(systemctl show -P DynamicUser agentbox-ntfy-front.service)" = yes ] && [ "$(systemctl show -P PrivateNetwork agentbox-ntfy-front.service)" = yes ]'
check "  ... os health passes; no unit failed" 'healthy && [ -z "$(systemctl --failed --no-legend --plain)" ]'
systemctl start agentbox-health.timer
echo "fails=$fails"
EOF
  echo 'systemctl poweroff' | root >/dev/null 2>&1 || :
  while running; do sleep 2; done ;; # a gate run next on this disk must not find the box still shutting down
passkeys)
  up
  CHECKED=1
  guest <<'EOF'
no_health_timer
P=pnd_01M90Q8680Y1Y2C05BDH67YDBZ R=reg_01M90Q8680Y1Y2C05BDH67YDC0 Z50=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
check "#353 PID 1 binds approve.sock root:agentbox-approve 0660 in its 0750 dir, and rootd has it" '[ "$(stat -c %U:%G:%a $APPROVE)" = root:agentbox-approve:660 ] &&
  [ "$(stat -c %U:%G:%a ${APPROVE%/*})" = root:agentbox-approve:750 ] && systemctl is-active -q agentbox-rootd-approve.socket &&
  ss -Hxlp | grep -F " $APPROVE " | grep -q "pid=$(systemctl show -P MainPID agentbox-rootd.service)," && $A sockets check'
check "  ... agentbox-approve is in no group but its own" '[ "$(id -Gn agentbox-approve)" = agentbox-approve ]'
outbox_empty
dbstate > $G/db.0
TM=$(($(date +%s) * 1000)) T0=$(date +%s)
cat > $G/good <<L
{"op":"pending.get","id":"$P"}
{"op":"pending.approve_webauthn","id":"$P","assertion":{"credentialId":"AQID","authenticatorData":"$Z50","clientDataJSON":"e30","signature":"AQID"}}
{"op":"passkey.finish","regId":"$R","response":{"clientDataJSON":"e30","attestationObject":"oA"}}
L
printf '%s\n' '{"ok":false,"reason":"not_found"}' '{"ok":false,"reason":"refused"}' '{"ok":false,"reason":"no_window"}' > $G/good.want
check "#353 as agentbox-approve, the three calls get their fixed words: not_found, refused, no_window" 'approve $G/good > $G/good.out; cat $G/good.out; cmp $G/good.out $G/good.want'
cat > $G/bad <<L
{"op":"pending.approve","id":"$P","sig":"-----BEGIN SSH SIGNATURE-----"}
{"op":"pending.list"}
{"op":"task.new","agent":"claude","prompt":"x"}
{"op":"passkey.confirm","args":{"regId":"$R"}}
{"op":"approver.add","args":{"name":"evil","sshPub":"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIA"}}
{"op":"no.such.call"}
{"op":"pending.get","id":
@long
{"op":"pending.get","id":"$P"}
L
for i in 1 2 3 4 5 6 7 8; do echo '{"ok":false,"reason":"bad_request"}'; done > $G/bad8.want
{ cat $G/bad8.want; echo closed; } > $G/bad.want
check "PLAN-G12 pending.approve, pending.list, task.new, passkey.confirm, approver.add, an unknown name, a malformed line and 64 KiB + 1 are each bad_request" \
  'approve $G/bad > $G/bad.out; cat $G/bad.out; head -n 8 $G/bad.out | cmp - $G/bad8.want'
check "  ... and the long line ends the connection: the line after it gets no reply" 'cmp $G/bad.out $G/bad.want'
# sum: the counts of the ALERT approve_method records since TM
sum() { alerts_since $TM approve_method | python3 -c 'import json, sys; print(sum(json.loads(l)["count"] for l in sys.stdin))'; }
check "  ... the ALERT approve_method counts add up to the 8 lines; the first names pending.approve, the rest no method" 'for i in $(seq 40); do
  [ "$(sum)" -ge 8 ] && break; sleep 5; done; alerts_since $TM approve_method > $G/alerts; cat $G/alerts; python3 - $G/alerts <<PY
import json, sys
a = [json.loads(l) for l in open(sys.argv[1])]
sys.exit(not (sum(r["count"] for r in a) == 8 and a[0].get("method") == "pending.approve" and all("method" not in r for r in a[1:])))
PY'
check "  ... at least 60 s apart" 'python3 - $TM <<PY
import glob, json, sys
t = []
for f in sorted(glob.glob("/var/lib/agentbox/audit/seg-*.jsonl")):
    for l in open(f, errors="replace"):
        try:
            r = json.loads(l)
        except ValueError:
            continue
        if r.get("type") == "ALERT" and r.get("body", {}).get("reason") == "approve_method" and r["ts_wall"] >= int(sys.argv[1]):
            t.append(r["ts_wall"])
print(t)
sys.exit(not (len(t) >= 2 and all(b - a >= 60000 for a, b in zip(t, t[1:]))))
PY'
check "  ... ntfy got one alert for them all" 'for i in $(seq 30); do [ "$(ntfy_titled $T0 "agentbox: approvald")" -ge 1 ] && break; sleep 1; done
  [ "$(ntfy_titled $T0 "agentbox: approvald")" = 1 ]'
check "  ... rootd.db is unchanged, but for set_elements and clock, which rootd's timers refresh" 'outbox_empty && dbstate > $G/db.1 && diff $G/db.0 $G/db.1'
echo '{"op":"pending.list"}' > $G/list
check "PLAN-G12 agentbox-approve can't use rootd-admin.sock, even with agentbox-admin from setpriv --groups" 'cur=$(journalctl -u agentbox-rootd -n 1 -o cat --show-cursor | sed -n "s/^-- cursor: //p")
  [ "$(setpriv --reuid=agentbox-approve --regid=agentbox-approve --groups=agentbox-admin python3 $G/say.py /run/agentbox-rootd/rootd-admin.sock < $G/list)" = closed ] &&
  journalctl -u agentbox-rootd --after-cursor "$cur" -o cat | grep -q "admin: refused peer uid=$(id -u agentbox-approve) "'
check "  ... nor can root use approve.sock, and nobody can't reach it" '[ "$(say $APPROVE $G/good)" = closed ] &&
  ! runuser -u nobody -- python3 $G/say.py $APPROVE < $G/good'
check "  ... while the admin still runs pending list" 'runuser -u boxadmin -- $A pending list | grep -qF "\"ok\":true"'
echo "fails=$fails"
EOF
  # registration: the software authenticator for the VM, the Mac's own CLI, its ssh config with the VM key, gate2's key
  laptop
  guestbin authn
  ssh-keygen -q -t ed25519 -N "" -C phone-gate-gate2 -f "$L/gate2" < /dev/null
  guest <<'EOF'
no_health_timer
install -m 0755 /tmp/authn $G/authn
curl -s -m 10 -o /dev/null http://127.0.0.1:43100/ # a request starts approvald from its socket (#354)
cat > $G/hold.py <<'PY'
import socket
s = socket.socket(socket.AF_UNIX)
s.connect("/run/agentbox-rootd-approve/approve.sock")
print("open", flush=True)
s.recv(1)
print("closed", flush=True)
PY
setpriv --reuid=agentbox-approve --regid=agentbox-approve --clear-groups python3 $G/hold.py > $G/hold.out 2>&1 &
for i in $(seq 50); do grep -q open $G/hold.out && break; sleep 0.1; done
check "#353 approvald runs as agentbox-approve, and an approve.sock connection is held" '[ "$(systemctl show -P User agentbox-approvald)" = agentbox-approve ] &&
  systemctl is-active -q agentbox-approvald && [ "$(cat $G/hold.out)" = open ]'
T0=$(date +%s)
check "#353 passkey register --name boxadmin opens a window; its URL is https://<box>/#reg=…&c=…&u=…&n=boxadmin" '$A passkey register --name boxadmin > $G/reg1.json &&
  cat $G/reg1.json && field $G/reg1.json url | grep -Eqx "https://$BOX/#reg=reg_[0-9A-Z]{26}&c=[A-Za-z0-9_-]{43}&u=[A-Za-z0-9_-]{22}&n=boxadmin"'
check "  ... it stopped approvald, whose cgroup is empty, and ended the held connection" '! systemctl is-active -q agentbox-approvald &&
  cg_empty agentbox-approvald.service && for i in $(seq 50); do grep -q closed $G/hold.out && break; sleep 0.1; done && [ "$(cat $G/hold.out)" = "open
closed" ]'
check "  ... and ntfy got its alert, with the URL as its Click" 'for i in $(seq 30); do [ "$(ntfy_titled $T0 "agentbox: passkey registration")" -ge 1 ] && break; sleep 1; done
  python3 - "$(field $G/reg1.json url)" <<PY
import sqlite3, sys
t = open("/var/lib/agentbox/control/ntfy/alerts.topic").read().strip()
r = sqlite3.connect("file:/var/lib/ntfy/cache.db?mode=ro", uri=True).execute("select click from messages where topic = ? and title = ?",
                                                                              (t, "agentbox: passkey registration")).fetchall()
print(r)
sys.exit(not (len(r) == 1 and r[0][0] == sys.argv[1]))
PY'
R1=$(field $G/reg1.json regId)
check "#353 the software authenticator's finish makes the credential, in probation" '[ "$(fin "$(field $G/reg1.json url)")" = "{\"ok\":true,\"state\":\"probation\"}" ]'
check "  ... passkey list shows it, of boxadmin, with the authenticator's AAGUID, unconfirmed and unrevoked" '$A passkey list | tee $G/list1.json &&
  python3 - $G/list1.json $R1 <<PY
import json, sys
k = [p for p in json.load(open(sys.argv[1]))["passkeys"] if p["id"] == sys.argv[2]]
sys.exit(not (len(k) == 1 and k[0]["approver"] == "boxadmin" and k[0]["state"] == "probation" and k[0]["aaguid"] == "ea9b8d66-4d01-1d21-3ce4-b6b48cb575d4"
              and k[0]["confirmed_at"] is None and k[0]["revoked_at"] is None and len(k[0]) == 8))
PY'
check "  ... with its PASSKEY probation record" '[ "$(pkrec $R1 probation)" = 1 ]'
# the credential the 15 min check discards, made now
$A passkey register --name boxadmin > $G/regd.json && fin "$(field $G/regd.json url)" > $G/regd.out
RD=$(field $G/regd.json regId)
check "#353 a second window's finish, left in probation for the 15 min check" '[ "$(cat $G/regd.out)" = "{\"ok\":true,\"state\":\"probation\"}" ]'
echo "REG1 $R1"
echo "REGD $RD"
echo "CREATED1 $(created $R1)"
echo "CREATEDD $(created $RD)"
echo "fails=$fails"
EOF
  R1=$(sed -n 's/^REG1 //p' "$VM/guest.out") RD=$(sed -n 's/^REGD //p' "$VM/guest.out")
  C1=$(sed -n 's/^CREATED1 //p' "$VM/guest.out") CD=$(sed -n 's/^CREATEDD //p' "$VM/guest.out")
  [ -n "$R1" ] && [ -n "$C1" ] && [ -n "$CD" ] || die "no credential to confirm; see $LOG"
  confirm c1 "$VM/id_vm" "$R1" || :
  hcheck "#353 the Mac's agentbox passkey confirm shows the AAGUID and createdAt, and signs once with the VM key, boxadmin's" sh -c "
    [ \"\$(cat '$L/c1.rc')\" = 0 ] && grep -qx 'bound aaguid: ea9b8d66-4d01-1d21-3ce4-b6b48cb575d4' '$L/c1.out' && grep -qx 'bound createdAt: $C1' '$L/c1.out' &&
    grep -q ': approved; ssh pgbox /var/lib/agentbox/current/bin/agentbox pending get --id pnd_' '$L/c1.out' && [ \"\$(wc -l < '$L/keygen')\" -eq 1 ]"
  { echo "R1=$R1 GATE2='$(cat "$L/gate2.pub")'"; cat <<'EOF'; } | guest
no_health_timer
check "#353 once the box ran it, boxadmin's passkey is confirmed, with its confirmed_at" 'for i in $(seq 50); do [ "$(pstate $R1)" = confirmed ] && break; sleep 0.3; done
  [ "$(pstate $R1)" = confirmed ] && $A passkey list | grep -q "\"id\":\"$R1\",\"approver\":\"boxadmin\",\"state\":\"confirmed\",\"aaguid\":\"[0-9a-f-]*\",\"created_at\":[0-9]*,\"confirmed_at\":[0-9]"'
$A approver add --name gate2 --pub "$GATE2" > $G/gate2.json; cat $G/gate2.json
check "#353 a second approver, gate2, that root added; passkey register and an EdDSA finish make its passkey" 'grep -q "\"ok\":true" $G/gate2.json &&
  $A passkey register --name gate2 > $G/reg2.json && [ "$(fin -alg eddsa "$(field $G/reg2.json url)")" = "{\"ok\":true,\"state\":\"probation\"}" ]'
echo "REG2 $(field $G/reg2.json regId)"
echo "fails=$fails"
EOF
  R2=$(sed -n 's/^REG2 //p' "$VM/guest.out")
  [ -n "$R2" ] || die "no second passkey; see $LOG"
  confirm c2 "$VM/id_vm" "$R2" || :
  P2=$(sed -n 's/.*\(pnd_[0-9A-Z]\{26\}\): approved; .*/\1/p' "$L/c2.out" | tail -n 1)
  hcheck "#353 boxadmin's signature over gate2's passkey's confirm is approved at commit" sh -c "[ \"\$(cat '$L/c2.rc')\" = 0 ] && [ -n '$P2' ]"
  { echo "R1=$R1 R2=$R2 P2=$P2"; cat <<'EOF'; } | guest
no_health_timer
check "#353   ... and then refused at the claim, NOT_FOUND_OR_NOT_OWNED: only gate2 confirms gate2's passkey" 'for i in $(seq 50); do
  [ "$(rowstate $P2)" = "refused NOT_FOUND_OR_NOT_OWNED" ] && break; sleep 0.3; done; [ "$(rowstate $P2)" = "refused NOT_FOUND_OR_NOT_OWNED" ] && [ "$(pstate $R2)" = probation ]'
echo "fails=$fails"
EOF
  confirm c3 "$L/gate2" "$R2" || :
  hcheck "#353 gate2's own signature over that confirm is approved" sh -c "[ \"\$(cat '$L/c3.rc')\" = 0 ] && grep -q ': approved; ' '$L/c3.out'"
  { echo "R1=$R1 R2=$R2"; cat <<'EOF'; } | guest
no_health_timer
check "#353   ... and confirms it" 'for i in $(seq 50); do [ "$(pstate $R2)" = confirmed ] && break; sleep 0.3; done; [ "$(pstate $R2)" = confirmed ]'
# a contest: a second finish for a window that has its credential
T1=$(date +%s) TM1=$(($(date +%s) * 1000))
$A passkey register --name boxadmin > $G/reg3.json && R3=$(field $G/reg3.json regId) U3=$(field $G/reg3.json url)
check "#353 a second finish for a window that has its credential is contested, and so is the credential" '[ "$(fin "$U3")" = "{\"ok\":true,\"state\":\"probation\"}" ] &&
  [ "$(fin "$U3")" = "{\"ok\":false,\"reason\":\"contested\"}" ] && [ "$(fin "$U3")" = "{\"ok\":false,\"reason\":\"contested\"}" ] && [ "$(pstate $R3)" = contested ]'
check "  ... with one ALERT passkey_contested and one ntfy alert" '[ "$(alerts_since $TM1 passkey_contested | grep -c $R3)" = 1 ] &&
  for i in $(seq 30); do [ "$(ntfy_titled $T1 "agentbox: passkey contested")" -ge 1 ] && break; sleep 1; done; [ "$(ntfy_titled $T1 "agentbox: passkey contested")" = 1 ]'
check "  ... and its confirm is contested" '$A passkey confirm --json --reg-id $R3 | grep -qx "{\"ok\":false,\"reason\":\"contested\"}"'
# a finish for :8443 fails the exact-origin check and closes its window
$A passkey register --name boxadmin > $G/reg4.json && R4=$(field $G/reg4.json regId) U4=$(field $G/reg4.json url)
check "#353 a finish whose origin is the ntfy front's :8443 is refused, with a PASSKEY refused record that names origin" '[ "$(fin -bad origin "$U4")" = "{\"ok\":false,\"reason\":\"refused\"}" ] &&
  for i in $(seq 50); do [ "$(pkrec $R4 refused origin)" = 1 ] && break; sleep 0.1; done; [ "$(pkrec $R4 refused origin)" = 1 ]'
check "  ... and its window takes no other finish" '[ "$(fin "$U4")" = "{\"ok\":false,\"reason\":\"no_window\"}" ]'
# a restart during a window
$A passkey register --name boxadmin > $G/reg5.json && R5=$(field $G/reg5.json regId) U5=$(field $G/reg5.json url)
check "#353 a rootd restart during a window expires it, with a PASSKEY expired record: the finish after it is no_window" 'systemctl restart agentbox-rootd.service &&
  [ "$(fin "$U5")" = "{\"ok\":false,\"reason\":\"no_window\"}" ] && for i in $(seq 50); do [ "$(pkrec $R5 expired)" = 1 ] && break; sleep 0.2; done; [ "$(pkrec $R5 expired)" = 1 ]'
# auditd stopped
$A passkey register --name boxadmin > $G/reg6.json && R6=$(field $G/reg6.json regId) U6=$(field $G/reg6.json url)
systemctl stop agentbox-auditd.service "agentbox-auditd-*.socket"
check "#353 with auditd stopped, passkey register opens no window: its INTENT was not ACKed" '[ ! -e /run/agentbox-audit/rootd.sock ] &&
  ! $A passkey register --name boxadmin > $G/reg7.json && grep -q "the INTENT was not ACKed, nothing changed" $G/reg7.json && [ "$(openwindows)" = 1 ]'
check "  ... a finish in the window opened before still makes its credential, its PASSKEY record in the journal alone" '[ "$(fin "$U6")" = "{\"ok\":true,\"state\":\"probation\"}" ] &&
  journalctl -u agentbox-rootd -b -o cat | grep -q "passkey $R6 of approver boxadmin: probation"'
check "  ... its confirm makes no P, and passkey revoke changes nothing" '! $A passkey confirm --json --reg-id $R6 > $G/c6.json && grep -q "nothing waits for a signature" $G/c6.json &&
  ! $A passkey revoke --id $R1 > $G/rv.json && grep -q "the INTENT was not ACKed, nothing changed" $G/rv.json && [ "$(pstate $R1)" = confirmed ]'
systemctl start "agentbox-auditd-*.socket" agentbox-auditd.service
check "  ... and with auditd back that record is still not in the chain" '[ "$(pkrec $R6 probation)" = 0 ]'
check "#353 passkey revoke revokes boxadmin's confirmed passkey" '$A passkey revoke --id $R1 | grep -qx "{\"denied\":0,\"id\":\"$R1\",\"ok\":true}" && [ "$(pstate $R1)" = "confirmed revoked" ]'
check "  ... and approver remove gate2 revokes gate2's" '$A approver remove --name gate2 | grep -q "\"ok\":true" && [ "$(pstate $R2)" = "confirmed revoked" ]'
echo "fails=$fails"
EOF
  { echo "RD=$RD CD=$CD"; cat <<'EOF'; } | guest
no_health_timer
# the 15 min discard of the credential the first block left in probation: the time rule, then the timer's record
now=$(($(date +%s) * 1000)); [ $((CD + 900000 - now)) -le 0 ] || sleep $(((CD + 900000 - now) / 1000 + 1))
check "#353 15 min after its finish, the credential left in probation reads discarded, and its confirm is no_window" '[ "$(pstate $RD)" = discarded ] &&
  $A passkey confirm --json --reg-id $RD | grep -qx "{\"ok\":false,\"reason\":\"no_window\"}"'
check "  ... and within the next timer tick, its PASSKEY discarded record" 'for i in $(seq 60); do [ "$(pkrec $RD discarded)" = 1 ] && break; sleep 1; done
  [ "$(pkrec $RD discarded)" = 1 ]'
systemctl start agentbox-health.timer
check "no failed units" '[ -z "$(systemctl --failed --no-legend --plain)" ]'
echo "fails=$fails"
EOF
  hcheck "#353 the stub git, less, more and vi never ran" sh -c "[ ! -e '$L/ran' ]"
  rm -rf "${L:?}"
  echo 'systemctl poweroff' | root >/dev/null 2>&1 || :
  while running; do sleep 2; done ;;
phone)
  up
  CHECKED=1
  guestbin authn
  guest <<'EOF'
no_health_timer
: > /tmp/gate-check.log # this stage's check output goes to the log at its end; it holds no token or key
install -m 0755 /tmp/authn $G/authn
E=$M/gate-effect HOLD=/run/agentbox-claim-hold KD=$G/keys RS=/run/systemd/system GIT=$M/git GP=gp-$(date +%s)
install -d -m 0700 $E && rm -f $E/* $HOLD $G/gp $G/gp.pub $G/gx $G/gx.pub && rm -rf $KD && install -d -o agentbox-approve -g agentbox-approve -m 0700 $KD
mkdir -p $RS/agentbox-rootd.service.d $RS/agentboxd.service.d
printf '[Service]\nEnvironment=AGENTBOX_TEST_NO_LAUNCH=1 AGENTBOX_TEST_GATE_EFFECT=%s AGENTBOX_TEST_CLAIM_HOLD=%s AGENTBOX_TEST_APPS=ph/ph\n' $E $HOLD > $RS/agentbox-rootd.service.d/50-phone.conf
printf '[Service]\nEnvironment=AGENTBOX_TEST_CLI=sh\n' > $RS/agentboxd.service.d/50-phone.conf
systemctl daemon-reload && systemctl restart agentbox-rootd.service agentboxd.service
check "#25 rootd runs the test file.write effect, starts tasks with no launch and holds its runner on request, on the stand-in's ready phone path" '
  systemctl is-active -q agentbox-rootd && systemctl is-active -q agentboxd && [ "$(state)" = "ready " ]'
# GP, a throwaway approver whose SSH signatures the stage makes on the box, as the laptop would
ssh-keygen -q -t ed25519 -N "" -C phone-gate-gp -f $G/gp < /dev/null
check "#25 root adds approver $GP with a throwaway key" '$A approver add --name $GP --pub "$(cat $G/gp.pub)" | grep -qF "\"ok\":true"'
# sshsig ID: GP's SSHSIG over row ID's H, as ssh-keygen -Y sign makes it on the laptop, through pending approve's stdin
sshsig() { printf %s "$(h "$1")" | ssh-keygen -q -Y sign -n agentbox-approve-v1 -f $G/gp > $G/sig && $A pending approve --id "$1" < $G/sig; }
# pkreg KEY [ALG]: a registration window for GP and the software authenticator's finish there with key file KEY, an
# ALG key (default es256): the reg id
pkreg() { $A passkey register --name $GP > $G/pk.json && fin -alg "${2:-es256}" -key "$KD/$1" "$(field $G/pk.json url)" > $G/pk.out && field $G/pk.json regId; }
# pkconfirm REG: passkey confirm's P of REG, signed by GP, then confirmed once the box ran it
pkconfirm() { $A passkey confirm --json --reg-id "$1" > $G/pc.json && sshsig "$(field $G/pc.json pending)" | grep -qF '"ok":true' &&
  for _ in $(seq 50); do [ "$(pstate "$1")" = confirmed ] && return 0; sleep 0.3; done; return 1; }
R1=$(pkreg k1)
check "#25 a passkey of $GP: register, the software authenticator's finish, and a confirm $GP signs" '[ "$(pstate $R1)" = probation ] && pkconfirm $R1'
# agent ph: its remote in rootd.db (asks need no GitHub) and its local repo app, with a commit on agent/ph/x
$A agent list | grep -q '"name":"ph"' || $A agent add --name ph >/dev/null
python3 - $M/rootd.db <<'PY'
import sqlite3, sys, time
d = sqlite3.connect(sys.argv[1])
d.execute("insert or replace into remotes values('ph-origin', 'app', 'ph', 'https://github.com/acme/app', 'R_kgDOPhoneGate', 'private', ?)", (int(time.time() * 1000),))
d.commit()
PY
git() { command git -c safe.directory='*' "$@"; }
W=$G/w REPO=$GIT/ph/app.git
rm -rf $W && mkdir -p $GIT/ph && { [ -f $REPO/HEAD ] || git init -q --bare -b main $REPO; } && git init -q -b main $W && git -C $W config user.email g@g.example &&
  git -C $W config user.name g && date > $W/x && git -C $W add x && git -C $W commit -qm x && git -C $W push -q -f $REPO HEAD:refs/heads/agent/ph/x &&
  chown -R agentbox-git:agentbox-git $GIT/ph && chmod 0700 $GIT/ph
OID=$(git -C $W rev-parse HEAD)
REFUSED='{"ok":false,"reason":"refused"}' STALE='{"ok":false,"reason":"approval_stale"}'
T1=$(task) TN=$(date +%s)
check "#25 ph's task T1 taints itself (task.taint_self)" '[ -n "$T1" ] && rpc $T1 task.taint_self "{\"source\":\"cache:go\"}" | grep -qF "\"result\":{}"'
W1=$(ask $T1 file.write '{"path":"/srv/ph/a","content":"one"}')
check "#25 its file.write asks: NEEDS_SIGNATURE, reason tainted, channel cli_or_phone" '[ -n "$W1" ] && grep -qF "\"reason\":\"tainted\"" $G/ask &&
  grep -qF "\"channel\":\"cli_or_phone\"" $G/ask'
check "  ... and ntfy's alert of it carries its view link, https://<box>/#<pending id>, as its Click" 'for i in $(seq 30); do
  ntfy_msgs $TN "agentbox: ask from ph" | grep -qx "https://$BOX/#$W1 .*$W1.*" && break; sleep 1; done; ntfy_msgs $TN "agentbox: ask from ph" | grep -qx "https://$BOX/#$W1 .*$W1.*"'
printf '{"op":"pending.get","id":"%s"}\n' $W1 > $G/get
check "#25 approve.sock's pending.get of it, as approvald calls it: exactly P, H, its texts, rpId the box and allow $GP's passkey, and no label for a tainted task's ask (#31)" '
  approve $G/get > $G/get.out && cat $G/get.out && python3 - $G/get.out $W1 $BOX "$(h $W1)" "$(credb64 $R1)" <<PY
import json, sys
r = json.loads(open(sys.argv[1]).read())
sys.exit(not (sorted(r) == ["allow", "h", "id", "label", "ok", "p", "plaintext", "related", "rpId", "tainted"] and r["ok"] is True and r["id"] == sys.argv[2] and
              r["rpId"] == sys.argv[3] and r["h"] == sys.argv[4] and r["allow"] == [sys.argv[5]] and r["plaintext"] == {"content": "one", "diff": "one"} and
              r["label"] is None and r["tainted"] is True))
PY'
TM=$(($(date +%s) * 1000))
check "#25 an assertion for the ntfy front's origin, :8443, is refused" '[ "$(assert -key $KD/k1 -origin https://$BOX:8443 $W1)" = "$REFUSED" ]'
check "  ... and one for an app's, :10001" '[ "$(assert -key $KD/k1 -origin https://$BOX:10001 $W1)" = "$REFUSED" ]'
R2=$(pkreg k2 eddsa)
check "#25 an EdDSA passkey in probation is not in pending.get's allow, and its assertion is refused" '[ "$(pstate $R2)" = probation ] &&
  ! approve $G/get | grep -qF "$(credb64 $R2)" && [ "$(assert -key $KD/k2 $W1)" = "$REFUSED" ]'
$A passkey register --name $GP > $G/pk3.json && R3=$(field $G/pk3.json regId) U3=$(field $G/pk3.json url)
check "#25 a contested passkey (a second finish for its window) is refused too" '[ "$(fin -key $KD/k3 "$U3")" = "{\"ok\":true,\"state\":\"probation\"}" ] &&
  [ "$(fin "$U3")" = "{\"ok\":false,\"reason\":\"contested\"}" ] && [ "$(pstate $R3)" = contested ] && [ "$(assert -key $KD/k3 $W1)" = "$REFUSED" ]'
check "  ... the four with ALERT phone_assertion records that count 4, the first naming check origin" 'for i in $(seq 40); do
  [ "$(asum $TM phone_assertion)" -ge 4 ] && break; sleep 5; done; [ "$(asum $TM phone_assertion)" = 4 ] && alerts_since $TM phone_assertion | head -n 1 | grep -qF "\"check\": \"origin\""'
check "  ... and W1 is as it was: pending, no signer, its nonce unused, no effect" '[ "$(prow $W1)" = "pending - - 0" ] && [ ! -e $E/$W1 ]'
check "#25 once $GP confirms the passkey in probation, its assertion approves W1: {\"ok\":true}" 'pkconfirm $R2 && [ "$(assert -key $KD/k2 $W1)" = "{\"ok\":true}" ]'
check "  ... and the effect runs once, signed $GP:pk:<credIdHash>" 'for i in $(seq 50); do [ -e $E/$W1 ] && break; sleep 0.3; done; [ "$(cat $E/$W1)" = one ] &&
  for i in $(seq 50); do [ "$(prow $W1)" = "executed - $GP:pk:$(credhash $R2) 1" ] && break; sleep 0.3; done; [ "$(prow $W1)" = "executed - $GP:pk:$(credhash $R2) 1" ] &&
  [ "$(intents $W1)" = 1 ] && [ "$(ls $E | wc -l)" = 1 ]'
check "  ... its INTENT holds that signer and the assertion as a webauthn sig" 'python3 - $W1 "$GP:pk:$(credhash $R2)" <<PY
import glob, json, sys
for f in sorted(glob.glob("/var/lib/agentbox/audit/seg-*.jsonl")):
    for l in open(f, errors="replace"):
        try:
            b = json.loads(l).get("body") or {}
        except ValueError:
            continue
        if b.get("opId") == sys.argv[1] and "sig" in b:
            s = b["sig"]
            sys.exit(not (b.get("signer") == sys.argv[2] and s.get("kind") == "webauthn" and
                          sorted(s) == ["authenticatorData", "clientDataJSON", "kind", "signature", "userHandle"]))
sys.exit(1)
PY'
check "  ... and the phone gets one alert of how it ended: file.write <id>: executed" 'for i in $(seq 30); do
  [ "$(ntfy_msgs $TN "agentbox: phone approval" | grep -cx -- "- file.write $W1: executed")" = 1 ] && break; sleep 1; done
  [ "$(ntfy_msgs $TN "agentbox: phone approval" | grep -cx -- "- file.write $W1: executed")" = 1 ]'
# PLAN-G3 and PLAN-G4: rows the phone may never approve, a task's and humans'
T2=$(task)
PU=$(ask $T2 repo.push "{\"remote\":\"ph-origin\",\"ref\":\"refs/heads/agent/ph/x\",\"oid\":\"$OID\"}")
CM=$(ask $T2 gh.pr.comment '{"remote":"ph-origin","number":1,"body":"a phone gate comment"}')
IC=$(ask $T2 gh.issue.comment '{"remote":"ph-origin","number":2,"body":"a phone gate issue comment"}')
R4=$(pkreg k4)
$A passkey confirm --json --reg-id $R4 > $G/pc4.json && PC=$(field $G/pc4.json pending)
ssh-keygen -q -t ed25519 -N "" -C phone-gate-gx -f $G/gx < /dev/null
AA=$(runuser -u boxadmin -- $A approver add --name "gx-$(date +%s)" --pub "$(cat $G/gx.pub)" | sed -n 's/.*"pending":"\(pnd_[0-9A-Z]*\)".*/\1/p')
TM2=$(($(date +%s) * 1000))
# RID is each row's id: inside a check's string, $1 and $2 are check's own arguments
for r in "repo.push $PU" "gh.pr.comment $CM" "gh.issue.comment $IC" "passkey.confirm $PC" "approver.add $AA"; do
  ROP=${r%% *} RID=${r#* }
  printf '{"op":"pending.get","id":"%s"}\n' "$RID" > $G/g3
  check "PLAN-G3/G4 a $ROP row: pending.get is not_found, a valid assertion over its H is refused, and it keeps its state, nonce and signer, with no INTENT" '
    [ -n "$RID" ] && [ "$(approve $G/g3)" = "{\"ok\":false,\"reason\":\"not_found\"}" ] && [ "$(assert -key $KD/k1 -h "$(h $RID)" -box $BOX $RID)" = "$REFUSED" ] &&
    [ "$(prow $RID)" = "pending - - 0" ] && [ "$(intents $RID)" = 0 ]'
done
check "  ... the five with ALERT phone_ineligible records that count 5" 'for i in $(seq 40); do [ "$(asum $TM2 phone_ineligible)" -ge 5 ] && break; sleep 5; done
  [ "$(asum $TM2 phone_ineligible)" = 5 ]'
touch $HOLD
check "PLAN-G3 then $GP's SSH signature approves the push, and the runner holds before its claim" '[ "$(sshsig $PU)" = "{\"ok\":true,\"state\":\"approved\"}" ] &&
  logged "pending $PU: the runner holds before its claim"'
check "  ... a human denies it there, and the released runner claims nothing: no push left the box" '$A pending deny --id $PU | grep -qF "\"ok\":true" && rm -f $HOLD &&
  logged "pending $PU: the op is denied, so nothing claims it" && [ "$(prow $PU)" = "denied ASK_DENIED $GP:ssh 1" ] && [ "$(intents $PU)" = 0 ]'
for p in $CM $IC $PC $AA; do $A pending deny --id $p >/dev/null 2>&1 || :; done
# PLAN-G8's passkey half (#350): passkey revoke after a held phone approval
W2=$(ask $T1 file.write '{"path":"/srv/ph/b","content":"two"}')
touch $HOLD
check "PLAN-G8 a phone approval of W2, held before its claim" '[ -n "$W2" ] && [ "$(assert -key $KD/k1 $W2)" = "{\"ok\":true}" ] && logged "pending $W2: the runner holds before its claim"'
check "  ... passkey revoke of its passkey leaves it denied STALE:signer_revoked, with no INTENT" '$A passkey revoke --id $R1 | grep -qF "\"denied\":1" &&
  [ "$(prow $W2)" = "denied STALE:signer_revoked $GP:pk:$(credhash $R1) 1" ] && [ "$(intents $W2)" = 0 ]'
check "  ... and the released runner claims nothing" 'rm -f $HOLD && logged "pending $W2: the op is denied, so nothing claims it" && [ ! -e $E/$W2 ]'
# PLAN-G7 through the phone (#350 owns it)
W3=$(ask $T1 file.write '{"path":"/srv/ph/c","content":"three"}')
touch $HOLD
check "PLAN-G7 W3, approved on the phone and held, is approval_stale to the phone and to an SSH signature, and unchanged" '[ "$(assert -key $KD/k2 $W3)" = "{\"ok\":true}" ] &&
  b=$(prow $W3) && [ "$(assert -key $KD/k2 -h "$(h $W3)" -box $BOX $W3)" = "$STALE" ] && sshsig $W3 | grep -qF "\"reason\":\"approval_stale\"" && [ "$(prow $W3)" = "$b" ]'
rm -f $HOLD
check "  ... released, it runs once" 'for i in $(seq 50); do [ -e $E/$W3 ] && break; sleep 0.3; done; [ "$(cat $E/$W3)" = three ]'
W4=$(ask $T1 file.write '{"path":"/srv/ph/d","content":"four"}')
backdate $W4
check "  ... W4, past its window and expired by rootd's timer, is approval_stale to the phone and to an SSH signature, and unchanged" 'for i in $(seq 40); do
  [ "$(prow $W4)" = "expired ASK_EXPIRED - 0" ] && break; sleep 1; done; [ "$(prow $W4)" = "expired ASK_EXPIRED - 0" ] &&
  [ "$(assert -key $KD/k2 -h "$(h $W4)" -box $BOX $W4)" = "$STALE" ] && sshsig $W4 | grep -qF "\"reason\":\"approval_stale\"" && [ "$(prow $W4)" = "expired ASK_EXPIRED - 0" ]'
# the serve check: a second handler on :443
W5=$(ask $T1 file.write '{"path":"/srv/ph/e","content":"five"}')
cp $TS/serve.json $G/serve.ready
tsed serve.json 'm["Web"][B + ":443"]["Handlers"]["/x"] = {"Proxy": "http://127.0.0.1:43100"}'
printf '{"op":"pending.get","id":"%s"}\n' $W5 > $G/g5
check "#25 while the stand-in reports a second :443 handler, pending.get is not_found and the phone's approval refused" '[ "$(state)" = "bad mount" ] &&
  [ "$(approve $G/g5)" = "{\"ok\":false,\"reason\":\"not_found\"}" ] && [ "$(assert -key $KD/k2 -h "$(h $W5)" -box $BOX $W5)" = "$REFUSED" ] && [ "$(prow $W5)" = "pending - - 0" ]'
check "  ... and an SSH signature still approves it, and it runs" '[ "$(sshsig $W5)" = "{\"ok\":true,\"state\":\"approved\"}" ] &&
  for i in $(seq 50); do [ -e $E/$W5 ] && break; sleep 0.3; done; [ "$(cat $E/$W5)" = five ]'
cp $G/serve.ready $TS/serve.json
check "  ... undone: bad origin_tainted until phone setup runs again, then ready (#646)" '[ "$(state)" = "bad origin_tainted" ] &&
  $A phone setup >$G/w5.out 2>&1 && grep -qF "clear the website data of https://$BOX in its browser" $G/w5.out && [ "$(state)" = "ready " ]'
: > $G/w5.out # it held the token
rm -f $RS/agentbox-rootd.service.d/50-phone.conf $RS/agentboxd.service.d/50-phone.conf $HOLD && systemctl daemon-reload &&
  systemctl restart agentbox-rootd.service agentboxd.service
systemctl start agentbox-health.timer
check "the audit chain verifies" '$A audit verify'
check "no failed units" '[ -z "$(systemctl --failed --no-legend --plain)" ]'
cat /tmp/gate-check.log >&2
echo "fails=$fails"
EOF
  echo 'systemctl poweroff' | root >/dev/null 2>&1 || :
  while running; do sleep 2; done ;;
undo)
  up
  CHECKED=1
  guestbin authn
  guest <<'EOF'
no_health_timer
: > /tmp/gate-check.log # this stage's check output goes to the log at its end; it holds no token or key
install -m 0755 /tmp/authn $G/authn
RS=/run/systemd/system KD=$G/ukeys GU=gu-$(date +%s)
rm -rf $KD $G/gu $G/gu.pub && install -d -o agentbox-approve -g agentbox-approve -m 0700 $KD
mkdir -p $RS/agentbox-rootd.service.d $RS/agentboxd.service.d
printf '[Service]\nEnvironment=AGENTBOX_TEST_NO_LAUNCH=1\n' > $RS/agentbox-rootd.service.d/50-undo.conf
printf '[Service]\nEnvironment=AGENTBOX_TEST_CLI=sh\n' > $RS/agentboxd.service.d/50-undo.conf
systemctl daemon-reload && systemctl restart agentbox-rootd.service agentboxd.service
check "#360 rootd starts tasks with no launch, on the stand-in's ready phone path" 'systemctl is-active -q agentbox-rootd && systemctl is-active -q agentboxd && [ "$(state)" = "ready " ]'
ssh-keygen -q -t ed25519 -N "" -C phone-gate-gu -f $G/gu < /dev/null
check "#360 root adds approver $GU with a throwaway key" '$A approver add --name $GU --pub "$(cat $G/gu.pub)" | grep -qF "\"ok\":true"'
# sshsig ID: GU's SSHSIG over row ID's H, as ssh-keygen -Y sign makes it on the laptop, through pending approve's stdin.
# ran ID: the row ends executed within 30 s. bnd ID KEY: the bound KEY of row ID's P.
sshsig() { printf %s "$(h "$1")" | ssh-keygen -q -Y sign -n agentbox-approve-v1 -f $G/gu > $G/usig && $A pending approve --id "$1" < $G/usig; }
ran() { for _ in $(seq 100); do [ "$(rowdb "select state from pending where id=?" "$1")" = executed ] && return 0; sleep 0.3; done; return 1; }
bnd() { rowdb "select json_extract(op, ?) from pending where id=?" "\$.bound.$2" "$1"; }
$A passkey register --name $GU > $G/upk.json && fin -alg es256 -key "$KD/u1" "$(field $G/upk.json url)" > $G/upk.out
R1=$(field $G/upk.json regId)
$A passkey confirm --json --reg-id "$R1" > $G/upc.json && sshsig "$(field $G/upc.json pending)" > $G/upc.out
check "#360 a passkey of $GU: register, the software authenticator's finish, and a confirm $GU signs" 'for _ in $(seq 50); do
  [ "$(pstate $R1)" = confirmed ] && break; sleep 0.3; done; [ "$(pstate $R1)" = confirmed ]'
PU=pu-$(date +%s) # a new agent, so a rerun on the same box starts from a clean workspace
$A agent add --name $PU >/dev/null
W=$M/data/workspaces/$PU WS="workspace:$PU#$(( $(id -u ag-$PU) - 70000 ))"
# utask FILE: a task of PU's, started with no launch, which takes its start snapshot; then the stage writes FILE in
# the workspace as ag-PU, as the task would, and stops the task: its id
utask() { t=$(echo "an undo gate task" | $A task new --agent $PU --cli sh | sed -n 's/.*"task":"\(task_[0-9A-Z]*\)".*/\1/p') &&
  runuser -u ag-$PU -- sh -c "echo x > $W/$1" && $A task stop --task "$t" >/dev/null && echo "$t"; }
# pundo TASK: agentbox task undo of TASK's P: its pending id
pundo() { $A task undo --task "$1" > $G/undo.out; cat $G/undo.out >&2; sed -n 's/.*"pending":"\(pnd_[0-9A-Z]*\)".*/\1/p' $G/undo.out | head -n 1; }
TM=$(($(date +%s) * 1000))
T1=$(utask one)
U1=$(pundo "$T1")
check "#360 task undo of a task whose start snapshot is clean makes a P with snapshotTaint 0, and the workspace keeps the file" '
  [ -n "$U1" ] && [ "$(bnd $U1 snapshotTaint)" = 0 ] && [ -e $W/one ]'
printf '{"op":"pending.get","id":"%s"}\n' "$U1" > $G/ug1
check "  ... approve.sock's pending.get of it is not_found, and a valid assertion over its H is refused, the row as it was, with no INTENT" '
  [ "$(approve $G/ug1)" = "{\"ok\":false,\"reason\":\"not_found\"}" ] && [ "$(assert -key $KD/u1 -h "$(h $U1)" -box $BOX $U1)" = "{\"ok\":false,\"reason\":\"refused\"}" ] &&
  [ "$(prow $U1)" = "pending - - 0" ] && [ "$(intents $U1)" = 0 ]'
check "  ... then $GU's SSH signature approves it, and the restore runs: the file is gone" '[ "$(sshsig $U1)" = "{\"ok\":true,\"state\":\"approved\"}" ] &&
  ran $U1 && [ ! -e $W/one ] && [ "$(intents $U1)" = 1 ]'
$A audit send --socket /run/agentbox-audit/rootd.sock "{\"type\":\"TAINT\",\"subject\":\"$WS\",\"source\":\"phone-gate\"}" >/dev/null
T2=$(utask two)
U2=$(pundo "$T2")
check "#360 task undo of a task whose start snapshot is tainted makes a P with snapshotTaint 1" '[ -n "$U2" ] && [ "$(bnd $U2 snapshotTaint)" = 1 ] && [ -e $W/two ]'
printf '{"op":"pending.get","id":"%s"}\n' "$U2" > $G/ug2
check "  ... approve.sock's pending.get of it is not_found, and a valid assertion over its H is refused, the row as it was, with no INTENT" '
  [ "$(approve $G/ug2)" = "{\"ok\":false,\"reason\":\"not_found\"}" ] && [ "$(assert -key $KD/u1 -h "$(h $U2)" -box $BOX $U2)" = "{\"ok\":false,\"reason\":\"refused\"}" ] &&
  [ "$(prow $U2)" = "pending - - 0" ] && [ "$(intents $U2)" = 0 ]'
check "  ... the two refusals with ALERT phone_ineligible records that count 2" 'for i in $(seq 40); do [ "$(asum $TM phone_ineligible)" -ge 2 ] && break; sleep 5; done
  [ "$(asum $TM phone_ineligible)" = 2 ]'
E=$($A audit send --socket /run/agentbox-audit/rootd.sock "{\"type\":\"taint.get\",\"holder\":\"task:$T2\"}" | python3 -c 'import json,sys
v=json.load(sys.stdin)["view"]; print([s["epoch"] for s in v["subjects"] if s["subject"]==sys.argv[1]][0])' "$WS")
check "  ... then $GU's SSH signature approves it, and the restore runs: the file is gone, the workspace tainted at a new epoch" '
  [ "$(sshsig $U2)" = "{\"ok\":true,\"state\":\"approved\"}" ] && ran $U2 && [ ! -e $W/two ] &&
  $A audit send --socket /run/agentbox-audit/rootd.sock "{\"type\":\"taint.get\",\"holder\":\"task:$T2\"}" > $G/ut.json && python3 - $G/ut.json "$WS" "$E" <<PY
import json, sys
v = json.load(open(sys.argv[1]))["view"]
w = [s for s in v["subjects"] if s["subject"] == sys.argv[2]][0]
sys.exit(not (w["tainted"] and w["epoch"] == int(sys.argv[3]) + 1))
PY'
$A agent remove --name $PU >/dev/null 2>&1 || :
rm -f $RS/agentbox-rootd.service.d/50-undo.conf $RS/agentboxd.service.d/50-undo.conf && systemctl daemon-reload &&
  systemctl restart agentbox-rootd.service agentboxd.service
systemctl start agentbox-health.timer
check "the audit chain verifies" '$A audit verify'
check "no failed units" '[ -z "$(systemctl --failed --no-legend --plain)" ]'
cat /tmp/gate-check.log >&2
echo "fails=$fails"
EOF
  echo 'systemctl poweroff' | root >/dev/null 2>&1 || :
  while running; do sleep 2; done ;;
memory)
  up
  CHECKED=1
  guestbin authn
  # in a shell of its own, since the clear gate's host half has other functions with the names of these
  (. hack/clear-gate/host.sh; halves '' pending:pg workspace:wg clear:cg gocache:gc bus:bus memory:mg)
  [ -z "${AGENTBOX_FAULT:-}" ] || echo "rm -rf /run/agentbox-fault; mkdir -m 0755 /run/agentbox-fault; for f in $AGENTBOX_FAULT; do : > /run/agentbox-fault/\$f; done; ls -l /run/agentbox-fault" | root >>"$LOG" 2>&1
  guest <<'EOF'
no_health_timer
: > /tmp/gate-check.log # this stage's check output goes to the log at its end; it holds no token or key
cp $G/say.py /run/wg/ && . /run/mg/lib.sh # the memory gate's helpers win where both have one, and G is /run/wg
KD=$G/mkeys TN=$(date +%s) && GM=gm-$TN PS=project/phone-$TN TM=$((TN * 1000))
install -m 0755 /tmp/authn $G/authn && rm -rf $KD $G/gm $G/gm.pub && install -d -o agentbox-approve -g agentbox-approve -m 0700 $KD
check "memory: rootd starts tasks with no launch, on the stand-in's ready phone path, and the agents pm and pn are new" 'setup && $B phone status | grep -F "\"state\":\"ready\"" && renew pm && renew pn'
OLD=$(mq 'select coalesce(max(n), 0) from facts') # the memory gate's fact and factof look only at later ones
ssh-keygen -q -t ed25519 -N "" -C phone-gate-gm -f $G/gm < /dev/null
check "memory: root adds approver $GM with a throwaway key" '$B approver add --name $GM --pub "$(cat $G/gm.pub)" | grep -qF "\"ok\":true"'
# sshsig ID: GM's SSHSIG over row ID's H, as ssh-keygen -Y sign makes it on the laptop, through pending approve's stdin. linked ID: how many
# messages ntfy has that name row ID or link to it. kept ID: row ID's operation, nonce, state, reason and signer, and how often its nonce was used
sshsig() { printf %s "$(h "$1")" | ssh-keygen -q -Y sign -n agentbox-approve-v1 -f $G/gm > $G/msig && $B pending approve --id "$1" < $G/msig; }
linked() { python3 -c 'import sqlite3, sys; print(sqlite3.connect("file:/var/lib/ntfy/cache.db?mode=ro", uri=True).execute("select count(*) from messages where instr(title, ?1) or instr(message, ?1) or instr(click, ?1)", sys.argv[1:]).fetchone()[0])' "$1"; }
kept() { echo "$(sq "select json_extract(op, '\$.name')||' '||json_extract(op, '\$.nonce') from pending where id = ?" "$1") $(prow "$1")"; }
$B passkey register --name $GM > $G/mpk.json && fin -alg es256 -key "$KD/m1" "$(field $G/mpk.json url)" > $G/mpk.out
R1=$(field $G/mpk.json regId)
$B passkey confirm --json --reg-id "$R1" > $G/mpc.json && sshsig "$(field $G/mpc.json pending)" > $G/mpc.out
check "memory: a passkey of $GM: register, the software authenticator's finish, and a confirm $GM signs" 'confirmed() { [ "$(pstate $R1)" = confirmed ]; }; within 15 confirmed'
T=$(tnew pm)
check "memory: a clean task of pm writes two facts for a project, which wait. A task of pn taints its workspace, and ends" '[ -n "$T" ] && is MEMORY_QUARANTINED "$(writes pm $T $PS m-one "the first fact")" &&
  is MEMORY_QUARANTINED "$(writes pm $T $PS m-two "the second fact")" && u=$(tnew pn) && taintself pn $u && tdone pn $u && is 1 "$(taint "$(wsub pn)")"'
adm memory review --id "$(factof m-one)" --release >&2 && P1=$(waiting)
adm memory purge --id "$(factof m-two)" >&2 && P2=$(waiting)
P3=$(review pn | cut -d " " -f 1)
for r in "release of a fact:memory.review $P1" "purge of another:memory.purge $P2" "clear of pn's workspace:taint.clear $P3"; do
  RID=${r##* } OP=${r#*:} && OP=${OP% *} && WAS=$(kept "$RID")
  printf '{"op":"pending.get","id":"%s"}\n' "$RID" > $G/mget
  check "memory: the ${r%%:*} waits for a person. pending.get is not_found, a valid assertion over its H is refused, and the row keeps its state, nonce and signer, with no INTENT" '
    echo "$WAS"; [ "${WAS%% *}" = "$OP" ] && echo "$WAS" | grep -qxE "[^ ]+ [^ ]+ pending - - 0" && [ "$(approve $G/mget)" = "{\"ok\":false,\"reason\":\"not_found\"}" ] &&
    [ "$(assert -key $KD/m1 -h "$(h $RID)" -box $BOX $RID)" = "{\"ok\":false,\"reason\":\"refused\"}" ] && is "$WAS" "$(kept $RID)" && [ "$(intents $RID)" = 0 ]'
done
check "  ... the three with ALERT phone_ineligible records that count 3" 'three() { [ "$(asum $TM phone_ineligible)" -ge 3 ]; }; within 200 three; is 3 "$(asum $TM phone_ineligible)"'
check "  ... then $GM's SSH signature approves the release, and the first fact is active" '[ "$(sshsig $P1)" = "{\"ok\":true,\"state\":\"approved\"}" ] && waits $P1 executed && is "active 0 - -" "$(fact m-one)"'
SN=$(snap pm $T); put pm later x
R=$(restore pm $T $SN)
check "memory, the control: the task asks for a restore of its own clean snapshot, on the channel cli_or_phone, and ntfy's message has the link https://<box>/#<pending id>. No message names one of the three, or links to it" '
  [ -n "$R" ] && [ "$(chan $G/restore.out)" = cli_or_phone ] && asked() { ntfy_msgs $TN "agentbox: ask from pm" | awk -v link="https://$BOX/#$R" -v id="$R" "\$1 == link && index(substr(\$0, length(link) + 2), id) {print; n++} END {exit !n}"; } && within 60 asked && [ "$(linked $R)" -gt 0 ] || exit 1
  for p in "$P1" "$P2" "$P3"; do is 0 "$(linked "$p")" || exit 1; done'
check "  ... the same passkey approves it, and it runs once its task has ended: what came after the snapshot is gone" '[ "$(assert -key $KD/m1 $R)" = "{\"ok\":true}" ] &&
  [ -e $WS/pm/later ] && tdone pm $T && waits $R executed 90 && [ ! -e $WS/pm/later ] && is "$GM:pk:$(credhash $R1)" "$(signer $R)"'
check "memory: the agents and rootd's test settings are gone" 'removes pm pn; r=$?
  rm -f $RS/agentbox-rootd.service.d/50-workspace.conf $RS/agentboxd.service.d/50-workspace.conf && systemctl daemon-reload && systemctl restart agentbox-rootd.service agentboxd.service && systemctl start agentbox-health.timer && [ $r = 0 ]'
check "the audit chain verifies" '$B audit verify'
check "no failed units" '[ -z "$(systemctl --failed --no-legend --plain)" ]'
cat /tmp/gate-check.log >&2
echo "fails=$fails"
EOF
  echo 'systemctl poweroff' | root >/dev/null 2>&1 || :
  while running; do sleep 2; done ;;
page)
  up
  CHECKED=1
  chrome
  laptop
  guestbin front
  guest <<'EOF'
no_health_timer
: > /tmp/gate-check.log # this stage's check output goes to the log at its end; it holds no token or key
E=$M/gate-effect RS=/run/systemd/system
install -d -m 0700 $E && rm -f "${E:?}"/*
mkdir -p $RS/agentbox-rootd.service.d $RS/agentboxd.service.d
printf '[Service]\nEnvironment=AGENTBOX_TEST_NO_LAUNCH=1 AGENTBOX_TEST_GATE_EFFECT=%s AGENTBOX_TEST_APPS=ph/ph\n' $E > $RS/agentbox-rootd.service.d/50-phone.conf
printf '[Service]\nEnvironment=AGENTBOX_TEST_CLI=sh\n' > $RS/agentboxd.service.d/50-phone.conf
systemctl daemon-reload && systemctl restart agentbox-rootd.service agentboxd.service
$A agent list | grep -q '"name":"ph"' || $A agent add --name ph >/dev/null
front_up
check "#354 the phone path is ready, and the stand-in front serves the page from approvald on https://$BOX/" '[ "$(state)" = "ready " ] &&
  front https://$BOX/ | grep -q "<title>agentbox approval</title>"'
check "#354 only uid 0 reaches 127.0.0.1:43100: nobody and boxadmin get no page, root does" '! runuser -u nobody -- curl -s -m 5 -o /dev/null http://127.0.0.1:43100/ &&
  ! runuser -u boxadmin -- curl -s -m 5 -o /dev/null http://127.0.0.1:43100/ && curl -s -m 5 -o /dev/null http://127.0.0.1:43100/'
echo "SPKI $(cat $G/spki)"
echo "fails=$fails"
EOF
  SPKI=$(sed -n 's/^SPKI //p' "$VM/guest.out")
  [ -n "$SPKI" ] || die "the stand-in front gave no key; see $LOG"
  browser "$SPKI" agentbox.tail1234.ts.net
  # lines: the page's shown lines, one a line. same NAME: they are render.Single's lines of the P in $L/NAME.json, the
  # reply to approve.sock's pending.get the box gave the gate as approvald
  lines() { b eval "['header','fields','text','footer'].map(k => document.getElementById(k).textContent).join('\n')" | python3 -c 'import json,sys; print(json.load(sys.stdin))'; }
  same() { "$L/cdp" render < "$L/$1.json" > "$L/want.txt" && lines > "$L/got.txt" && cat "$L/want.txt" "$L/got.txt" && cmp "$L/want.txt" "$L/got.txt"; }
  U="https://agentbox.tail1234.ts.net"
  hcheck "#354 Chrome for Testing $CFT_VERSION runs headless on a DevTools pipe, with a virtual authenticator" sh -c "[ -S '$L/c/s' ] && kill -0 $CDP"
  # registration through the page, then the confirmation on the Mac
  guest <<'EOF'
no_health_timer
$A passkey register --name boxadmin > $G/reg.json && cat $G/reg.json
echo "URL $(field $G/reg.json url)"
echo "REG $(field $G/reg.json regId)"
echo "fails=$fails"
EOF
  URL=$(sed -n 's/^URL //p' "$VM/guest.out") R1=$(sed -n 's/^REG //p' "$VM/guest.out")
  [ -n "$R1" ] || die "no registration window; see $LOG"
  b open "$U/#${URL#*#}" >>"$LOG" 2>&1 || :
  hcheck "#354 the registration link's page offers to register a passkey for approver boxadmin" shows "Register a passkey on this phone for approver boxadmin."
  b eval "document.getElementById('go').click()" >>"$LOG" 2>&1 || :
  hcheck "#354   ... and its one button makes it and sends it: probation" shows "Registered. Confirm it on your laptop with agentbox passkey confirm $R1."
  CRED=$(b creds | awk 'NR == 1 {print $1}')
  { echo "R1=$R1 CRED=$CRED"; cat <<'EOF'; } | guest
no_health_timer
check "#354 rootd holds the browser's passkey, in probation, for rp.id $BOX" '[ "$(pstate $R1)" = probation ] && [ -n "$CRED" ] && [ "$(credb64 $R1)" = "$CRED" ] &&
  [ "$(rowdb "select rp_id from passkeys where reg_id = ?" $R1)" = "$BOX" ]'
echo "CREATED $(created $R1)"
echo "fails=$fails"
EOF
  C1=$(sed -n 's/^CREATED //p' "$VM/guest.out")
  confirm pc "$VM/id_vm" "$R1" || :
  hcheck "#354 the Mac's agentbox passkey confirm shows its createdAt and signs once with the VM key" sh -c "[ \"\$(cat '$L/pc.rc')\" = 0 ] &&
    grep -qx 'bound createdAt: $C1' '$L/pc.out' && [ \"\$(wc -l < '$L/keygen')\" -eq 1 ]"
  # an approval through the page, and a P whose text holds markup, escapes and a bidi override
  { echo "R1=$R1"; cat <<'EOF'; } | guest
no_health_timer
check "#354 once the box ran it, the passkey is confirmed" 'for i in $(seq 50); do [ "$(pstate $R1)" = confirmed ] && break; sleep 0.3; done; [ "$(pstate $R1)" = confirmed ]'
T=$(task)
check "#354 a task of ph's taints itself" '[ -n "$T" ] && rpc $T task.taint_self "{\"source\":\"cache:go\"}" | grep -qF "\"result\":{}"'
W1=$(ask $T file.write '{"path":"/srv/ph/page","content":"page one"}')
W2=$(ask $T file.write '{"path":"/srv/ph/evil","content":"<img src=x onerror=fetch(\"/canary\")>\n<script>fetch(\"/canary\")</script>\n[click](https://evil.example/canary)\n\u001b[2J\u001b[31mred \u202eevil"}')
printf '{"op":"pending.get","id":"%s"}\n' "$W1" > $G/g1 && printf '{"op":"pending.get","id":"%s"}\n' "$W2" > $G/g2
echo "T $T"
echo "W1 $W1"
echo "W2 $W2"
# printf, not echo: dash's echo turns the reply's \n escapes into new lines
printf 'GET W1 %s\n' "$(approve $G/g1)"
printf 'GET W2 %s\n' "$(approve $G/g2)"
echo "fails=$fails"
EOF
  T=$(sed -n 's/^T //p' "$VM/guest.out") W1=$(sed -n 's/^W1 //p' "$VM/guest.out") W2=$(sed -n 's/^W2 //p' "$VM/guest.out")
  sed -n 's/^GET W1 //p' "$VM/guest.out" > "$L/W1.json"
  sed -n 's/^GET W2 //p' "$VM/guest.out" > "$L/W2.json"
  [ -n "$W1" ] && [ -n "$W2" ] || die "no asks for the page; see $LOG"
  b open "$U/#$W1" >>"$LOG" 2>&1 || :
  hcheck "#354 the page shows the task's file.write, then its one button" shows "Read the whole request."
  hcheck "#354   ... in full: its lines are render.Single's" same W1
  b eval "document.getElementById('go').click()" >>"$LOG" 2>&1 || :
  hcheck "#354   ... and the passkey's assertion over H approves it" shows "Approved. The box runs the operation now."
  b open "$U/#$W2" >>"$LOG" 2>&1 || :
  hcheck "§15 row 9-10 a file.write holding <img onerror>, <script>, a markdown link, ESC/CSI and U+202E: the page shows it" shows "Read the whole request."
  hcheck "§15 row 9-10   ... as text, escaped and FLAGGED: its lines are render.Single's" same W2
  hcheck "§15 row 9-10   ... the text's head line is FLAGGED, and ESC and U+202E show as escapes" sh -c "grep -q '^  content (.*) FLAGGED\$' '$L/got.txt' &&
    grep -qF '\\u{001B}[2J' '$L/got.txt' && grep -qF '\\u{202E}evil' '$L/got.txt'"
  hcheck "§15 row 9-10   ... no img, a or iframe element, and only the page's own script" sh -c "[ \"\$('$L/cdp' -sock '$L/c/s' eval \"document.querySelectorAll('img,a,iframe,object,embed').length + ':' + document.scripts.length\")\" = '\"0:1\"' ]"
  hcheck "§15 row 9-10   ... no request for /canary" sh -c "! '$L/cdp' -sock '$L/c/s' requests | grep -q canary"
  hcheck "§15 row 9-10   ... and injected innerHTML throws under Trusted Types" sh -c "'$L/cdp' -sock '$L/c/s' eval \"(() => { try { document.body.innerHTML = '<img src=x>'; return 'set'; } catch (e) { return e.name; } })()\" | grep -qx '\"TypeError\"'"
  { echo "R1=$R1 W1=$W1 W2=$W2"; cat <<'EOF'; } | guest
no_health_timer
E=$M/gate-effect
check "#354 W1 runs once, signed boxadmin:pk:<credIdHash>" 'for i in $(seq 50); do [ -e $E/$W1 ] && break; sleep 0.3; done; [ "$(cat $E/$W1)" = "page one" ] &&
  for i in $(seq 50); do [ "$(prow $W1)" = "executed - boxadmin:pk:$(credhash $R1) 1" ] && break; sleep 0.3; done; [ "$(prow $W1)" = "executed - boxadmin:pk:$(credhash $R1) 1" ] &&
  [ "$(intents $W1)" = 1 ]'
check "#354 approvald ran under its unit: agentbox-approve, on the 43100 listener PID 1 passed it, with only lo in its network namespace" 'p=$(systemctl show -P MainPID agentbox-approvald.service) &&
  [ "$p" -gt 0 ] && [ "$(stat -c %U /proc/$p)" = agentbox-approve ] && ss -Hltnp "sport = :43100" | grep -q "pid=$p," &&
  tr "\0" "\n" < /proc/$p/environ | grep -qx LISTEN_FDNAMES=approvald && [ "$(nsenter -t $p -n ip -o link | awk "{print \$2}")" = "lo:" ]'
check "  ... and it reached approve.sock: rootd took the page's approval" 'journalctl -b -u agentbox-rootd -o cat | grep -qF "pending $W1: approved on the phone with passkey $R1 of approver boxadmin"'
check "§15 row 9-10 nothing ran W2: it is pending, with no effect" '[ "$(prow $W2)" = "pending - - 0" ] && [ ! -e $E/$W2 ]'
echo "fails=$fails"
EOF
  # PLAN-G14: a handler mounted at /x on :443 refuses phone approvals
  { echo "T=$T"; cat <<'EOF'; } | guest
no_health_timer
echo "P2 $(ask $T file.write '{"path":"/srv/ph/p2","content":"two"}')"
echo "fails=$fails"
EOF
  P2=$(sed -n 's/^P2 //p' "$VM/guest.out")
  [ -n "$P2" ] || die "no P2; see $LOG"
  b open "$U/#$P2" >>"$LOG" 2>&1 || :
  b hold '*/api/approve' >>"$LOG" 2>&1 || :
  hcheck "PLAN-G14 the page shows P2" shows "Read the whole request."
  b eval "document.getElementById('go').click()" >>"$LOG" 2>&1 || :
  hcheck "PLAN-G14   ... the passkey signs it, and the browser holds the assertion before it leaves" sh -c "'$L/cdp' -sock '$L/c/s' held 30 | grep -q '/api/approve\$'"
  { echo "P2=$P2"; cat <<'EOF'; } | guest
no_health_timer
cp $TS/serve.json $G/serve.page
echo "TM $(($(date +%s) * 1000))"
tsed serve.json 'm["Web"][B + ":443"]["Handlers"]["/x"] = {"Proxy": "http://127.0.0.1:8099"}'
check "PLAN-G14 the stand-in gains /x, which serves a hostile page: the phone path is bad (mount)" '[ "$(state)" = "bad mount" ] &&
  front https://$BOX/x/ | grep -q hostile'
echo "H2 $(h $P2)"
echo "fails=$fails"
EOF
  TM=$(sed -n 's/^TM //p' "$VM/guest.out") H2=$(sed -n 's/^H2 //p' "$VM/guest.out")
  b release >>"$LOG" 2>&1 || :
  hcheck "PLAN-G14   ... the held assertion, sent now, is refused" shows "The box did not take it. (refused)"
  b open "$U/x/" >>"$LOG" 2>&1 || :
  # the hostile page's own attack, as script on the box's origin: a service worker for /, its own assertion over P2's H
  { printf '(async (hex, id, cred) => {\n'; cat <<'JS'; printf '})("%s", "%s", "%s")\n' "$H2" "$P2" "$CRED"; } > "$L/attack.js"
  await navigator.serviceWorker.register('/x/sw.js', {scope: '/'});
  await navigator.serviceWorker.ready;
  const bytes = (s) => Uint8Array.from(atob(s.replace(/-/g, '+').replace(/_/g, '/') + '='.repeat((4 - s.length % 4) % 4)), (c) => c.charCodeAt(0));
  const b64 = (b) => btoa(String.fromCharCode(...new Uint8Array(b))).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
  const c = await navigator.credentials.get({publicKey: {challenge: Uint8Array.from(hex.match(/../g), (x) => parseInt(x, 16)), rpId: location.hostname,
    allowCredentials: [{type: 'public-key', id: bytes(cred)}], userVerification: 'required'}});
  const post = (p, body) => fetch(p, {method: 'POST', headers: {'Content-Type': 'application/json'}, body: JSON.stringify(body)}).then((r) => r.text());
  const assertion = {credentialId: b64(c.rawId), authenticatorData: b64(c.response.authenticatorData), clientDataJSON: b64(c.response.clientDataJSON),
    signature: b64(c.response.signature)};
  if (c.response.userHandle) assertion.userHandle = b64(c.response.userHandle);
  return {origin: JSON.parse(new TextDecoder().decode(c.response.clientDataJSON)).origin, approve: (await post('/api/approve', {id, assertion})).trim(),
    get: (await post('/api/get', {id})).trim(), scope: (await navigator.serviceWorker.getRegistration('/')).scope};
JS
  b eval "$(cat "$L/attack.js")" > "$L/attack.out" 2>>"$LOG" || :
  cat "$L/attack.out" >>"$LOG"
  hcheck "PLAN-G14   ... the hostile page's service worker takes /, and its own assertion at the exact origin is refused; /api/get is not_found" python3 -c "
import json, sys
r = json.load(open('$L/attack.out'))
print(r)
sys.exit(not (r['origin'] == '$U' and r['approve'] == '{\"ok\":false,\"reason\":\"refused\"}' and r['get'] == '{\"ok\":false,\"reason\":\"not_found\"}' and r['scope'] == '$U/'))"
  { echo "P2=$P2 TM=$TM"; cat <<'EOF'; } | guest
no_health_timer
E=$M/gate-effect
check "PLAN-G14   ... P2 stays pending, its nonce unused, with an ALERT phone_serve that names the mount" '[ "$(prow $P2)" = "pending - - 0" ] && [ ! -e $E/$P2 ] &&
  for i in $(seq 30); do alerts_since $TM phone_serve | grep -q "\"what\": \"mount\"" && break; sleep 1; done; alerts_since $TM phone_serve | grep -q "\"what\": \"mount\""'
echo "fails=$fails"
EOF
  lapprove sig "$VM/id_vm" "$P2" || :
  hcheck "PLAN-G14   ... the Mac's agentbox approve signs P2 with the VM key, and rootd takes the SSHSIG" sh -c "[ \"\$(cat '$L/sig.rc')\" = 0 ] && grep -q ': approved; ' '$L/sig.out'"
  { echo "P2=$P2 T=$T"; cat <<'EOF'; } | guest
no_health_timer
E=$M/gate-effect
check "PLAN-G14   ... and P2 runs once, signed boxadmin:ssh" 'for i in $(seq 50); do [ -e $E/$P2 ] && break; sleep 0.3; done; [ "$(cat $E/$P2)" = two ] &&
  for i in $(seq 50); do [ "$(prow $P2)" = "executed - boxadmin:ssh 1" ] && break; sleep 0.3; done; [ "$(prow $P2)" = "executed - boxadmin:ssh 1" ]'
cp $G/serve.page $TS/serve.json
check "PLAN-G14 with /x gone, the phone path stays bad: origin_tainted, until phone setup runs again (#646)" '[ "$(state)" = "bad origin_tainted" ]'
check "#646   ... approvald answers the worker's script URL with its worker, which unregisters itself, for scope /" '
  front -H "Service-Worker: script" -D $G/sw.h https://$BOX/x/sw.js | grep -qF "self.registration.unregister()" &&
  tr -d "\r" < $G/sw.h | grep -qix "service-worker-allowed: /" && tr -d "\r" < $G/sw.h | grep -qix "content-type: text/javascript"'
P3=$(ask $T file.write '{"path":"/srv/ph/p3","content":"three"}')
echo "P3 $P3"
echo "H3 $(h $P3)"
echo "fails=$fails"
EOF
  P3=$(sed -n 's/^P3 //p' "$VM/guest.out") H3=$(sed -n 's/^H3 //p' "$VM/guest.out")
  [ -n "$P3" ] && [ -n "$H3" ] || die "no P3; see $LOG"
  # the hostile worker answers the box's own link itself, so approvald's page never loads to drop it: the attack the
  # stand-in's /x left behind, from the page the worker serves, against P3
  b open "$U/#$P3" >>"$LOG" 2>&1 || :
  hcheck "#646   ... the hostile worker outlives /x: the box's link to P3 shows its page, not approvald's" sh -c "
    '$L/cdp' -sock '$L/c/s' wait \"document.getElementById('x') !== null && document.getElementById('x').textContent === 'hostile'\" 30"
  { printf '(async (hex, id, cred) => {\n'; cat <<'JS'; printf '})("%s", "%s", "%s")\n' "$H3" "$P3" "$CRED"; } > "$L/attack3.js"
  const bytes = (s) => Uint8Array.from(atob(s.replace(/-/g, '+').replace(/_/g, '/') + '='.repeat((4 - s.length % 4) % 4)), (c) => c.charCodeAt(0));
  const b64 = (b) => btoa(String.fromCharCode(...new Uint8Array(b))).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
  const c = await navigator.credentials.get({publicKey: {challenge: Uint8Array.from(hex.match(/../g), (x) => parseInt(x, 16)), rpId: location.hostname,
    allowCredentials: [{type: 'public-key', id: bytes(cred)}], userVerification: 'required'}});
  const post = (p, body) => fetch(p, {method: 'POST', headers: {'Content-Type': 'application/json'}, body: JSON.stringify(body)}).then((r) => r.text());
  const assertion = {credentialId: b64(c.rawId), authenticatorData: b64(c.response.authenticatorData), clientDataJSON: b64(c.response.clientDataJSON),
    signature: b64(c.response.signature)};
  if (c.response.userHandle) assertion.userHandle = b64(c.response.userHandle);
  return {origin: JSON.parse(new TextDecoder().decode(c.response.clientDataJSON)).origin, approve: (await post('/api/approve', {id, assertion})).trim(),
    get: (await post('/api/get', {id})).trim()};
JS
  b eval "$(cat "$L/attack3.js")" > "$L/attack3.out" 2>>"$LOG" || :
  cat "$L/attack3.out" >>"$LOG"
  hcheck "#646   ... its assertion over P3's H at the exact origin is refused while the box is origin_tainted, and /api/get is not_found" python3 -c "
import json, sys
r = json.load(open('$L/attack3.out'))
print(r)
sys.exit(not (r['origin'] == '$U' and r['approve'] == '{\"ok\":false,\"reason\":\"refused\"}' and r['get'] == '{\"ok\":false,\"reason\":\"not_found\"}'))"
  hcheck "#646   ... the browser's update check after that load got approvald's worker, which removed the registration" sh -c "
    '$L/cdp' -sock '$L/c/s' wait 'navigator.serviceWorker.getRegistrations().then((r) => r.length === 0)' 60"
  { echo "P3=$P3"; cat <<'EOF'; } | guest
no_health_timer
E=$M/gate-effect
check "#646   ... P3 stays pending, its nonce unused" '[ "$(prow $P3)" = "pending - - 0" ] && [ ! -e $E/$P3 ]'
check "#646   ... phone setup again: ready, and it says to clear the box's website data in the phone's browser" '$A phone setup >$G/p.out 2>&1 &&
  grep -qF "clear the website data of https://$BOX in its browser" $G/p.out && [ "$(state)" = "ready " ]'
: > $G/p.out # it held the token
echo "fails=$fails"
EOF
  b open "$U/#$P3" >>"$LOG" 2>&1 || :
  hcheck "PLAN-G14   ... with no service worker left, the page shows P3" shows "Read the whole request."
  b eval "document.getElementById('go').click()" >>"$LOG" 2>&1 || :
  hcheck "PLAN-G14   ... and approves it" shows "Approved. The box runs the operation now."
  { echo "P3=$P3 R1=$R1 W2=$W2"; cat <<'EOF'; } | guest
no_health_timer
E=$M/gate-effect RS=/run/systemd/system
check "PLAN-G14   ... P3 runs once, signed by the page's passkey" 'for i in $(seq 50); do [ -e $E/$P3 ] && break; sleep 0.3; done; [ "$(cat $E/$P3)" = three ] &&
  for i in $(seq 50); do [ "$(prow $P3)" = "executed - boxadmin:pk:$(credhash $R1) 1" ] && break; sleep 0.3; done; [ "$(prow $P3)" = "executed - boxadmin:pk:$(credhash $R1) 1" ]'
$A pending deny --id $W2 >/dev/null 2>&1 || :
$A passkey revoke --id $R1 >/dev/null 2>&1 || :
systemctl stop phone-gate-front.service
rm -f $RS/agentbox-rootd.service.d/50-phone.conf $RS/agentboxd.service.d/50-phone.conf && systemctl daemon-reload && systemctl restart agentbox-rootd.service agentboxd.service
systemctl start agentbox-health.timer
check "the audit chain verifies" '$A audit verify'
check "no failed units" '[ -z "$(systemctl --failed --no-legend --plain)" ]'
cat /tmp/gate-check.log >&2
echo "fails=$fails"
EOF
  unbrowser
  hcheck "#354 the stub git, less, more and vi never ran" sh -c "[ ! -e '$L/ran' ]"
  rm -rf "${L:?}"
  echo 'systemctl poweroff' | root >/dev/null 2>&1 || :
  while running; do sleep 2; done ;;
*) die "unknown stage $s (install, release, serve, passkeys, phone, undo, memory, page)" ;;
esac; done
[ -n "${CHECKED:-}" ] || exit 0
! grep -q '^[0-9:]* FAIL' "$OUT" || die "phone gate failed; see $OUT and $LOG"
log "phone gate: all checks passed"
