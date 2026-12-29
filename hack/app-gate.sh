#!/bin/sh
# App gate (PLAN.md row 11-12; ARCHITECTURE.md §2, §2.1, §4.1, §4.2, §5.2, §5.3, §5.4, §6.1, §6.2, §11; issues #747,
# #748, #27, #750, #749, #752, #926) on the local QEMU VM, none mode, through the real rootd, auditd, proxy and podman,
# with a fake agentboxd: app.deploy's bind, then its build, then the app's pod, shim, ingress and egress, then its
# exposure on the tailnet, then its logs, rollback and removal.
#   hack/app-gate.sh [install|release|deploy|build|recover|runtime|ingress|full|reboot|egress|boot|exposure|lifecycle|limit ...]
# With no stage: install deploy.
# install  hack/gate.sh none: the unattended install and the release pipeline.
# release  installs this checkout as a new release on the running VM with its own install.sh, for iterating on a box
#          that install made.
# deploy   rootd starts tasks with no launch (AGENTBOX_TEST_NO_LAUNCH) and makes agent da's apps s0 to s6 as a first
#          deploy's Alloc does (AGENTBOX_TEST_APPS); agents da to dd, fa to fd and dz; a base planted in bases.list with its
#          archive and config digest, as a pull leaves them (no stage builds FROM it). Every deploy comes from a
#          fake agentboxd that claims Cedar's Run. Covers: a new app's deploy asks, and its P binds the copy,
#          cas/ctx/<casDigest>, root-owned with the store's modes and the context's bytes, the manifest's JCS hash, the
#          Containerfile's digest and its render FROM the base's config digest; each signed field changed against the
#          app's row (CAS, Containerfile and base digests, port, exposure, egress) asks, and a deploy that changes none
#          runs unsigned and builds nothing, its result the image the row records, with its INTENT and RESULT; a second deploy while the first
#          asks is ADMISSION_REJECTED{own_cas_pending}; a context past deploy.ctx_max_bytes, 65,536 entries or depth 64
#          is ADMISSION_REJECTED{context_too_large}; a link, USER and tailnet:443 refuse; each refusal with no P and no
#          new file under cas/; a quote writes nothing; a manifest swapped during the walk changes neither the bound port
#          nor manifestHash. Then three fresh agents fill a 40 MiB store: the deploy that doesn't fit is BUSY, with one ALERT
#          cas_full, right before a person reviews and clears a fourth one's workspace and right after it (#967), while a
#          signed taint.clear INTENT sent to auditd every 2 s is ACKed within 1 s and agent remove executes; and a context
#          of a million empty files is refused while rootd keeps answering.
# build    rootd starts tasks with no launch and holds its runner while $G/hold exists (AGENTBOX_TEST_CLAIM_HOLD); agents ba
#          and bb; the release's own base, which rootd pulls from Docker Hub at its start (needs the internet), and the
#          probe (hack/app-gate/probe) in each context. Approvals are approver #1's SSH signatures made on the Mac. Covers
#          PLAN-11: a new app's deploy, and a changed Containerfile, ask, and until the approval there is no M, build unit
#          or new image; after it the build runs once as app-<M> and the row records the image with every digest and
#          its previous, the holders moved; with a fake agentboxd's Run claim an unchanged redeploy runs unsigned and
#          builds nothing. ARCH15-1: a marker changed after the submit, and one changed while the claim is held, don't
#          reach the build's output, and a snapshot gone while the claim is held is STALE{cas_changed} with no INTENT
#          and no build. Inside RUN only lo, ENETUNREACH to public IPv4 and IPv6, and EOPNOTSUPP for btrfs ioctls. A
#          WORKDIR through a link, an autoupdate label and an ENV name with '*' are EFFECT_FAILED{image_workdir},
#          {image_label} and {image_env}, IMAGE_* in the DENY record agentbox audit denial shows, and the app keeps its
#          image. 0600, 0700, 0644 and 0755 entries build as 0444, 0555, 0444 and 0555. While a RUN sleeps, build/ and
#          the context copy are root's and read-only to app-<M> (CVE-2025-4953), the RUN runs inside the build unit, podman
#          stages its image copies in the app's store (TMPDIR), and a task its owner starts meanwhile leaves qgroups
#          consistent (#205). With auditd down, nothing builds.
# recover  rootd dies (AGENTBOX_TEST_CRASH) at app.deploy.building, with the build unit running, and at
#          app.deploy.recorded: at its restart each row settles failed and executed, with one build each, the unit
#          stopped, and a new app's row failed with its M kept. Needs build's setup.
# runtime  rootd starts tasks with no launch, agentboxd takes the sh CLI; agents ra and rb; the release's own base
#          (needs the internet) and the probe as the app's command, serving HTTP on its port 8000 and its file in /srv.
#          ra's first deploy of web, which a human approves, builds and runs it. Covers: the app runs as uid 71000+M
#          with no capabilities, no new privileges and the seccomp filter; inside, /sys/class/net lists only lo, public
#          connects give ENETUNREACH and a btrfs subvolume ioctl EOPNOTSUPP; rb's app.start, app.stop, app.restart and
#          app.status of web are NOT_FOUND_OR_NOT_OWNED, as a missing app's are; ra's app.stop and app.start, and a
#          tainted task's app.restart, run unsigned, the run dirs gone at the stop and remade at the start; eight
#          starts in a row, with a client after each, run; a pod that can't start is started again by systemd only to
#          its limit, and app.start then runs the app; agents an admin adds and removes while an app starts again and
#          again get and lose their accounts; the app container switched to Network=host (a drop-in on its unit) exits
#          78 before its command runs: EFFECT_FAILED, the row failed, the pod stopped, one ALERT app_failed; without
#          the drop-in it runs again; a restart of rootd or the firewall and a rootd crash leave it running and
#          watched; rootd restarted while the quota fence is up runs it again after the thaw, and no sooner (#898);
#          a rootd crash during an app.restart leaves the op settled and the app's row, units and run dirs in
#          agreement; one between an approved app.stop's INTENT and its first step (AGENTBOX_TEST_CRASH) ends it failed,
#          and web runs on; its user manager killed is one ALERT app_failed, also when the manager takes 3 s to end, and
#          app.start runs it again; its user manager stopped, and killed by systemd at the stop's timeout, is no failure,
#          and web runs again after rootd's restart.
# ingress  rb's first deploy of two reaches its port 127.0.0.1:45000+M with no reboot. Only PID 1 listens on each app's
#          port, on 127.0.0.1 alone, its socket ordered after the firewall, and nothing on [::1] there or on :443; the
#          port tuples are in nft and fwcheck passes; root and an agentbox-admin member reach the app, nobody and
#          agentbox-proxy get the firewall's reset; the ingress instance of app M sees only M's in/, so it can't reach
#          app M+1's socket; agent remove of a third agent, whose task restarts its app again and again, takes the app
#          down, with no app_failed and no failed unit. Makes runtime's setup if missing.
# full     2/0 filled to 95% of its limit (a file in data/images) alerts once over two qgroup checks: one ALERT
#          shared_stores_full.
# reboot   ra's web runs and serves a file in /srv, rb's two is stopped; then a committed update (root's os apply
#          --reinstall --install base-files, then its trial boot) and one more reboot: after each, web runs again with its
#          file, and two stays stopped. Needs the internet; makes runtime's setup if missing.
# egress   an app's way out (#750), through the box's own agentbox-proxy. A fake registry on the Mac
#          (hack/proxy-gate/registry: HTTPS with a throwaway CA) listens on 127.0.0.1:7900+ID, which vm.sh forwards to
#          the guest as 10.0.2.2, so the VM boots again unless it has that forward; on the box gate-dns answers
#          reg.gate.test, and the names no app may reach, with a public address that a NAT table sends on to it. ra's
#          app net is first deployed with no egress: no dir, socket, list or proxy variable. Its redeploy with
#          reg.gate.test:443 asks, its P binding the host; then the probe in it goes out as the gate asks it to. Covers:
#          the run dir's, the socket's and the list's modes; TLS end to end to the listed host, with one CONNECT record;
#          403 EGRESS_NOT_ALLOWLISTED{app} for an off-list host, one on common.list, one on ra's own list, a vendor and
#          a deputy host, IP literals and another port, with nothing at the registry and no question to rootd, each
#          refusal one DENY in the app form; plan gate A-G9's app clause: /_cache/ gets the bare 404, the cache store,
#          taint.db and the chain as they were; with auditd stopped, 503 AUDIT_UNAVAILABLE and nothing at the registry;
#          root, agentbox-proxy and another uid with the app's group get a close with no reply, and svc-proxy.sock takes
#          only root's calls; a proxy restart, a proxy crash and an app.restart with the proxy down each end with the
#          app going out again; app.revoke cuts a live tunnel while the app runs on, and counts its refusals; agent
#          remove of a third agent, whose task restarts its app again and again, and app.stop, which revokes before the
#          pod stops, leave nothing. Needs the internet; makes runtime's setup if missing.
# boot     a reboot with net running: it answers and goes out again, its socket bound again from task.list_live before
#          its pod started. Makes egress's setup and app if missing.
# exposure an app on the tailnet (#749), on a stand-in for Tailscale (hack/phone-gate: its CLI, its HTTPS front, a pinned
#          Chrome on the Mac with a virtual authenticator): no tailnet, login or key of anyone's. rootd runs the test
#          file.write effect, for asks a phone may approve. Covers: a first deploy with exposure tailnet runs exactly
#          the write of its port, 10000+M, and the front reaches the app there; what its agent reads names no port, URL,
#          Service or app number. §5.4 Origin isolation item 3: tailnet:443, and a Service on a box that has its name, are
#          FLOOR_NEVER{exposure_443} with no P. A redeploy as a Service on a box with no tag fails, and the app keeps
#          its image, port and entry, and runs; on a tagged box another agent's app is served as svc:<agent>-<app>.
#          Item 2: a confirmed passkey's assertion at each app's origin is refused, from the software authenticator, and
#          from the app's own page in the browser, which the Service's page can't even get; the approval page's on :443
#          approves, and the op runs. A foreign port, a foreign Service and, PLAN row 9-10 again, a /x handler on :443
#          each refuse phone approvals with one ALERT phone_serve, while an SSH signature approves, and writing them
#          off again rewrites no app's entry. tailscale serve reset turns the phone path off; phone setup brings all four
#          entries back. rootd dead right after a serve write (AGENTBOX_TEST_CRASH): the deploy fails, and rootd's start
#          removes the entry. agent remove takes its app's Service away; a new agent of the name that deploys the same
#          Service gets the reuse line, and the Mac's agentbox approve signs only once the name is typed. After a reboot
#          both apps answer, with no write. Needs the internet; makes runtime's setup if missing.
# lifecycle an app's logs, rollback and removal (#752), on the same stand-in for Tailscale, with no browser. ra's shop,
#          on the tailnet, logs what a visitor's request brings and what the gate plants. Covers: app.logs of a clean
#          task shows each planted token, email address, name, number of the app's and IP only as its fixed token, also
#          in a line that conmon split, taints the task, and leaves only its hash in the chain; with the log of rb's app
#          swapped for a link it fails and taints that task too. A rollback to a random digest is INVALID_ARGS; one to
#          v1, which the Mac's agentbox approve signs once 8 hex digits are typed, runs v1's image on the same /srv;
#          then the newer context's deploy builds again; a deploy that runs between a rollback's approval and its
#          execution (AGENTBOX_TEST_APP_HOLD) makes it STALE{cas_changed}; rootd dead right after the swap
#          (AGENTBOX_TEST_CRASH) starts the older image when it is back. agentbox app list, and app stop with auditd
#          stopped. app.remove, signed once the name is typed, closes the app's ports, takes it off the tailnet, ends
#          its account and archives its data; a new deploy of the name is app M+1. agentbox app remove, with rootd dead
#          after its first step, and with a serve write that fails, ends at rootd's next start. Needs the internet;
#          makes runtime's setup if missing.
# limit    as many apps as the box's RAM holds (#926), on this VM's 4 GB, with a disk as slow as an SD card until the reboot:
#          agent rl's new apps, one after another, until one is refused. Covers: each one builds and runs, and all of them
#          answer; no process of an app's slice was ended for memory; the slices' parts are 15% of RAM together, each at
#          least accounts.MinAppPart; an app's process has OOM score 0 and none of podman's memory settings. The refused
#          one is CAP_REACHED{live_apps} with the number of live apps, for another agent too, and leaves no P, stored file,
#          reservation, account or smaller part. With all of them live, a redeploy of one runs its new image, with nothing
#          in the page cache at its start. A part has a memory.high while a build runs in it, and only then. A build that
#          takes 200 MiB, a build in an app whose own process grows meanwhile until the part is full, and a redeploy of
#          that app then, each end EFFECT_FAILED{memory}, which rootd's journal, agentbox audit denial and the task's
#          ask.status say; the app keeps its image and every process. No other app restarts and no ALERT app_failed comes.
#          Once rl stops that app, as the answer says, the same deploy runs. agentbox app remove of one makes room for a
#          new one. After a reboot all of them run again. Agent remove rl then takes them all. Needs the internet; makes
#          runtime's setup if missing.
# PASS/FAIL lines go to .vm/app-gate.txt, command output to .vm/app-gate.log; exit 1 on any FAIL.
# AGENTBOX_VM_ID and AGENTBOX_ISO_DIR pass through to vm.sh and gate.sh. Test VMs only (password "x").
set -eu
ROOT=$(cd "$(dirname "$0")/.." && pwd)
cd "$ROOT"
VM="$ROOT/.vm"
[ $# -gt 0 ] || set -- install deploy
# the box's live apps share 15% of its RAM in equal parts of at least 72 MiB (#926): 4 GiB hold seven or eight, and the
# deploy stage asks for more on top of da's seven
case " $* " in *" deploy "*) export AGENTBOX_VM_MEM="${AGENTBOX_VM_MEM:-6144}" ;; esac
OUT="$VM/app-gate.txt" LOG="$VM/app-gate.log" RP=$((7900 + ${AGENTBOX_VM_ID:-0}))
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
# vcheck NAME: stdin runs as root on the VM, after the box half's helpers; PASS if it exits 0
vcheck() { if { echo ". /run/ag/lib.sh"; cat; } | root >>"$LOG" 2>&1; then log "PASS $1"; else log "FAIL $1"; fi; }
copylib() { { echo 'mkdir -p /run/ag && cat > /run/ag/lib.sh <<"AGEOF"'; cat hack/app-gate/lib.sh; echo 'AGEOF'
  echo 'cat > /run/ag/phone.sh <<"PHEOF"'; sed 's|^G=.*|G=/run/ag|' hack/phone-gate/lib.sh; echo 'PHEOF'; } | root || die "copy the box half"; }
failed() { grep -q '^[0-9:]* FAIL' "$OUT"; }
B=/var/lib/agentbox/current/bin/agentbox
# box CMD: CMD as root on the VM, after the box half's helpers; its stdout
box() { { echo ". /run/ag/lib.sh"; printf '%s\n' "$1"; } | root 2>>"$LOG"; }
# xcheck NAME and xbox CMD: vcheck and box with the phone gate's helpers (hack/phone-gate/lib.sh) too
xcheck() { if { echo ". /run/ag/phone.sh; . /run/ag/lib.sh"; cat; } | root >>"$LOG" 2>&1; then log "PASS $1"; else log "FAIL $1"; fi; }
xbox() { { echo ". /run/ag/phone.sh; . /run/ag/lib.sh"; printf '%s\n' "$1"; } | root 2>>"$LOG"; }
# hcheck, standin, guestbin, laptop, confirm, lapprove and the browser: the Mac's half of the phone gate
# shellcheck source=hack/phone-gate/host.sh
. hack/phone-gate/host.sh
# approve ID: approver #1's SSHSIG over row ID's H, made on the Mac with the VM key as the laptop makes it, through
# pending approve's stdin as the admin; PASS line NAME if rootd answers approved
approve() { sig=$(mktemp "$VM/sig.XXXXXX") && printf %s "$(box "h $2")" | ssh-keygen -q -Y sign -n agentbox-approve-v1 -f "$VM/id_vm" > "$sig" &&
  r=$(hack/vm.sh ssh "$B pending approve --id $2" < "$sig" 2>>"$LOG" || :); rm -f "$sig"; echo "approve $2: $r" >> "$LOG"
  if [ "$r" = '{"ok":true,"state":"approved"}' ]; then log "PASS $1"; else log "FAIL $1"; fi; }
# rowid NAME: the pending id a check stored as $G/NAME.id
rowid() { box "cat \$G/$1.id"; }
# probe: hack/app-gate/probe, built for the guest, at /tmp/app-probe on the VM
probe() { GOOS=linux GOARCH="$(cat "$VM/arch")" CGO_ENABLED=0 go build -o "$VM/app-probe" ./hack/app-gate/probe || die "build the probe"
  hack/vm.sh ssh 'cat > /tmp/app-probe' < "$VM/app-probe" || die "copy the probe"; }
reboot_vm() { old=$(bootid); echo 'systemctl reboot' | root >/dev/null 2>&1 || :; wait_boot "$old" 900 || die "no SSH after the reboot"; settle; }
# rsetup: the runtime stages' box, once a boot: rootd starts tasks with no launch, agentboxd takes the sh CLI; agents ra
# and rb, 100 asks and 200 ops a day; the probe; the release's own base, pulled from Docker Hub, ready
rsetup() {
  [ "$(box '[ -e $G/rsetup ] && echo set')" = set ] && return 0
  probe
  vcheck "setup: rootd starts tasks with no launch, agentboxd takes the sh CLI; agents ra and rb, 100 asks and 200 ops a day; the probe; the release's own base, pulled from Docker Hub, is ready" <<'EOF'
mkdir -p $RS/agentbox-rootd.service.d $RS/agentboxd.service.d &&
  printf '[Service]\nEnvironment=AGENTBOX_TEST_NO_LAUNCH=1\n' > $RS/agentbox-rootd.service.d/50-app-runtime.conf &&
  printf '[Service]\nEnvironment=AGENTBOX_TEST_CLI=sh\n' > $RS/agentboxd.service.d/50-app-gate.conf &&
  systemctl daemon-reload && systemctl restart agentbox-rootd.service agentboxd.service && systemctl is-active -q agentbox-rootd.service && systemctl is-active -q agentboxd.service &&
  budget ask.agent_24h=100 ask.agent_ops_24h=200 && for a in ra rb; do [ "$(sq "select count(*) from ids where kind='agent' and name=? and state='active'" $a)" = 1 ] ||
    $B agent add --name $a >/dev/null || exit 1; done && install -m 0755 /tmp/app-probe $G/probe || exit 1
i=0; until r=$(rbase) && [ -n "$r" ]; do i=$((i+1)); [ $i -lt 600 ] || exit 1; sleep 1; done; echo "$r" > $G/rbase && touch $G/rsetup
EOF
  ! failed || die "the box setup failed; see $OUT and $LOG" # the function's status: set -e ends the gate on a 1
}
# rdeploy AGENT APP [EGRESS]: AGENT's first deploy of APP from a context whose command is the probe's serve, or its
# redeploy with the egress list [EGRESS], which a human approves; then it builds and runs
rdeploy() {
  vcheck "$1's $([ -n "${3:-}" ] && echo "deploy of $2 with egress [$3]" || echo "first deploy of $2") asks" <<EOF
pctx $1 $2 '${3:-}' && deploy $1 $2 $2 && id=\$(pnd \$G/rep) && [ -n "\$id" ] && echo \$id > \$G/$2.id
EOF
  approve "  ... a human approves it" "$(rowid "$2")"
  vcheck "  ... then it builds and runs: the row says running, its pod, app and shim units are active, and the probe serves in it" <<EOF
id=\$(cat \$G/$2.id) && waitst \$id executed 900 && [ "\$(app $1 $2 state)" = running ] && [ "\$(units $1 $2)" = "active active active " ] || {
  echo "row \$(app $1 $2 state), units \$(units $1 $2)"; journalctl -b -u agentbox-rootd.service -o cat --no-pager | tail -30
  journalctl -b _UID=\$(auid $1 $2) -o cat --no-pager | tail -40; exit 1; }
i=0; until alog $1 $2 | grep -qx 'probe serve 127.0.0.1:8000'; do i=\$((i+1)); [ \$i -lt 60 ] || exit 1; sleep 1; done
EOF
}
vm_off() { echo 'systemctl poweroff' | root >/dev/null 2>&1 || :; i=0
  while running; do i=$((i+1)); [ $i -lt 60 ] || kill "$(cat "$VM/qemu.pid")"; sleep 2; done; }
# esetup: the egress stages' box, once a run: the fake registry on the Mac, a VM booted with its port forwarded (a
# reboot keeps that), and in the guest gate-dns, the registry's CA and env; then runtime's setup, and resolved, the NAT
# table and the firewall's tuple on this boot (enet)
esetup() {
  if [ -z "${RPID:-}" ]; then
    K="$VM/app-egress" TOKEN=$(od -An -N16 -tx1 /dev/urandom | tr -d ' \n')
    rm -rf "$K" && mkdir -p "$K" && go build -o "$K/registry" ./hack/proxy-gate/registry && GOOS=linux GOARCH="$(cat "$VM/arch")" CGO_ENABLED=0 go build -o "$K/gate-dns" ./hack/gate-dns ||
      die "build the fake registry and gate-dns"
    "$K/registry" -listen "127.0.0.1:$RP" -token "$TOKEN" -ca "$K/ca.pem" -log "$K/registry.log" >>"$LOG" 2>&1 & RPID=$!
    trap 'kill $RPID 2>/dev/null; cp "$K/registry.log" "$VM/app-gate-registry.log" 2>/dev/null || :' EXIT
    i=0; until [ -s "$K/ca.pem" ]; do i=$((i+1)); [ $i -lt 50 ] || die "the fake registry did not start"; sleep 0.2; done
    printf 'TOKEN=%s\nRP=%s\n' "$TOKEN" "$RP" > "$K/env"
    if ! running || [ "$(cat "$VM/app-gate.fwd" 2>/dev/null)" != "$(cat "$VM/qemu.pid")" ]; then
      ! running || vm_off
      { AGENTBOX_VM_FWD=$RP hack/vm.sh boot >>"$LOG" 2>&1 & }
      wait_boot none 900 || die "no SSH (see $VM/boot-*.log)"
      cp "$VM/qemu.pid" "$VM/app-gate.fwd"
    fi
    up
    tar -C "$K" -cf - env ca.pem gate-dns | hack/vm.sh ssh 'rm -rf /var/tmp/app-gate && mkdir /var/tmp/app-gate && tar -C /var/tmp/app-gate -xf -' || die "copy gate-dns and the CA"
  fi
  copylib
  rsetup
  vcheck "setup: resolved asks gate-dns, and reg.gate.test's public address leads to the fake registry, for agentbox-proxy too" <<'EOF'
[ -e $G/enet ] || { enet && touch $G/enet; } && . $W/env && curl -sS --max-time 20 --cacert $W/ca.pem --resolve reg.gate.test:$RP:10.0.2.2 https://reg.gate.test:$RP/hello | grep -qx 'hello from the fake registry'
EOF
  ! failed || die "the box setup failed; see $OUT and $LOG"
}
# edeploy: ra's app net, whose signed egress is reg.gate.test:443
edeploy() {
  rdeploy ra net '"reg.gate.test:443"'
  ! failed || die "ra's net does not run; see $OUT and $LOG"
}

# shellcheck source=hack/preflight.sh
. hack/preflight.sh
case " $* " in *" reboot "*) tsrepo ;; esac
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
  echo "sh /tmp/rel/install.sh --from-firstboot && systemctl restart agentbox-rootd.service agentboxd.service" |
    root >>"$LOG" 2>&1 || die "install.sh $V failed; see $LOG"
  log "installed release $V" ;;
deploy)
  up
  copylib
  sed -n -e '/^clearrec() {/,/^}/p' -e '/^person() {/,/^}/p' hack/pending-gate/lib.sh | hack/vm.sh ssh 'cat > /tmp/clearrec.sh' || die "copy clearrec and person"
  vcheck "setup: rootd starts tasks with no launch and makes da's apps s0 to s6, agentboxd takes the sh CLI; agents da to dd, fa to fd and dz; the planted base in bases.list" <<'EOF'
mkdir -p $RS/agentbox-rootd.service.d $RS/agentboxd.service.d &&
  printf '[Service]\nEnvironment=AGENTBOX_TEST_NO_LAUNCH=1 AGENTBOX_TEST_APPS=da/s0,da/s1,da/s2,da/s3,da/s4,da/s5,da/s6\n' > $RS/agentbox-rootd.service.d/50-app-gate.conf &&
  printf '[Service]\nEnvironment=AGENTBOX_TEST_CLI=sh\n' > $RS/agentboxd.service.d/50-app-gate.conf &&
  systemctl daemon-reload && systemctl restart agentbox-rootd.service agentboxd.service && systemctl is-active -q agentbox-rootd.service && systemctl is-active -q agentboxd.service &&
  for a in da db dc dd fa fb fc fd; do $B agent add --name $a >/dev/null || exit 1; done && $B agent add --name dz --disk-bytes 8589934592 >/dev/null &&
  plant && grep -qxF "$BASE" $BL && [ "$(sq "select count(*) from apps where owner='da' and state='stopped'")" = 7 ]
EOF
  failed && die "the box setup failed; see $OUT and $LOG"

  # --- the bind ---
  vcheck "a new app's deploy, claimed Run, asks; its P binds cas/ctx/<casDigest>, root 0555 with files 0444 and run 0555 and the context's bytes, the manifest's JCS hash, the Containerfile's digest and its render FROM the base's config digest" <<'EOF'
ctx da web && deploy da web web && id=$(pnd $G/rep) && d=$(bnd $id casDigest) && o=$CAS/ctx/$d && echo "$id $d" &&
  [ "$(bnd $id new)" = 1 ] && [ "$(bnd $id appId)" = 0 ] && [ "$(stat -c '%U %a' $o)" = "root 555" ] &&
  [ "$(stat -c %a $o/agentbox-app.json $o/Containerfile $o/run | tr '\n' ' ')" = "444 444 555 " ] && diff -r $o $WS/da/web &&
  [ "$(bnd $id manifestHash)" = "$(python3 -c 'import hashlib,json,sys; print(hashlib.sha256(json.dumps(json.load(open(sys.argv[1])),sort_keys=True,separators=(",",":")).encode()).hexdigest())' $o/agentbox-app.json)" ] &&
  [ "$(bnd $id containerfileDigest)" = "$(sha256sum < $o/Containerfile | cut -c1-64)" ] &&
  [ "$(sq "select json_extract(plaintext, '\$.containerfile') from pending where id=?" $id)" = "$(printf 'FROM %s\nCOPY . /app\nCMD ["/app/run"]' $CFG)" ] &&
  [ "$(sq "select json_extract(plaintext, '\$.diff') from pending where id=?" $id)" = "$(printf 'add Containerfile\nadd agentbox-app.json\nadd run')" ] &&
  deny $id
EOF
  vcheck "the sign rule, first: each of s0 to s6, with no deploy recorded, asks; a human denies each" <<'EOF'
for s in s0 s1 s2 s3 s4 s5 s6; do deploy da $s web > /dev/null && id=$(pnd $G/rep) && [ -n "$id" ] || exit 1
  echo "$(bnd $id casDigest) $(bnd $id containerfileDigest) $(bnd $id baseDigest)" > $G/sign.$s; deny $id; done
  [ "$(sort -u $G/sign.s* | wc -l)" = 1 ]
EOF
  vcheck "the sign rule: rows that record that deploy and an image, but for one signed field each: s1 another CAS digest, s2 Containerfile digest, s3 base digest, s4 port, s5 exposure, s6 egress; s0 none" <<'EOF'
systemctl stop agentboxd.service agentbox-rootd.service && read -r c f b < $G/sign.s0 && python3 - $DB "$c" "$f" "$b" <<'PY'
import sqlite3, sys
db, c, f, b = sys.argv[1:]
o, img = "f" * 64, "e" * 64
d = sqlite3.connect(db)
for name, (cc, ff, bb, port, exp, eg) in {"s0": (c, f, b, 8000, "none", "[]"), "s1": (o, f, b, 8000, "none", "[]"), "s2": (c, o, b, 8000, "none", "[]"),
        "s3": (c, f, o, 8000, "none", "[]"), "s4": (c, f, b, 9000, "none", "[]"), "s5": (c, f, b, 8000, "tailnet", "[]"),
        "s6": (c, f, b, 8000, "none", '["api.example.com:443"]')}.items():
    d.execute("update apps set ctx_digest=?, containerfile_digest=?, base_digest=?, port=?, exposure=?, egress=?, image_digest=? where owner='da' and name=?",
              (cc, ff, bb, port, exp, eg, img, name))
d.commit()
PY
r=$?; systemctl start agentbox-rootd.service agentboxd.service && systemctl is-active -q agentbox-rootd.service && systemctl is-active -q agentboxd.service && exit $r
EOF
  vcheck "  ... claimed Run, s1 to s6 each ask, and s0, which changes no signed field, runs unsigned and builds nothing (#748): its run row executed with the image its row records, with its INTENT and RESULT" <<'EOF'
for s in s1 s2 s3 s4 s5 s6; do deploy da $s web > /dev/null && id=$(pnd $G/rep) && [ -n "$id" ] || { echo "$s did not ask"; exit 1; }; deny $id; done
  deploy da s0 web && [ "$(okdigest $G/rep)" = "$(printf 'e%.0s' $(seq 64))" ] && r=$(sq "select id from pending where task=? and kind='run'" "$t") && [ -n "$r" ] &&
  [ "$(sq 'select state from pending where id=?' $r)" = executed ] && [ "$(recs $r INTENT)" = 1 ] && [ "$(recs $r RESULT)" = 1 ] &&
  ! journalctl -b -u agentbox-rootd.service -o cat --no-pager | grep -q "pending $r: .* builds cas/ctx/"
EOF
  vcheck "a second deploy while the first asks is ADMISSION_REJECTED{own_cas_pending}, with no new file under cas/" <<'EOF'
deploy da web web > /dev/null && id=$(pnd $G/rep) && [ -n "$id" ] && stored > $G/before && ctx da web2 x=2 && deploy da web2 web2 &&
  [ "$(code $G/rep) $(what $G/rep)" = "ADMISSION_REJECTED own_cas_pending" ] && nonew $G/before && deny $id
EOF
  vcheck "past deploy.ctx_max_bytes (1 MiB here), 65,536 entries or depth 64: ADMISSION_REJECTED{context_too_large} with each limit, no P and no new file under cas/" <<'EOF'
budget deploy.ctx_max_bytes=1048576 && ctx da c1 && head -c 1048577 /dev/zero > $WS/da/c1/big &&
  ctx da c2 && python3 -c 'import os,sys; [open(os.path.join(sys.argv[1], "f%05d" % i), "w").close() for i in range(65534)]' $WS/da/c2 &&
  ctx da c3 && mkdir -p "$WS/da/c3/$(seq -s/ 1 64 | sed 's/[0-9]*/d/g')" && touch "$WS/da/c3/$(seq -s/ 1 64 | sed 's/[0-9]*/d/g')/f" &&
  n=$(rows) && stored > $G/before &&
  for c in c1:1048576 c2:65536 c3:64; do deploy da web ${c%:*} || exit 1
    [ "$(code $G/rep) $(what $G/rep) $(den $G/rep limit)" = "ADMISSION_REJECTED context_too_large ${c#*:}" ] || exit 1; done &&
  [ "$(rows)" = "$n" ] && nonew $G/before && [ "$(held)" = 0 ]; r=$?; budget; exit $r
EOF
  vcheck "a link, a USER and tailnet:443 refuse: INVALID_ARGS at /context and /context/USER, FLOOR_NEVER{exposure_443}, each with no P and no new file under cas/" <<'EOF'
ctx da l1 && ln -s /etc/shadow $WS/da/l1/x && ctx da u1 "Containerfile=FROM $BASE
USER app
" && ctx da e1 'agentbox-app.json={"v":1,"port":443,"exposure":"tailnet","egress":[]}' && n=$(rows) && stored > $G/before &&
  deploy da web l1 && [ "$(code $G/rep) $(ptr $G/rep)" = "INVALID_ARGS /context" ] &&
  deploy da web u1 && [ "$(code $G/rep) $(ptr $G/rep)" = "INVALID_ARGS /context/USER" ] &&
  deploy da web e1 && [ "$(code $G/rep) $(what $G/rep)" = "FLOOR_NEVER exposure_443" ] &&
  [ "$(rows)" = "$n" ] && nonew $G/before && [ "$(held)" = 0 ]
EOF
  vcheck "a quote of a deploy reads and writes nothing: a signed CLI ask, inexact, no row, no file under cas/, no reservation" <<'EOF'
n=$(rows) && stored > $G/before && t=$(tnew da) &&
  fake "{\"op\":\"task.op\",\"name\":\"ask.quote\",\"task\":\"$t\",\"agent\":\"da\",\"args\":{\"ops\":[{\"name\":\"app.deploy\",\"args\":{\"app\":\"web\",\"context\":\"web\"}}]},\"cedar\":{\"outcome\":\"run\",\"cause\":\"\",\"denial\":null,\"policyDigest\":\"$(pd)\",\"taintEpochs\":$(epochs $t)},\"itemsCedar\":[{\"outcome\":\"run\",\"cause\":\"\",\"denial\":null}]}" > $G/rep &&
  cat $G/rep && grep -qF '"items":[{"cost":"ask_cli","reason":"signed","exact":false' $G/rep && [ "$(rows)" = "$n" ] && nonew $G/before && [ "$(held)" = 0 ]
EOF
  vcheck "a manifest swapped between ports 8000 and 9000 during the walk changes neither the bound port nor manifestHash: each is the stored copy's" <<'EOF'
ctx da race && python3 -c 'import os,sys; [open(os.path.join(sys.argv[1], "f%04d" % i), "wb").write(b"x" * 4096) for i in range(2000)]' $WS/da/race &&
  rm -f $G/stop
( d=$WS/da/race; while [ ! -e $G/stop ]; do for p in 8000 9000; do printf '{"v":1,"port":%s,"exposure":"none","egress":[]}' $p > $d/.m && mv $d/.m $d/agentbox-app.json; done; done ) &
ok=0; for i in 1 2 3 4 5 6 7 8; do deploy da web race > /dev/null; id=$(pnd $G/rep) || continue
    o=$CAS/ctx/$(bnd $id casDigest); p=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["port"])' $o/agentbox-app.json)
    h=$(python3 -c 'import hashlib,json,sys; print(hashlib.sha256(json.dumps(json.load(open(sys.argv[1])),sort_keys=True,separators=(",",":")).encode()).hexdigest())' $o/agentbox-app.json)
    echo "bound $(bnd $id port) $(bnd $id manifestHash); stored $p $h"; [ "$(bnd $id port)" = "$p" ] && [ "$(bnd $id manifestHash)" = "$h" ] || { touch $G/stop; exit 1; }
    ok=$((ok+1)); deny $id; done; touch $G/stop; wait; [ $ok -ge 1 ]
EOF
  # --- a full store, and a context of a million names ---
  vcheck "three agents fill a 40 MiB store: fa and fb ask, fc's deploy that doesn't fit is BUSY twice; then a person reviews and clears workspace fd, executed within 60 s of the approval, clean and one epoch up, and fc's third deploy is BUSY too, each for want of room in the store, with one ALERT cas_full in all; meanwhile a signed taint.clear INTENT sent to auditd every 2 s is ACKed within 1 s, and agent remove of dd executes" <<'EOF'
asend() { $B audit send --timeout 10s --socket /run/agentbox-audit/rootd.sock "$1"; }
. /tmp/clearrec.sh && collected && budget cas.max_bytes=41943040 && for a in fa fb fc; do ctx $a fill && head -c 16777216 /dev/urandom > $WS/$a/fill/blob && chown ag-$a $WS/$a/fill/blob; done &&
  asend '{"type":"TAINT","subject":"workspace:zz#99","source":"gate"}' &&
  e=$(asend '{"type":"taint.subject","subject":"workspace:zz#99"}' | sed -n 's/.*"tainted":true,"epoch":\([0-9]*\).*/\1/p') &&
  echo "in a full store" > $WS/fd/notes && chown ag-fd $WS/fd/notes && asend '{"type":"TAINT","subject":"workspace:fd#'$(( $(id -u ag-fd) - 70000 ))'","source":"gate"}' && person key &&
  a0=$(alerts cas_full); rm -f $G/stop $G/acks $G/c3
( while [ ! -e $G/stop ]; do r=$(clearrec 'workspace:zz#99' "$e" | head -n 1); s=$(date +%s%N)
      asend "$r" > /dev/null && echo $(( ($(date +%s%N) - s) / 1000000 )) >> $G/acks || echo fail >> $G/acks; sleep 2; done ) &
  deploy fa web fill > $G/a1 && deploy fb web fill > $G/b1 && deploy fc web fill > $G/c1 && deploy fc web fill > $G/c2 &&
  id=$(person ask taint review fd) && person sign $id && person ends $id && deploy fc web fill > $G/c3 &&
  $B agent remove --name dd && sleep 6; touch $G/stop; wait
  cat $G/acks; echo "$(code $G/a1) $(code $G/b1) $(code $G/c1) $(code $G/c2) $(code $G/c3) alerts $(( $(alerts cas_full) - a0 ))"
  cat $AU/seg-*.jsonl | grep '"type":"DENY"' | grep '"op":"app.deploy"' | tail -4; sq "select group_concat(kind || ' ' || size, ', ') from cas"
  journalctl -b -u agentbox-rootd.service -o cat --no-pager | grep -E 'DENY by=floor op=app.deploy|cas' | tail -8
  [ "$(code $G/a1) $(code $G/b1) $(code $G/c1) $(code $G/c2) $(code $G/c3)" = "NEEDS_SIGNATURE NEEDS_SIGNATURE BUSY BUSY BUSY" ] && crowded $G/c1 && crowded $G/c2 && crowded $G/c3 && [ $(( $(alerts cas_full) - a0 )) = 1 ] &&
  [ "$(grep -c . $G/acks)" -ge 3 ] && ! grep -qv '^[0-9]*$' $G/acks && [ "$(sort -n $G/acks | tail -1)" -lt 1000 ] &&
  [ "$(sq "select state from ids where kind='agent' and name='dd'")" = retired ]; r=$?
  deny "$(pnd $G/a1)"; deny "$(pnd $G/b1)"; budget; exit $r
EOF
  vcheck "a context of a million empty files is ADMISSION_REJECTED{context_too_large} at 65,536 entries, while rootd answers a probe every half second within 2 s" <<'EOF'
c0=$(date +%s) && ctx dz m && mkdir -p $WS/dz/m/f && python3 -c 'import os,sys
d = os.open(sys.argv[1], os.O_RDONLY)
for i in range(1000000):
    os.close(os.open("%07d" % i, os.O_WRONLY | os.O_CREAT, 0o644, dir_fd=d))' $WS/dz/m/f && [ "$(ls -f $WS/dz/m/f | wc -l)" -ge 1000000 ] &&
  echo "a million files in $(( $(date +%s) - c0 )) s" &&
  t2=$(tnew dz) && [ -n "$t2" ] || exit 1
rm -f $G/stop $G/probes; s=$(date +%s)
( while [ ! -e $G/stop ]; do op dz $t2 system.info '{}' $G/probe > /dev/null; cut -d' ' -f1 $G/probe >> $G/probes; sleep 0.5; done ) &
  deploy dz app m; e=$(date +%s); sleep 1; touch $G/stop; wait
  echo "the deploy took $((e - s)) s; probes $(sort -n $G/probes | tr '\n' ' ')"
  [ "$(code $G/rep) $(what $G/rep) $(den $G/rep limit)" = "ADMISSION_REJECTED context_too_large 65536" ] &&
  [ "$(grep -c . $G/probes)" -ge 1 ] && [ "$(sort -n $G/probes | tail -1)" -lt 2000 ] && [ "$(held)" = 0 ]
EOF
  failed && exit 1
  log "app gate: all checks passed" ;;
build)
  up
  copylib
  probe
  # ask.agent_24h and ask.agent_ops_24h count a name's asks, a removed agent's too: a rerun on the same box re-adds ba and bb
  vcheck "setup: rootd starts tasks with no launch and holds its runner while \$G/hold exists, agentboxd takes the sh CLI; agents ba and bb, 100 asks and 200 ops a day; the release's own base, pulled from Docker Hub, is ready" <<'EOF'
mkdir -p $RS/agentbox-rootd.service.d $RS/agentboxd.service.d &&
  printf '[Service]\nEnvironment=AGENTBOX_TEST_NO_LAUNCH=1 AGENTBOX_TEST_CLAIM_HOLD=%s\n' $G/hold > $RS/agentbox-rootd.service.d/50-app-build.conf &&
  printf '[Service]\nEnvironment=AGENTBOX_TEST_CLI=sh\n' > $RS/agentboxd.service.d/50-app-gate.conf && rm -f $G/hold &&
  systemctl daemon-reload && systemctl restart agentbox-rootd.service agentboxd.service && systemctl is-active -q agentbox-rootd.service && systemctl is-active -q agentboxd.service &&
  budget ask.agent_24h=100 ask.agent_ops_24h=200 && rm -f $G/*.id && for a in ba bb; do $B agent add --name $a >/dev/null || exit 1; done && install -m 0755 /tmp/app-probe $G/probe &&
  i=0; until r=$(rbase) && [ -n "$r" ]; do i=$((i+1)); [ $i -lt 600 ] || exit 1; sleep 1; done; echo "$r" > $G/rbase; echo "base $r ready after $i s"
EOF
  failed && die "the box setup failed; see $OUT and $LOG"
  # podman stages each image it loads, commits or saves in TMPDIR, the host's /var/tmp unless set, outside every qgroup
  vcheck "setup: a watch lists every entry an app's uid makes in the host's /var/tmp, each 0.2 s, while the builds run" <<'EOF'
systemctl stop app-gate-vartmp.service 2>/dev/null; rm -f $G/vartmp && touch $G/vartmp &&
  systemd-run --unit=app-gate-vartmp --collect --quiet sh -c "while :; do find /var/tmp -mindepth 1 -maxdepth 1 -uid +71000 -printf '%TT %u %p\\n' >> $G/vartmp; sleep 0.2; done" &&
  sleep 1 && systemctl is-active -q app-gate-vartmp.service
EOF

  # --- PLAN-11: a signature before any build step ---
  vcheck "PLAN-11: a new app's deploy asks, and until its approval there is no M, no app account, no build unit and no image" <<'EOF'
bctx ba web "Containerfile=$(cf 'COPY . /app' 'RUN /app/probe' 'RUN cat /app/marker' 'CMD ["/app/run"]')" && deploy ba web web && id=$(pnd $G/rep) &&
  [ -n "$id" ] && echo $id > $G/web1.id && sleep 3 && [ -z "$(app ba web m)" ] && ! getent passwd | grep -q '^app-' && [ "$(built $id)" = 0 ]
EOF
  approve "  ... a human approves it" "$(rowid web1)"
  vcheck "  ... then the build runs once, as app-<M>, and its app runs: the row records the image, the context, manifest, Containerfile and base digests and deployed_at, CAS holds the context for app:<M>, logs/build.log has the build's output, and build/ and the saved archive are gone" <<'EOF'
id=$(cat $G/web1.id) && waitst $id executed 900 && m=$(app ba web m) && img=$(app ba web image_digest) && echo "app-$m image $img" && echo $img > $G/web.img1 &&
  [ -n "$img" ] && [ "$(sq "select json_extract(result, '\$.digest') from pending where id=?" $id)" = "$img" ] && [ "$(built $id)" = 1 ] &&
  [ "$(app ba web ctx_digest)" = "$(bnd $id casDigest)" ] && [ "$(app ba web containerfile_digest)" = "$(bnd $id containerfileDigest)" ] &&
  [ "$(app ba web base_digest)" = "$(bnd $id baseDigest)" ] && [ "$(app ba web manifest_hash)" = "$(bnd $id manifestHash)" ] &&
  [ "$(app ba web state)" = running ] && [ "$(app ba web 'deployed_at > 0')" = 1 ] && [ -z "$(app ba web prev_image_digest)" ] &&
  [ "$(sq "select group_concat(holder) from cas_refs where kind='ctx' and digest=?" "$(bnd $id casDigest)")" = "app:$m" ] &&
  images ba web | grep -qx "$img" && [ -s $(ad ba web)/logs/build.log ] && [ ! -e $(ad ba web)/build ] && [ ! -e $(ad ba web)/image.tar ]
EOF
  vcheck "  ... inside RUN, /sys/class/net lists only lo, a UDP and a TCP connect to public IPv4 and IPv6 addresses get ENETUNREACH, and BTRFS_IOC_SUBVOL_CREATE gets EOPNOTSUPP, with the high cmd bits set too (TCGETS ENOTTY)" <<'EOF'
l=$(ad ba web)/logs/build.log && grep '^probe ' $l && grep -qx 'probe net lo <nil>' $l && [ "$(grep -c '^probe connect .* errno 101$' $l)" = 8 ] &&
  grep -qx 'probe ioctl 0x5000940e errno 95' $l && grep -qx 'probe ioctl 0xffffffff5000940e errno 95' $l && grep -qx 'probe ioctl 0x5401 errno 25' $l
EOF
  vcheck "PLAN-11: a changed Containerfile asks, and until its approval no build unit, podman build or new image exists" <<'EOF'
images ba web > $G/img.before && bctx ba web2 "Containerfile=$(cf 'COPY . /app' 'RUN cat /app/marker' 'LABEL org.opencontainers.image.title=two' 'CMD ["/app/run"]')" &&
  deploy ba web web2 && id=$(pnd $G/rep) && [ -n "$id" ] && echo $id > $G/web2.id && [ "$(bnd $id containerfileDigest)" != "$(app ba web containerfile_digest)" ] &&
  sleep 5 && [ "$(built $id)" = 0 ] && images ba web | cmp -s - $G/img.before && [ "$(app ba web image_digest)" = "$(cat $G/web.img1)" ]
EOF
  approve "  ... a human approves it" "$(rowid web2)"
  vcheck "  ... after it the build runs once, and the row records the new image with the first as its previous, and moves the holders" <<'EOF'
id=$(cat $G/web2.id) && old=$(cat $G/web.img1) && waitst $id executed 900 && new=$(app ba web image_digest) && echo $new > $G/web.img2 &&
  [ "$(built $id)" = 1 ] && [ -n "$new" ] && [ "$new" != "$old" ] && [ "$(app ba web prev_image_digest)" = "$old" ] &&
  [ "$(app ba web prev_ctx_digest)" = "$(bnd $(cat $G/web1.id) casDigest)" ] && m=$(app ba web m) &&
  [ "$(sq "select group_concat(holder) from cas_refs where kind='ctx' and digest=?" "$(app ba web prev_ctx_digest)")" = "app:$m:prev" ] &&
  images ba web | grep -qx "$new" && images ba web | grep -qx "$old"
EOF
  vcheck "  control: with the fake agentboxd's Run claim, an unchanged redeploy runs unsigned and builds nothing: its result is the image the row records, with its INTENT and RESULT" <<'EOF'
img=$(cat $G/web.img2) && images ba web > $G/img.before && n=$(journalctl -b -u agentbox-rootd.service -o cat --no-pager | grep -c ' builds cas/ctx/') &&
  deploy ba web web2 && [ "$(okdigest $G/rep)" = "$img" ] && r=$(sq "select id from pending where task=? and kind='run'" "$t") && [ -n "$r" ] &&
  [ "$(st $r)" = executed ] && [ "$(recs $r INTENT)" = 1 ] && [ "$(recs $r RESULT)" = 1 ] && [ "$(app ba web image_digest)" = "$img" ] &&
  [ "$(journalctl -b -u agentbox-rootd.service -o cat --no-pager | grep -c ' builds cas/ctx/')" = "$n" ] && images ba web | cmp -s - $G/img.before
EOF

  # --- ARCH15-1: a context changed after approval doesn't build ---
  vcheck "ARCH15-1: a deploy asks; its context's marker is changed in the workspace after the submit" <<'EOF'
bctx ba m1 marker=one && deploy ba web m1 && id=$(pnd $G/rep) && [ -n "$id" ] && echo $id > $G/m1.id && printf 'two\n' > $WS/ba/m1/marker
EOF
  approve "  ... a human approves it" "$(rowid m1)"
  vcheck "  ... the build got the bound bytes: RUN printed one, never two" <<'EOF'
id=$(cat $G/m1.id) && waitst $id executed 900 && l=$(ad ba web)/logs/build.log && grep -qx one $l && ! grep -qx two $l && [ "$(built $id)" = 1 ]
EOF
  vcheck "ARCH15-1: a deploy asks, and rootd's runner will hold before its claim" <<'EOF'
bctx ba m2 marker=three && deploy ba web m2 && id=$(pnd $G/rep) && [ -n "$id" ] && echo $id > $G/m2.id && touch $G/hold
EOF
  approve "  ... a human approves it" "$(rowid m2)"
  vcheck "  ... while the claim is held, its marker changes in the workspace; then the build got the bound bytes: three, never four" <<'EOF'
id=$(cat $G/m2.id) && sleep 2 && [ "$(st $id)" = approved ] && printf 'four\n' > $WS/ba/m2/marker && rm -f $G/hold && waitst $id executed 900 &&
  l=$(ad ba web)/logs/build.log && grep -qx three $l && ! grep -qx four $l && [ "$(built $id)" = 1 ]
EOF
  vcheck "ARCH15-1: a deploy asks, and rootd's runner will hold before its claim" <<'EOF'
bctx ba m3 marker=five && deploy ba web m3 && id=$(pnd $G/rep) && [ -n "$id" ] && echo $id > $G/m3.id && touch $G/hold
EOF
  approve "  ... a human approves it" "$(rowid m3)"
  vcheck "  ... its snapshot cas/ctx/<casDigest> goes while the claim is held: the row is refused STALE{cas_changed} with no INTENT and no build, and the app keeps its image" <<'EOF'
id=$(cat $G/m3.id) && img=$(app ba web image_digest) && sleep 2 && [ "$(st $id)" = approved ] && rm -rf $CAS/ctx/$(bnd $id casDigest) && rm -f $G/hold &&
  waitst $id refused 120 && [ "$(rsn $id)" = STALE:cas_changed ] && [ "$(recs $id INTENT)" = 0 ] && [ "$(built $id)" = 0 ] && [ "$(app ba web image_digest)" = "$img" ]
EOF

  # --- the image check on what the build made ---
  for x in "w:image_workdir:IMAGE_WORKDIR:RUN ln -s /tmp /l:WORKDIR /l/x" "l:image_label:IMAGE_AUTOUPDATE_LABEL:LABEL io.containers.autoupdate=registry:RUN true" \
    "e:image_env:IMAGE_ENV:ENV a*b=1:RUN true"; do
    n=${x%%:*} r=${x#*:}; what=${r%%:*} r=${r#*:}; code=${r%%:*} r=${r#*:}; l1=${r%%:*} l2=${r#*:}
    vcheck "the image check: a build with '$l1' and '$l2' asks" <<EOF
app ba web image_digest > \$G/img.keep && images ba web > \$G/img.before && bctx ba i$n "Containerfile=\$(cf 'COPY . /app' '$l1' '$l2' 'CMD ["/app/run"]')" &&
  deploy ba web i$n && id=\$(pnd \$G/rep) && [ -n "\$id" ] && echo \$id > \$G/i$n.id
EOF
    approve "  ... a human approves it" "$(rowid i$n)"
    vcheck "  ... the build runs and the check refuses its image: EFFECT_FAILED{$what} to the agent, $code in the DENY record the human reads with agentbox audit denial; the image is removed, and the app keeps its image" <<EOF
id=\$(cat \$G/i$n.id) && img=\$(cat \$G/img.keep) && [ -n "\$img" ] && waitst \$id failed 900 && [ "\$(rsn \$id)" = EFFECT_FAILED:$what ] &&
  [ "\$(built \$id)" = 1 ] && denied \$id $what $code && [ "\$(app ba web image_digest)" = "\$img" ] && images ba web | cmp -s - \$G/img.before
EOF
  done
  vcheck "a context with 0600, 0700, 0644 and 0755 entries builds: the build got them 0444, 0555, 0444 and 0555, and the row's context is the bound casDigest, the copy's hash" <<'EOF'
bctx ba md "Containerfile=$(cf 'COPY . /app' 'RUN stat -c "%a %n" /app/d700 /app/d700/f600 /app/f700 /app/f644 /app/f755' 'CMD ["/app/run"]')" &&
  d=$WS/ba/md && mkdir -m 0700 $d/d700 && printf a > $d/d700/f600 && chmod 0600 $d/d700/f600 && printf b > $d/f700 && chmod 0700 $d/f700 &&
  printf c > $d/f644 && chmod 0644 $d/f644 && printf e > $d/f755 && chmod 0755 $d/f755 && chown -R ag-ba $d && deploy ba web md && id=$(pnd $G/rep) && [ -n "$id" ] && echo $id > $G/md.id
EOF
  approve "  ... a human approves it" "$(rowid md)"
  vcheck "  ... (the build's stat)" <<'EOF'
id=$(cat $G/md.id) && waitst $id executed 900 && l=$(ad ba web)/logs/build.log && grep -qx '555 /app/d700' $l && grep -qx '444 /app/d700/f600' $l &&
  grep -qx '555 /app/f700' $l && grep -qx '444 /app/f644' $l && grep -qx '555 /app/f755' $l && [ "$(app ba web ctx_digest)" = "$(bnd $id casDigest)" ]
EOF
  vcheck "CVE-2025-4953: a build whose RUN sleeps asks" <<'EOF'
bctx ba sl "Containerfile=$(cf 'COPY . /app' 'RUN sleep 40' 'CMD ["/app/run"]')" && deploy ba web sl && id=$(pnd $G/rep) && [ -n "$id" ] && echo $id > $G/sl.id
EOF
  approve "  ... a human approves it" "$(rowid sl)"
  vcheck "  ... while RUN runs, in the build unit's cgroup: build/ is root's 0750 with the app's group and the context copy root's 0555 with files 0444, so app-<M> can't write either, and its RUN's process runs as app-<M> inside agentbox-build-<id>" <<'EOF'
id=$(cat $G/sl.id) && m=$(app ba web m) && u=$((71000 + m)) && i=0; until p=$(pgrep -u $u -x sleep | head -1) && [ -n "$p" ]; do i=$((i+1)); [ $i -lt 300 ] || exit 1; sleep 1; done
  b=$(ad ba web)/build c=$(ad ba web)/build/$(bnd $id casDigest) && stat -c '%U %G %a %n' $b $c $c/* && cat /proc/$p/cgroup &&
  [ "$(stat -c '%U %G %a' $b)" = "root app-$m 750" ] && [ "$(stat -c '%U %a' $c)" = "root 555" ] && [ "$(stat -c %a $c/marker $c/run | tr '\n' ' ')" = "444 555 " ] &&
  ! runuser -u app-$m -- touch $c/x 2>/dev/null && ! runuser -u app-$m -- touch $b/x 2>/dev/null && ! runuser -u app-$m -- sh -c "echo x >> $c/marker" 2>/dev/null &&
  grep -q "/agentbox-build-$id.service/" /proc/$p/cgroup
EOF
  vcheck "  ... while RUN runs, the build unit's TMPDIR, where podman stages its image copies, is app-<M>'s own store, in the owner's 1/N" <<'EOF'
id=$(cat $G/sl.id) && s=$(ad ba web)/storage && e=$(systemctl --user -M app-$(app ba web m)@ show -p Environment --value agentbox-build-$id.service) &&
  echo "unit environment: $e" && case " $e " in *" TMPDIR=$s "*) ;; *) exit 1 ;; esac
EOF
  vcheck "  ... while RUN runs, the owner starts a task, whose workspace snapshot goes into its qgroup 1/N, and qgroups stay consistent: the build's copies of the base and the context share no extents with the bases or cas/ (§4.1, #205)" <<'EOF'
id=$(cat $G/sl.id) && k=$(dmesg | grep -c 'qgroup marked inconsistent'); q=$(journalctl -b -u agentbox-rootd.service -o cat --no-pager | grep -c 'qgroups are inconsistent')
  [ "$(st $id)" = executing ] && t=$(tnew ba) && [ -n "$t" ] && echo "task $t" && sleep 3 && [ "$(st $id)" = executing ] &&
  [ "$(dmesg | grep -c 'qgroup marked inconsistent')" = "$k" ] && [ "$(journalctl -b -u agentbox-rootd.service -o cat --no-pager | grep -c 'qgroups are inconsistent')" = "$q" ]
EOF
  vcheck "  ... then the build ends executed, and no RUN process of app-<M> outlives it" <<'EOF'
id=$(cat $G/sl.id) && waitst $id executed 900 && ! pgrep -u $(( 71000 + $(app ba web m) )) -x sleep
EOF
  vcheck "with auditd down, nothing builds: a deploy asks, and rootd's runner will hold before its claim" <<'EOF'
bctx ba ad marker=six && deploy ba web ad && id=$(pnd $G/rep) && [ -n "$id" ] && echo $id > $G/ad.id && touch $G/hold
EOF
  approve "  ... a human approves it" "$(rowid ad)"
  vcheck "  ... auditd stops before the claim: no INTENT is ACKed, no build runs, and once auditd is back the row ends unexecuted, the app keeping its image" <<'EOF'
id=$(cat $G/ad.id) && img=$(app ba web image_digest) && sleep 2 && [ "$(st $id)" = approved ] &&
  systemctl stop agentbox-auditd.service 'agentbox-auditd-*.socket' && rm -f $G/hold && sleep 15 && [ "$(built $id)" = 0 ] && echo "auditd down: $(st $id) $(rsn $id)"
  r=$?; systemctl start agentbox-auditd.service && [ $r = 0 ] && f=$(final $id 180) && echo "after: $f $(rsn $id)" && [ "$f" != executed ] && [ "$(built $id)" = 0 ] &&
  [ "$(app ba web image_digest)" = "$img" ]
EOF
  vcheck "no build staged an image copy in the host's /var/tmp: no entry of an app's uid appeared there while they ran (TMPDIR is the app's own store)" <<'EOF'
systemctl is-active -q app-gate-vartmp.service && systemctl stop app-gate-vartmp.service && head -5 $G/vartmp && [ ! -s $G/vartmp ]
EOF
  failed && exit 1
  log "app gate build: all checks passed" ;;
recover)
  up
  copylib
  # crash POINT: rootd dies at POINT once (AGENTBOX_TEST_CRASH), after a restart that takes the hook
  for pt in app.deploy.building app.deploy.recorded; do
    n=${pt#app.deploy.}
    vcheck "recover $n: rootd will die at $pt; a new app's build asks" <<EOF
printf '[Service]\nEnvironment=AGENTBOX_TEST_NO_LAUNCH=1 AGENTBOX_TEST_CRASH=%s:%s\n' $pt \$CM-$n > \$RS/agentbox-rootd.service.d/50-app-build.conf &&
  rm -f \$G/hold \$CM-$n && systemctl daemon-reload && systemctl restart agentbox-rootd.service agentboxd.service && systemctl is-active -q agentbox-rootd.service &&
  bctx bb r$n "Containerfile=\$(cf 'COPY . /app' 'RUN sleep 20' 'CMD ["/app/run"]')" && deploy bb r$n r$n && id=\$(pnd \$G/rep) && [ -n "\$id" ] && echo \$id > \$G/r$n.id
EOF
    approve "  ... a human approves it" "$(rowid r$n)"
    if [ $n = building ]; then
      vcheck "  ... rootd dies with the build unit running; at its restart the reconcile stops the unit, ends the row failed with no second build, and the new app's row is failed, keeping its M, with no image" <<'EOF'
id=$(cat $G/rbuilding.id) && i=0; until [ -e $CM-building ]; do i=$((i+1)); [ $i -lt 600 ] || exit 1; sleep 1; done && echo "crashed after $i s" &&
  f=$(final $id 300) && echo "$f $(rsn $id)" && [ "$f" = failed ] && [ "$(rsn $id)" = EFFECT_FAILED ] &&
  journalctl -b -u agentbox-rootd.service -o cat --no-pager | grep -q 'AGENTBOX_TEST_CRASH: SIGKILL at app.deploy.building' && [ "$(built $id)" = 1 ] &&
  m=$(app bb rbuilding m) && [ -n "$m" ] && [ "$(app bb rbuilding state)" = failed ] && [ -z "$(app bb rbuilding image_digest)" ] &&
  [ -z "$(systemctl --user -M app-$m@ list-units --plain --no-legend 'agentbox-build-*')" ] && ! pgrep -u $((71000 + m)) -x sleep && [ ! -e $(ad bb rbuilding)/build ]
EOF
    else
      vcheck "  ... rootd dies once the row records the build; at its restart the reconcile ends the row executed, its result the recorded image, with no second build" <<'EOF'
id=$(cat $G/rrecorded.id) && i=0; until [ -e $CM-recorded ]; do i=$((i+1)); [ $i -lt 900 ] || exit 1; sleep 1; done && echo "crashed after $i s" &&
  f=$(final $id 300) && echo "$f $(rsn $id)" && [ "$f" = executed ] && img=$(app bb rrecorded image_digest) && [ -n "$img" ] &&
  [ "$(sq "select json_extract(result, '\$.digest') from pending where id=?" $id)" = "$img" ] && [ "$(built $id)" = 1 ] && [ "$(app bb rrecorded state)" = stopped ] &&
  journalctl -b -u agentbox-rootd.service -o cat --no-pager | grep -q 'AGENTBOX_TEST_CRASH: SIGKILL at app.deploy.recorded'
EOF
    fi
  done
  vcheck "recover: rootd without the crash hook" <<'EOF'
rm -f $RS/agentbox-rootd.service.d/50-app-build.conf && systemctl daemon-reload && systemctl restart agentbox-rootd.service agentboxd.service && systemctl is-active -q agentbox-rootd.service
EOF
  failed && exit 1
  log "app gate recover: all checks passed" ;;
runtime)
  up
  copylib
  rsetup
  rdeploy ra web
  vcheck "runtime: the app runs as uid 71000+M with no capabilities, no new privileges and the seccomp filter: its process as the host reads it, and the app's own status lines" <<'EOF'
u=$(auid ra web) && p=$(pgrep -u $u -f '^/app/probe serve' | head -1) && [ -n "$p" ] && grep -E '^(Uid|Gid|Cap|NoNewPrivs|Seccomp)' /proc/$p/status || exit 1
[ "$(awk '/^Uid:/ {print $2, $3, $4, $5}' /proc/$p/status)" = "$u $u $u $u" ] && [ "$(awk '/^Gid:/ {print $2, $3, $4, $5}' /proc/$p/status)" = "$u $u $u $u" ] &&
  [ "$(awk '/^Cap(Inh|Prm|Eff|Bnd|Amb):/ {print $2}' /proc/$p/status | sort -u)" = 0000000000000000 ] &&
  [ "$(awk '/^NoNewPrivs:/ {print $2}' /proc/$p/status)" = 1 ] && [ "$(awk '/^Seccomp:/ {print $2}' /proc/$p/status)" = 2 ] &&
  alog ra web | grep -qx "probe status Uid: $u $u $u $u" && alog ra web | grep -qx 'probe status CapEff: 0000000000000000' &&
  alog ra web | grep -qx 'probe status CapBnd: 0000000000000000'
EOF
  vcheck "runtime: podman auto-update is masked in the app's user manager, as in every user's (CVE-2026-121885)" <<'EOF'
[ "$(actl ra web is-enabled podman-auto-update.timer)" = masked ] && [ "$(actl ra web is-enabled podman-auto-update.service)" = masked ]
EOF
  vcheck "runtime: inside the app, /sys/class/net lists only lo, a UDP and a TCP connect to public IPv4 and IPv6 addresses get ENETUNREACH, and BTRFS_IOC_SUBVOL_CREATE gets EOPNOTSUPP, with the high cmd bits set too (TCGETS ENOTTY)" <<'EOF'
alog ra web | grep '^probe ' && alog ra web | grep -qx 'probe net lo <nil>' && ! alog ra web | grep '^probe net ' | grep -qvx 'probe net lo <nil>' &&
  [ "$(alog ra web | grep -c '^probe connect .* errno 101$')" -ge 8 ] && ! alog ra web | grep '^probe connect ' | grep -qv ' errno 101$' &&
  alog ra web | grep -qx 'probe ioctl 0x5000940e errno 95' && alog ra web | grep -qx 'probe ioctl 0xffffffff5000940e errno 95' &&
  alog ra web | grep -qx 'probe ioctl 0x5401 errno 25'
EOF
  vcheck "runtime: rb's app.start, app.stop, app.restart and app.status of ra's web are NOT_FOUND_OR_NOT_OWNED, as a missing app's are, and web runs on" <<'EOF'
t=$(tnew rb) && [ -n "$t" ] || exit 1
for x in app.start app.stop app.restart app.status; do for n in web nosuch; do op rb $t $x "{\"app\":\"$n\"}" > /dev/null || exit 1
    [ "$(code $G/rep)" = NOT_FOUND_OR_NOT_OWNED ] || { echo "$x $n: $(cat $G/rep)"; exit 1; }; done; done
[ "$(app ra web state)" = running ] && [ "$(units ra web)" = "active active active " ]
EOF
  vcheck "runtime: ra's app.stop runs unsigned: the row says stopped, no unit of its pod is up, its pod file has no [Install], its run dir is gone, and no probe runs; a GET of its port gets no answer, and its ingress instance doesn't fail" <<'EOF'
m=$(app ra web m) && t=$(tnew ra) && op ra $t app.stop '{"app":"web"}' && grep -q '"ok":true' $G/rep && [ "$(app ra web state)" = stopped ] && down ra web &&
  ! grep -q '^\[Install\]' $M/control/xdg/app-$m/config/containers/systemd/app-$m.pod && [ ! -e /run/agentbox-apps/$m ] && ! pgrep -u $(auid ra web) -f '^/app/probe' &&
  ! get http://127.0.0.1:$(aport ra web)/ && sleep 1 && ! systemctl is-failed -q agentbox-ingress@$m.service
EOF
  vcheck "runtime: ra's app.start runs unsigned, and so does a tainted task's app.restart: the app runs again, its pod wanted at boot, its run dirs remade root 0711 and app-<M>:agentbox-ingress 2750, and its in.sock 0660" <<'EOF'
t=$(tnew ra) && op ra $t app.start '{"app":"web"}' && grep -q '"ok":true' $G/rep && [ "$(units ra web)" = "active active active " ] &&
  taint $t && op ra $t app.restart '{"app":"web"}' && grep -q '"ok":true' $G/rep && [ "$(app ra web state)" = running ] && [ "$(units ra web)" = "active active active " ] &&
  m=$(app ra web m) && grep -q '^\[Install\]' $M/control/xdg/app-$m/config/containers/systemd/app-$m.pod &&
  stat -c '%U %G %a %n' /run/agentbox-apps/$m /run/agentbox-apps/$m/in /run/agentbox-apps/$m/in/in.sock &&
  [ "$(stat -c '%U %G %a' /run/agentbox-apps/$m /run/agentbox-apps/$m/in /run/agentbox-apps/$m/in/in.sock | tr '\n' ' ')" = "root root 711 app-$m agentbox-ingress 2750 app-$m agentbox-ingress 660 " ]
EOF
  vcheck "runtime: ra starts web eight times in a row, and root connects after each: each start runs, the app answers, and neither agentbox-ingress@M, which has no start limit, nor its socket fails" <<'EOF'
m=$(app ra web m) && t=$(tnew ra) && s=$(date +%s) || exit 1
for i in 1 2 3 4 5 6 7 8; do op ra $t app.start '{"app":"web"}' > /dev/null; grep -q '"ok":true' $G/rep || { echo "start $i: $(cat $G/rep)"; exit 1; }
  get http://127.0.0.1:$(aport ra web)/ | grep -qx 'probe ok' || { echo "no answer after start $i"; exit 1; }; done; echo "8 starts in $(( $(date +%s) - s )) s"
! systemctl is-failed -q agentbox-ingress@$m.service agentbox-ingress@$m.socket && [ "$(systemctl show -P StartLimitIntervalUSec agentbox-ingress@$m.service)" = 0 ]
EOF
  vcheck "runtime: a pod that can't start (a drop-in fails its unit, with systemd's 5 starts in 10 s made 5 in an hour) is started again by systemd only to that limit, then stays failed; with the unit mended, app.start runs the app within the same hour" <<'EOF'
m=$(app ra web m) && t=$(tnew ra) && p=app-$m-pod.service && d=/etc/systemd/user/$p.d && op ra $t app.stop '{"app":"web"}' > /dev/null && mkdir -p $d &&
  printf '[Unit]\nStartLimitIntervalSec=1h\n' > $d/50-gate.conf && printf '[Service]\nExecStartPre=\nExecStartPre=/bin/false\n' > $d/60-gate.conf && actl ra web daemon-reload || exit 1
actl ra web start $p; sleep 5; actl ra web show -p ActiveState -p NRestarts -p Restart -p StartLimitBurst $p; n=$(actl ra web show -P NRestarts $p)
[ "$(actl ra web show -P ActiveState $p)" = failed ] && [ "$n" -ge 1 ] && [ "$n" -le 5 ]; r=$?
rm $d/60-gate.conf; op ra $t app.start '{"app":"web"}'; grep -q '"ok":true' $G/rep && [ "$(units ra web)" = "active active active " ] || r=1
rm -rf $d; actl ra web daemon-reload; exit $r
EOF
  vcheck "runtime: while ra starts web again and again, an admin adds four agents and removes them: each has its account once agent add returns, and none once agent remove does" <<'EOF'
t=$(tnew ra) && touch $G/spin && { while [ -e $G/spin ]; do op ra $t app.start '{"app":"web"}' $G/spin.rep > /dev/null; done & } && sleep 1; r=$?
for a in rs1 rs2 rs3 rs4; do $B agent add --name $a > /dev/null && getent passwd ag-$a || { echo "$a: no account"; r=1; }; done
for a in rs1 rs2 rs3 rs4; do $B agent remove --name $a > /dev/null && ! getent passwd ag-$a || { echo "$a: its account stays"; r=1; }; done
rm -f $G/spin; wait; cat $G/spin.rep; [ $r = 0 ] && grep -q '"ok":true' $G/spin.rep && [ "$(app ra web state)" = running ]
EOF
  vcheck "runtime: the app container switched to Network=host (a drop-in on its unit) exits 78 before its command runs: app.start is EFFECT_FAILED, the row failed, the pod down, app-exec's refusal in the app's log and no new probe line, one ALERT app_failed, and a triage row for its owner with exit code 78" <<'EOF'
m=$(app ra web m) && u=app-$m-app.service && a0=$(alerts app_failed) && $B onfailure set --agent ra > /dev/null && t=$(tnew ra) &&
  op ra $t app.stop '{"app":"web"}' > /dev/null && x=$(sed -n 's/^ExecStart=//p' /run/user/$(auid ra web)/systemd/generator/$u | head -1) && printf '%s\n' "$x" | cut -c1-400 &&
  printf '%s\n' "$x" | grep -Eq -- '--network[= ]none( |$)' || exit 1
mkdir -p /etc/systemd/user/$u.d && printf '[Service]\nExecStart=\nExecStart=%s\n' "$(printf '%s\n' "$x" | sed -E 's/--network[= ]none( |$)/--network host\1/')" > /etc/systemd/user/$u.d/50-gate.conf || exit 1
n0=$(alog ra web | grep -c '^probe net '); q0=$(sq "select count(*) from onfailure_queue where unit='app:web' and m=?" $m)
op ra $t app.start '{"app":"web"}' > /dev/null; r=$?
rm -rf /etc/systemd/user/$u.d; actl ra web daemon-reload; alog ra web | tail -4; [ $r = 0 ] || exit 1
sleep 3; [ "$(code $G/rep)" = EFFECT_FAILED ] && [ "$(app ra web state)" = failed ] && [ "$(actl ra web show -p ExecMainStatus --value $u)" = 78 ] &&
  alog ra web | grep -q '^agentbox app-exec: boundary: ' && [ "$(alog ra web | grep -c '^probe net ')" = "$n0" ] && down ra web &&
  [ $(( $(alerts app_failed) - a0 )) = 1 ] && [ "$(sq "select count(*) from onfailure_queue where unit='app:web' and m=?" $m)" = $((q0 + 1)) ] &&
  sq "select struct from onfailure_queue where unit='app:web' and m=? order by id desc" $m | grep -q '"exit_code":78'; r=$?
$B onfailure set --off > /dev/null; exit $r
EOF
  vcheck "  ... with the drop-in gone, app.start runs it again" <<'EOF'
t=$(tnew ra) && op ra $t app.start '{"app":"web"}' && grep -q '"ok":true' $G/rep && [ "$(app ra web state)" = running ] && [ "$(units ra web)" = "active active active " ]
EOF
  vcheck "runtime: a restart of rootd, one of the firewall and a rootd crash each leave ra's web running: it answers again, its row running, with no ALERT app_failed; and it is still watched, so killing its probe is one" <<'EOF'
u=$(auid ra web) a0=$(alerts app_failed)
for x in "restart agentbox-rootd.service" "restart agentbox-firewall.service" "kill -s KILL agentbox-rootd.service"; do systemctl $x && sleep 3 || exit 1
  i=0; until get http://127.0.0.1:$(aport ra web)/ 2>/dev/null | grep -qx 'probe ok' && [ "$(units ra web)" = "active active active " ] &&
    systemctl is-active -q agentbox-rootd.service && systemctl is-active -q agentboxd.service; do i=$((i+1)); [ $i -lt 60 ] || { echo "$x: row $(app ra web state), units $(units ra web)"; exit 1; }; sleep 1; done
  echo "$x: answers after $((i + 3)) s"; [ "$(app ra web state)" = running ] && [ "$(alerts app_failed)" = "$a0" ] || exit 1; done
sleep 3; pkill -KILL -U $u -f '^/app/probe'; i=0; until [ "$(app ra web state)" = failed ] && [ "$(alerts app_failed)" -gt "$a0" ]; do i=$((i+1)); [ $i -lt 20 ] || exit 1; sleep 1; done
[ $(( $(alerts app_failed) - a0 )) = 1 ] && t=$(tnew ra) && op ra $t app.start '{"app":"web"}' && grep -q '"ok":true' $G/rep && [ "$(app ra web state)" = running ]
EOF
  # the fence comes up as in accounts-gate.sh: a snapshot's delete makes qgroups inconsistent, which task new finds, and
  # the hold file keeps rootd from its rescan
  vcheck "runtime: rootd restarts while the quota fence is up: web's frozen user manager ends, and none runs until the thaw; then web answers again, its row running, with no ALERT app_failed and no failed unit (#898)" <<'EOF'
u=$(auid ra web) a0=$(alerts app_failed) d=$M/data/qg-gate h=$G/quota-hold c=$RS/agentbox-rootd.service.d/60-app-fence.conf
q=/sys/fs/btrfs/$(findmnt -no UUID $M)/qgroups && o=$(cat $q/drop_subtree_threshold) || exit 1
re() { systemctl daemon-reload && timeout 120 systemctl restart agentbox-rootd.service agentboxd.service; }
fenced() { i=0; until $B quota check | grep -q "\"fenced\":$1"; do i=$((i+1)); [ $i -lt 120 ] || return 1; sleep 1; done; }
frozen() { i=0; until grep -qx 'frozen 1' /sys/fs/cgroup/user.slice/user-$u.slice/user@$u.service/cgroup.events; do i=$((i+1)); [ $i -lt 30 ] || return 1; sleep 1; done; }
runs() { i=0; until get http://127.0.0.1:$(aport ra web)/ 2>/dev/null | grep -qx 'probe ok' && [ "$(units ra web)" = "active active active " ]; do i=$((i+1)); [ $i -lt 120 ] || break; sleep 1; done
  echo "after $i s: row $(app ra web state), units $(units ra web), $(($(alerts app_failed) - a0)) new alerts"; systemctl --failed --no-legend --plain
  [ $i -lt 120 ] && [ "$(app ra web state)" = running ] && [ "$(alerts app_failed)" = "$a0" ] && [ -z "$(systemctl --failed --no-legend --plain)" ]; }
printf '[Service]\nEnvironment=AGENTBOX_TEST_QUOTA_HOLD=%s\n' $h > $c && re && runs && btrfs subvolume create $d && touch $h && echo 1 > $q/drop_subtree_threshold &&
  python3 -c 'import os, sys; [open(os.path.join(sys.argv[1], str(i)), "wb").write(os.urandom(2000)) for i in range(20000)]' $d &&
  btrfs subvolume snapshot $d $d.snap && sync && btrfs subvolume delete $d.snap && btrfs subvolume sync $M/data && ! echo hi | $B task new --agent ra --cli sh > $G/rep 2>&1 &&
  grep -qF '"code":"BUSY"' $G/rep && fenced true && frozen && pgrep -U $u -f '^/app/probe' &&
  re && fenced true && sleep 5 && ! systemctl is-active user@$u.service && ! pgrep -a -U $u; r=$?
rm -f $h; fenced false && runs || r=1
echo $o > $q/drop_subtree_threshold; btrfs subvolume delete $d && btrfs subvolume sync $M/data && rm $c && re && runs && exit $r
EOF
  vcheck "runtime: rootd killed 0.3, 0.9 and 1.8 s into an app.restart: once it is back the op is settled, and web either runs, its row running, or is down, its row stopped and its run dirs gone, with no ALERT app_failed; app.start then runs it" <<'EOF'
m=$(app ra web m) a0=$(alerts app_failed)
agrees() { case "$(app ra web state) $(units ra web)" in "running active active active ") get http://127.0.0.1:$(aport ra web)/ 2>/dev/null | grep -qx 'probe ok' ;;
  stopped*) down ra web > /dev/null && [ ! -e /run/agentbox-apps/$m ] ;; *) false ;; esac && [ "$(sq "select count(*) from pending where task=? and state in ('approved','executing')" $t)" = 0 ]; }
for x in 0.3 0.9 1.8; do t=$(tnew ra) && [ -n "$t" ] && p0=$(systemctl show -P MainPID agentbox-rootd.service) || exit 1
  op ra $t app.restart '{"app":"web"}' $G/cut.rep > /dev/null 2>&1 & sleep $x; systemctl kill -s KILL agentbox-rootd.service; wait
  i=0; until systemctl is-active -q agentbox-rootd.service && systemctl is-active -q agentboxd.service && [ "$(systemctl show -P MainPID agentbox-rootd.service)" != "$p0" ]; do i=$((i+1)); [ $i -lt 60 ] || exit 1; sleep 1; done
  sleep 3; i=0; until agrees; do i=$((i+1)); [ $i -lt 60 ] || break; sleep 1; done
  echo "killed at $x s: op $(sq "select state from pending where task=?" $t), row $(app ra web state), units $(units ra web), $(ls /run/agentbox-apps | xargs)"; [ $i -lt 60 ] || exit 1
  t=$(tnew ra) && op ra $t app.start '{"app":"web"}' > /dev/null && grep -q '"ok":true' $G/rep || { cat $G/rep; exit 1; }; done
[ "$(alerts app_failed)" = "$a0" ] && [ "$(app ra web state)" = running ]
EOF
  vcheck "runtime: ra's app.stop asks, as Cedar's review makes it, and rootd will die between its INTENT and its first step" <<'EOF'
printf '[Service]\nEnvironment=AGENTBOX_TEST_CLAIM_HOLD=%s AGENTBOX_TEST_CRASH=pending.intent:%s\n' $G/hold $CM-intent > $RS/agentbox-rootd.service.d/60-app-cut.conf &&
  rm -f $CM-intent && touch $G/hold && systemctl daemon-reload && systemctl restart agentbox-rootd.service agentboxd.service && systemctl is-active -q agentbox-rootd.service &&
  t=$(tnew ra) && op ra $t app.stop '{"app":"web"}' $G/rep ask && id=$(pnd $G/rep) && [ -n "$id" ] && echo $id > $G/cut.id
EOF
  approve "  ... a human approves it" "$(rowid cut)"
  vcheck "  ... rootd dies there; back, it starts web again before it settles the op, which is failed, since the stop never began, and web runs on, its row running" <<'EOF'
id=$(cat $G/cut.id) && rm -f $G/hold && i=0; until [ -e $CM-intent ]; do i=$((i+1)); [ $i -lt 60 ] || exit 1; sleep 1; done
f=$(final $id 120); echo "$f $(rsn $id), row $(app ra web state), units $(units ra web)"
[ "$f" = failed ] && [ "$(app ra web state)" = running ] && [ "$(units ra web)" = "active active active " ]; r=$?
rm -f $RS/agentbox-rootd.service.d/60-app-cut.conf $CM-intent; systemctl daemon-reload && systemctl restart agentbox-rootd.service agentboxd.service && systemctl is-active -q agentbox-rootd.service && exit $r
EOF
  # rootd, which the check above restarted, starts web in its turn: a manager killed before that only comes up again.
  # ExecStopPost makes this one take 3 s to end: rootd's watch, which looks each second, finds the pod gone before that
  vcheck "runtime: the app's user manager killed takes its pod down, though it takes 3 s to end: one ALERT app_failed, the row failed; then app.start runs the app again, though podman's state held the dead containers" <<'EOF'
m=$(app ra web m) u=$(auid ra web) a0=$(alerts app_failed) t=$(tnew ra) && [ -n "$t" ] || exit 1
i=0; until journalctl _SYSTEMD_INVOCATION_ID="$(systemctl show -P InvocationID agentbox-rootd.service)" -o cat --no-pager | grep -q "(app-$m) runs image"; do i=$((i+1)); [ $i -lt 60 ] || exit 1; sleep 1; done
d=$RS/user@$u.service.d; mkdir -p $d && printf '[Service]\nExecStopPost=/bin/sleep 3\n' > $d/50-gate.conf && systemctl daemon-reload && systemctl kill -s KILL --kill-whom=main user@$u.service || exit 1
i=0; until [ "$(app ra web state)" = failed ] && [ "$(alerts app_failed)" -gt "$a0" ]; do i=$((i+1)); [ $i -lt 30 ] || { echo "row $(app ra web state)"; break; }; sleep 1; done
rm -r $d && systemctl daemon-reload && [ $i -lt 30 ] || exit 1
! pgrep -u $u -f '^/app/probe' && op ra $t app.start '{"app":"web"}' && grep -q '"ok":true' $G/rep && [ "$(units ra web)" = "active active active " ] &&
  get http://127.0.0.1:$(aport ra web)/ | grep -qx 'probe ok' && [ $(( $(alerts app_failed) - a0 )) = 1 ] && [ -z "$(systemctl --failed --no-legend --plain)" ] &&
  journalctl -b -u agentbox-rootd.service -o cat --no-pager | grep "app-$m: .*its podman state goes, as at a reboot" | tail -1 | cut -c1-300 | grep .
EOF
  # a shutdown and a restart of rootd stop each user@ first, and Ubuntu gives it 5 s; 50 ms is always too short for the pod
  vcheck "runtime: the app's user manager stopped, and killed by systemd at the stop's timeout: no ALERT app_failed, and the row stays running; after a restart of rootd web answers again" <<'EOF'
m=$(app ra web m) u=$(auid ra web) a0=$(alerts app_failed) i0=$(systemctl show -P InvocationID agentbox-rootd.service)
ok() { echo "row $(app ra web state), $(($(alerts app_failed) - a0)) new alerts"; [ "$(app ra web state)" = running ] && [ "$(alerts app_failed)" = "$a0" ]; }
d=$RS/user@$u.service.d; mkdir -p $d && printf '[Service]\nTimeoutStopSec=50ms\n' > $d/zz-gate.conf && systemctl daemon-reload && systemctl stop user@$u.service
r=$(systemctl show -p ActiveState,Result user@$u.service | sort | xargs); echo "$r"; sleep 3; rm -r $d; systemctl daemon-reload
[ "$r" = "ActiveState=failed Result=timeout" ] && ! pgrep -u $u -f '^/app/probe' && ok &&
  journalctl _SYSTEMD_INVOCATION_ID="$i0" -o cat --no-pager | grep "app-$m's pod stopped with its user manager" && systemctl restart agentbox-rootd.service agentboxd.service || exit 1
i=0; until journalctl _SYSTEMD_INVOCATION_ID="$(systemctl show -P InvocationID agentbox-rootd.service)" -o cat --no-pager | grep -q "(app-$m) runs image"; do i=$((i+1)); [ $i -lt 60 ] || { ok; exit 1; }; sleep 1; done
get http://127.0.0.1:$(aport ra web)/ | grep -qx 'probe ok' && ok && [ -z "$(systemctl --failed --no-legend --plain)" ]
EOF
  failed && exit 1
  log "app gate runtime: all checks passed" ;;
ingress)
  up
  copylib
  rsetup
  [ -n "$(box 'app ra web m')" ] || rdeploy ra web
  rdeploy rb two
  vcheck "ingress: rb's first deploy reaches its port with no reboot: a GET of 127.0.0.1:45000+M answers from the app" <<'EOF'
get http://127.0.0.1:$(aport rb two)/ | grep -qx 'probe ok'
EOF
  vcheck "ingress: only PID 1 listens on each app's port, on 127.0.0.1 alone, its socket passed only to that app's agentbox-ingress@M, nothing listens on [::1] there, and nothing on :443" <<'EOF'
for p in $(aport ra web) $(aport rb two); do ss -Hltnp "sport = :$p" > $G/ss || exit 1; cat $G/ss
  [ "$(wc -l < $G/ss)" = 1 ] && grep -q "127.0.0.1:$p " $G/ss && grep -q '("systemd",pid=1,' $G/ss && ! ss -Hltn | grep -qF "[::1]:$p " || exit 1
  ip=$(systemctl show -p MainPID --value agentbox-ingress@$((p - 45000)).service)
  for x in $(grep -o '",pid=[0-9]*' $G/ss | sed 's/.*=//'); do [ "$x" = 1 ] || [ "$x" = "$ip" ] || { echo "pid $x holds port $p"; exit 1; }; done; done
[ -z "$(ss -Hltn 'sport = :443')" ]
EOF
  vcheck "ingress: each app's socket needs the firewall and comes after it, and has listened since after the firewall started" <<'EOF'
f=$(systemctl show -p ActiveEnterTimestampMonotonic --value agentbox-firewall.service) && [ "$f" -gt 0 ] || exit 1
for m in $(app ra web m) $(app rb two m); do s=agentbox-ingress@$m.socket; echo "$s: $(systemctl show -p Requires -p After -p ActiveEnterTimestampMonotonic $s | tr '\n' ' ')"
  systemctl show -p Requires --value $s | grep -qw agentbox-firewall.service && systemctl show -p After --value $s | grep -qw agentbox-firewall.service &&
    systemctl is-active -q $s && [ "$(systemctl show -p ActiveEnterTimestampMonotonic --value $s)" -gt "$f" ] || exit 1; done
EOF
  vcheck "ingress: port_allow holds root's and boxadmin's tuple for each app's port, as rootd.db does, and fwcheck passes" <<'EOF'
for p in $(aport ra web) $(aport rb two); do for u in 0 $(id -u boxadmin); do nft get element inet agentbox port_allow "{ $u . $p }" > /dev/null || exit 1; done; done; $B fwcheck
EOF
  vcheck "ingress: root and an agentbox-admin member reach the app; nobody and agentbox-proxy get the firewall's reset, which its reject rule counts" <<'EOF'
p=$(aport ra web) && id -nG boxadmin | grep -qw agentbox-admin && get http://127.0.0.1:$p/ | grep -qx 'probe ok' && get http://127.0.0.1:$p/ boxadmin | grep -qx 'probe ok' &&
  c0=$(rejects) && [ -n "$c0" ] || exit 1
for u in nobody agentbox-proxy; do get http://127.0.0.1:$p/ $u; r=$?; echo "$u: curl exit $r"; [ $r = 7 ] || exit 1; done
c1=$(rejects); echo "rejects $c0 to $c1"; [ "$c1" -ge $((c0 + 2)) ]
EOF
  vcheck "ingress: app M's ingress instance sees only M's in/ under /run/agentbox-apps: from its mount namespace, as agentbox-ingress, a connect to M's in.sock works and one to app M+1's fails, which outside it works; nobody reaches neither" <<'EOF'
m1=$(app ra web m) m2=$(app rb two m) && get http://127.0.0.1:$(aport ra web)/ > /dev/null && pid=$(systemctl show -p MainPID --value agentbox-ingress@$m1.service) &&
  [ "$pid" -gt 0 ] && iu=$(id -u agentbox-ingress) && ig=$(id -g agentbox-ingress) || exit 1
echo "agentbox-ingress@$m1 ($pid) sees: $(nsenter -t $pid -m ls -A /run/agentbox-apps | tr '\n' ' ')"
c='import socket, sys; socket.socket(socket.AF_UNIX).connect(sys.argv[1])'
[ "$(nsenter -t $pid -m ls -A /run/agentbox-apps)" = "$m1" ] && ! nsenter -t $pid -m test -e /run/agentbox-apps/$m2 &&
  nsenter -t $pid -m -S $iu -G $ig python3 -c "$c" /run/agentbox-apps/$m1/in/in.sock &&
  ! nsenter -t $pid -m -S $iu -G $ig python3 -c "$c" /run/agentbox-apps/$m2/in/in.sock 2>/dev/null &&
  setpriv --reuid=$iu --regid=$ig --clear-groups python3 -c "$c" /run/agentbox-apps/$m2/in/in.sock &&
  ! runuser -u nobody -- python3 -c "$c" /run/agentbox-apps/$m1/in/in.sock 2>/dev/null
EOF
  vcheck "ingress: a third agent, rc, for an app that its removal takes down" <<'EOF'
[ "$(sq "select count(*) from ids where kind='agent' and name='rc' and state='active'")" = 1 ] || $B agent add --name rc > /dev/null
EOF
  rdeploy rc three
  vcheck "ingress: agent remove rc, while its task restarts its app again and again, takes the app down: its pod, account, ingress socket and run dirs gone, no ALERT app_failed, and no failed unit" <<'EOF'
m=$(app rc three m) u=$(auid rc three) a0=$(alerts app_failed) t=$(tnew rc) && [ -n "$t" ] && [ -e /run/agentbox-apps/$m/in/in.sock ] && touch $G/spin || exit 1
{ while [ -e $G/spin ]; do op rc $t app.restart '{"app":"three"}' $G/spin.rep; done & }
sleep 5; $B agent remove --name rc > /dev/null; r=$?; rm -f $G/spin; wait
[ $r = 0 ] && ! pgrep -U $u && ! getent passwd app-$m && [ -z "$(ss -Hltn "sport = :$((45000 + m))")" ] || exit 1
i=0; while [ -e /run/agentbox-apps/$m ]; do i=$((i+1)); [ $i -lt 15 ] || { ls -la /run/agentbox-apps/$m; exit 1; }; sleep 1; done
echo "$(( $(alerts app_failed) - a0 )) ALERT app_failed; failed units: $(systemctl --failed --no-legend --plain | xargs)"
[ "$(alerts app_failed)" = "$a0" ] && [ -z "$(systemctl --failed --no-legend --plain)" ]
EOF
  failed && exit 1
  log "app gate ingress: all checks passed" ;;
full)
  up
  copylib
  vcheck "full: 2/0 filled to 95% of its limit, with a file in data/images, alerts once over two qgroup checks: one ALERT shared_stores_full" <<'EOF'
a0=$(alerts shared_stores_full) && sync && q=$(usage) && rf=${q% *} lim=${q#* } && echo "2/0: $rf of $lim bytes" && [ "$lim" -gt 0 ] &&
  n=$(( lim / 100 * 95 - rf )) && [ "$n" -gt 0 ] || exit 1
fallocate -l $n $M/data/images/gate-full && sync && btrfs filesystem sync $M && $B quota check && sleep 2 && $B quota check && sleep 3 &&
  echo "2/0 then: $(usage)" && journalctl -b -u agentbox-rootd.service -o cat --no-pager | grep 'ALERT shared_stores_full' &&
  [ $(( $(alerts shared_stores_full) - a0 )) = 1 ]; r=$?
rm -f $M/data/images/gate-full; sync; $B quota check > /dev/null; exit $r
EOF
  failed && exit 1
  log "app gate full: all checks passed" ;;
reboot)
  up
  copylib
  rsetup
  [ -n "$(box 'app ra web m')" ] || rdeploy ra web
  [ -n "$(box 'app rb two m')" ] || rdeploy rb two
  vcheck "reboot: ra's web runs and serves the file it keeps in /srv, rb stops its two, and the gate's tasks stop" <<'EOF'
t=$(tnew ra) && op ra $t app.start '{"app":"web"}' > /dev/null && grep -q '"ok":true' $G/rep && [ "$(app ra web state)" = running ] && m=$(app ra web m) &&
  printf 'kept across the update %s\n' "$(cat /proc/sys/kernel/random/uuid)" > $M/.app-gate-data &&
  install -o app-$m -g app-$m -m 0600 $M/.app-gate-data /srv/app-$m/data && get http://127.0.0.1:$(aport ra web)/data | cmp - $M/.app-gate-data &&
  t=$(tnew rb) && op rb $t app.stop '{"app":"two"}' && grep -q '"ok":true' $G/rep && [ "$(app rb two state)" = stopped ] && down rb two || exit 1
live="select task from task_registry where ended_at is null and agent in ('ra','rb') limit 1"
n=0; while t=$(sq "$live") && [ -n "$t" ] && [ $n -lt 100 ]; do $B task stop --task $t > /dev/null; n=$((n+1)); done; [ -z "$(sq "$live")" ] &&
  alerts app_failed > $M/.app-gate-alerts
EOF
  failed && die "the apps before the update failed; see $OUT and $LOG"
  # a committed update, as apply-gate.sh makes one: root's os apply, over the lists that maint refreshes, then the trial boot
  echo "$B maint" | root | tee -a "$LOG" | grep -q '"lists":"refreshed"' || die "maint refreshed no apt lists (see $LOG)"
  echo "$B os apply --reinstall --install base-files --no-reboot" | root > "$VM/apply.out" 2>&1 || { cat "$VM/apply.out" >> "$LOG"; die "os apply failed"; }
  cat "$VM/apply.out" >> "$LOG"
  GEN=$(sed -n 's/^built \(gen-[0-9]*\):.*/\1/p' "$VM/apply.out") E=$(sed -n 's/.* tries \(agentbox-[^ ]*\) once.*/\1/p' "$VM/apply.out")
  [ -n "$GEN" ] && [ -n "$E" ] || die "no generation in the apply output"
  reboot_vm
  copylib
  vcheck "reboot: the trial boots $GEN, and $E commits" <<EOF
grep -qw "rootflags=subvol=@$GEN" /proc/cmdline || exit 1
i=0; until [ "\$(cat /bootpart/agentbox/committed)" = $E ] && [ ! -e \$M/os/pending.json ]; do i=\$((i+1)); [ \$i -lt 60 ] || exit 1; sleep 10; done
EOF
  for when in "after the committed update's boot" "after one more reboot"; do
    [ "$when" = "after one more reboot" ] && { reboot_vm; copylib; }
    vcheck "reboot: $when, ra's web runs again with its file: the row running, its pod, app and shim units active, its port serving the file it keeps in /srv, and no ALERT app_failed from the shutdown" <<'EOF'
i=0; until get http://127.0.0.1:$(aport ra web)/data 2>/dev/null | cmp -s - $M/.app-gate-data; do i=$((i+1)); [ $i -lt 180 ] || { echo "row $(app ra web state), units $(units ra web)"; exit 1; }; sleep 1; done
[ "$(app ra web state)" = running ] && [ "$(units ra web)" = "active active active " ] && [ "$(alerts app_failed)" = "$(cat $M/.app-gate-alerts)" ]
EOF
    vcheck "reboot: $when, rb's two stays stopped: its row, no unit of its pod up, no process of its probe, no answer from it on its port, and its ingress instance doesn't fail" <<'EOF'
[ "$(app rb two state)" = stopped ] && down rb two && ! pgrep -u $(auid rb two) -f '^/app/probe' && ! get http://127.0.0.1:$(aport rb two)/ 2>/dev/null | grep -q 'probe ok' &&
  sleep 1 && ! systemctl is-failed -q agentbox-ingress@$(app rb two m).service
EOF
  done
  failed && exit 1
  log "app gate reboot: all checks passed" ;;
egress)
  esetup
  rdeploy ra net
  vcheck "egress: an app whose manifest lists no host has only in/ in its run dir, no list, no proxy in its environment and nothing on 127.0.0.1:8080 in its pod" <<'EOF'
m=$(app ra net m) && [ "$(ls -A /run/agentbox-apps/$m)" = in ] && [ ! -e $E/app-$m.list ] && get http://127.0.0.1:$(aport ra net)/env > $G/env && cat $G/env && [ ! -s $G/env ] &&
  r=$(con ra net reg.gate.test:443) && echo "$r" && case $r in *"connection refused") ;; *) false ;; esac
EOF
  edeploy
  vcheck "  ... its P bound the host it adds" <<'EOF'
id=$(cat $G/net.id) && bnd $id egressAdded && [ "$(bnd $id egressAdded) $(bnd $id egressRemoved) $(bnd $id new)" = '["reg.gate.test:443"] [] 0' ]
EOF
  vcheck "egress: its list is its manifest's hosts, root's 0644; egress/ is agentbox-proxy:app-<M> 2750 and egress.sock agentbox-proxy:app-<M> 0660; and agentbox sockets check passes" <<'EOF'
m=$(app ra net m) && s=$(sock ra net) && stat -c '%U %G %a %F %n' $E/app-$m.list ${s%/*} $s && cat $E/app-$m.list && [ "$(elist ra net)" = reg.gate.test:443 ] &&
  [ "$(stat -c '%U %G %a' $E/app-$m.list ${s%/*} $s | tr '\n' ' ')" = "root root 644 agentbox-proxy app-$m 2750 agentbox-proxy app-$m 660 " ] && [ -S $s ] && $B sockets check
EOF
  vcheck "egress: the app has its proxy variables, and only its shim sees egress/, read-only" <<'EOF'
get http://127.0.0.1:$(aport ra net)/env | sort > $G/env && cat $G/env && [ "$(grep -ic '^https_proxy=http://127.0.0.1:8080$' $G/env)" = 2 ] && [ "$(grep -ic '^no_proxy=' $G/env)" = 2 ] && [ "$(wc -l < $G/env)" = 4 ] || exit 1
u=$(auid ra net) && a=$(pgrep -u $u -f '^/app/probe serve' | head -1) && s=$(pgrep -u $u -f 'agentbox app-shim ' | head -1) && [ -n "$a" ] && [ -n "$s" ] && tr '\0' ' ' < /proc/$s/cmdline && echo &&
  grep egress /proc/$s/mountinfo && [ "$(awk '$5 == "/egress" {print $6}' /proc/$s/mountinfo | cut -d, -f1)" = ro ] && ! grep egress /proc/$a/mountinfo
EOF
  vcheck "setup: the registry's CA is in the app's /srv; common.gate.test:443 is on common.list and owner.gate.test:443 on ra's own list, and agentbox egress list shows both" <<'EOF'
m=$(app ra net m) && install -o app-$m -g app-$m -m 0600 $W/ca.pem /srv/app-$m/ca.pem && listed common common.gate.test:443 && listed ra owner.gate.test:443 && $B egress list > $G/el && cat $G/el &&
  grep -q common.gate.test $G/el && grep -q owner.gate.test $G/el
EOF
  vcheck "egress: the app gets https://reg.gate.test/hello through its HTTPS_PROXY, TLS end to end: it checked the registry's own certificate, and the registry saw its server name and its request; the proxy dialed rootd's answer" <<'EOF'
m=$(app ra net m) && m0=$(rmark) && arec CONNECT $m > $G/con0 && hello ra net && rsince $m0 conn && rsince $m0 req && [ "$(rsince $m0 conn | wc -l)" = 1 ] && rsince $m0 conn | grep -q ' sni=reg.gate.test$' &&
  rsince $m0 req | grep -q ' host=reg.gate.test GET /hello' && journalctl -b -u agentbox-proxy.service -o cat --no-pager | grep " app-$m CONNECT reg.gate.test:443: tunnel to $PUB:443\$"
EOF
  vcheck "  ... with one CONNECT record, {app, owner, host, port, class: untrusted}, and no taint row for the app" <<'EOF'
m=$(app ra net m) && n=$(($(id -u ag-ra) - 70000)) && c=$(arec CONNECT $m | tail -n +$(($(wc -l < $G/con0) + 1))) && echo "$c" && [ "$c" = "{\"app\": $m, \"class\": \"untrusted\", \"host\": \"reg.gate.test\", \"owner\": \"ra#$n\", \"port\": 443}" ] &&
  ! state0 | grep -E '^(taint|writers|task_subjects) ' | grep "app[-:]"
EOF
  vcheck "egress: an off-list host, one on common.list, one on ra's own list, a vendor and a deputy host, IP literals and another port each get 403 EGRESS_NOT_ALLOWLISTED{app}, next fix: nothing reaches the registry, though every name leads there, no question reaches rootd, and no dst set changes" <<'EOF'
sets() { for x in proxy_dst4 proxy_dst6; do nft list set inet agentbox $x | grep -oE '[0-9a-f.:]+ \. [0-9]+' | sort; done; }
asked() { cat $AU/seg-*.jsonl | grep '"producer":"rootd"' | grep '"type":"DENY"' | grep -c '"by":"proxy"' || :; }
m=$(app ra net m) && m0=$(rmark) && a0=$(asked) && c0=$(arec CONNECT $m | wc -l) && sets > $G/sets0 && r=0 || exit 1
for x in other.gate.test:443 common.gate.test:443 owner.gate.test:443 api.anthropic.com:443 api.openai.com:443 proxy.golang.org:443 reg.gate.test:80 $PUB:443 1.1.1.1:443 169.254.169.254:80 "[2606:4700:4700::1111]:443" "[::1]:443"; do
  c=$(con ra net "$x"); echo "$x: $c"; [ "$c" = "403 EGRESS_NOT_ALLOWLISTED app fix" ] || r=1; done
sets > $G/sets1; rsince $m0 conn; echo "rootd's refusals for the proxy: $a0, then $(asked)"
[ $r = 0 ] && [ -z "$(rsince $m0 conn)" ] && [ "$(asked)" = "$a0" ] && diff $G/sets0 $G/sets1 && [ "$(arec CONNECT $m | wc -l)" = "$c0" ]
EOF
  vcheck "egress: a refusal is one DENY by proxy in the app form, with the app's M, the host and no task or agent, under the id of its reply; a repeat within the minute gets the same id and no record of its own; and agentbox audit denial shows it" <<'EOF'
m=$(app ra net m) && [ "$(con ra net again.gate.test:443)" = "403 EGRESS_NOT_ALLOWLISTED app fix" ] && id=$(cat $G/con.id) && con ra net again.gate.test:443 && [ "$(cat $G/con.id)" = "$id" ] &&
  con ra net again.gate.test:443 && [ "$(cat $G/con.id)" = "$id" ] && sleep 1 && arec DENY $m | grep "$id" > $G/d && cat $G/d && [ "$(wc -l < $G/d)" = 1 ] &&
  python3 -c 'import json, sys
d = json.load(open(sys.argv[1])); want = {"app": int(sys.argv[2]), "by": "proxy", "code": "EGRESS_NOT_ALLOWLISTED", "count": 1, "id": sys.argv[3], "subject": {"host": "again.gate.test", "port": 443}, "what": "app"}
sys.exit({k: v for k, v in d.items() if k not in ("first", "last")} != want)' $G/d $m $id && $B audit denial $id > $G/ad && cat $G/ad && grep -q EGRESS_NOT_ALLOWLISTED $G/ad && grep -q "app=$m" $G/ad
EOF
  vcheck "A-G9, app clause: a /_cache/ request on the app's egress socket gets the bare 404, 405 for another method, with no taint: the module cache's store, taint.db's rows and the proxy's records are as they were" <<'EOF'
m=$(app ra net m) && state0 > $G/st0 && tail -4 $G/st0 && g='/_cache/go/golang.org/x/mod/@v/v0.20.0.mod HTTP/1.1\r\nHost: 127.0.0.1:8080\r\n\r\n' && raw ra net "GET $g" > $G/c1 && raw ra net "POST $g" > $G/c2 && cat $G/c1 $G/c2 &&
  printf 'HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n' | cmp - $G/c1 && printf 'HTTP/1.1 405 Method Not Allowed\r\nContent-Length: 0\r\nConnection: close\r\n\r\n' | cmp - $G/c2 &&
  journalctl -b -u agentbox-proxy.service -o cat --no-pager | grep " app-$m GET " && sleep 1 && state0 | diff $G/st0 -
EOF
  vcheck "egress: with auditd stopped, a CONNECT to the listed host gets 503 AUDIT_UNAVAILABLE, and the registry gets no TLS hello and no request; with auditd back, the app gets out again" <<'EOF'
AS="agentbox-auditd-rootd.socket agentbox-auditd-agentboxd.socket agentbox-auditd-proxy.socket agentbox-auditd-keys.socket agentbox-auditd-git.socket"
m=$(app ra net m) && m0=$(rmark) && c0=$(arec CONNECT $m | wc -l) && systemctl stop agentbox-auditd.service $AS || exit 1
c=$(con ra net reg.gate.test:443); fetch ra net /hello > $G/noaudit; rsince $m0 conn > $G/r; rsince $m0 req >> $G/r
systemctl start $AS agentbox-auditd.service; echo "$c"; cat $G/noaudit $G/r
[ "$c" = "503 AUDIT_UNAVAILABLE - retry" ] && ! grep -q 'hello from' $G/noaudit && [ ! -s $G/r ] && [ "$(arec CONNECT $m | wc -l)" = "$c0" ] || exit 1
i=0; until hello ra net; do i=$((i+1)); [ $i -lt 30 ] || exit 1; sleep 1; done
EOF
  vcheck "egress: root, agentbox-proxy and another uid with the app's group reach egress.sock and get a close with no reply; nobody can't open it; the app's own uid, from the host, gets the tunnel" <<'EOF'
s=$(sock ra net) u=$(auid ra net) pu=$(id -u agentbox-proxy) m=$(app ra net m) s0=$(date +%s) || exit 1
for x in "0 0 closed" "$pu $pu closed" "65534 $u closed" "65534 65534 EACCES" "$u $u HTTP/1.1 200 Connection established"; do
  set -- $x; g=$(knock $1 $2 $s); shift 2; echo "$x: $g"; [ "$g" = "$*" ] || exit 1; done
journalctl --since @$s0 -u agentbox-proxy.service -o cat --no-pager | grep " app-$m: refused peer uid" | tee /dev/stderr | grep -c "uid \(0\|$pu\|65534\) (want $u)" | grep -qx 3
EOF
  vcheck "egress: svc-proxy.sock takes app.register and app.revoke from root alone, and registers no app under another uid, or for an owner that is no <agent>#<N>; and no agentbox egress allow reaches an app's list" <<'EOF'
m=$(app ra net m) u=$(auid ra net) && l="\"call\":\"app.register\",\"app\":$m" && for x in "{$l,\"uid\":$u,\"owner\":\"ra#1\"}" "{\"call\":\"app.revoke\",\"app\":$m}"; do r=$(svcp "$x" agentbox-proxy); echo "agentbox-proxy: $r"; [ -z "$r" ] || exit 1; done
for x in "$((u + 1))|ra#1" "0|ra#1" "$u|ra" "$u|../x#1"; do r=$(svcp "{$l,\"uid\":${x%|*},\"owner\":\"${x#*|}\"}"); echo "$x: $r"; case $r in *'"ok":false'*) ;; *) exit 1 ;; esac; done
cp $E/app-$m.list $G/l0; ! $B egress allow --agent app-$m other.gate.test:443 && cmp $E/app-$m.list $G/l0 && hello ra net
EOF
  vcheck "egress: a restart of the proxy and a proxy killed each bind the app's socket again from task.list_live: the same pod goes out again" <<'EOF'
m=$(app ra net m) && inv() { actl ra net show -P InvocationID app-$m-pod.service app-$m-app.service app-$m-shim.service | tr -s '\n' ' '; } && v0=$(inv) || exit 1
for x in restart "kill -s KILL"; do i0=$(stat -c %i:%W $(sock ra net)) && systemctl $x agentbox-proxy.service && i=0 || exit 1
  until [ "$(stat -c %i:%W $(sock ra net) 2>/dev/null)" != "$i0" ] && hello ra net; do i=$((i+1)); [ $i -lt 30 ] || { systemctl status agentbox-proxy.service --no-pager | head -20; exit 1; }; sleep 1; done; echo "$x: out again after $i tries"; done
[ "$(inv)" = "$v0" ]
EOF
  vcheck "egress: an app.restart with the proxy stopped starts the proxy again, since the app's user manager wants it, and the app goes out" <<'EOF'
t=$(tnew ra) && [ -n "$t" ] && systemctl stop agentbox-proxy.service agentbox-proxy-svc.socket && op ra $t app.restart '{"app":"net"}' && grep -q '"ok":true' $G/rep && hello ra net
EOF
  vcheck "egress: an app.restart while the proxy can't start runs the app, which keeps its ingress but reaches nothing; once the proxy starts, the app goes out with no other start" <<'EOF'
m=$(app ra net m) t=$(tnew ra) && [ -n "$t" ] && pdown && op ra $t app.restart '{"app":"net"}' && grep -q '"ok":true' $G/rep; r=$?
[ "$(app ra net state) $(units ra net)" = "running active active active " ] || r=1; i=0; until get http://127.0.0.1:$(aport ra net)/ | grep -qx 'probe ok'; do i=$((i+1)); [ $i -lt 30 ] || { r=1; break; }; sleep 1; done
[ ! -e $(sock ra net) ] || r=1; hello ra net && r=1; journalctl -b -u agentbox-rootd.service -o cat --no-pager | grep "app-$m: app.register: " | tail -1 | grep 'runs with no egress' || r=1
pup || r=1; i=0; until hello ra net; do i=$((i+1)); [ $i -lt 30 ] || { r=1; break; }; sleep 1; done; exit $r
EOF
  vcheck "egress: app.revoke, as rootd sends it, unlinks the socket and cuts a live tunnel at both ends within 5 s, while the app runs on, and sends the count of the refusals before it; the app then reaches nothing until its next start" <<'EOF'
m=$(app ra net m) && t0=$(date +%s) && for i in 1 2 3; do con ra net counted.gate.test:443; done && id=$(cat $G/con.id) && m0=$(rmark) || exit 1
fetch ra net /slow > $G/slow & i=0; until rsince $m0 req | grep -q /slow; do i=$((i+1)); [ $i -lt 30 ] || exit 1; sleep 0.5; done; sleep 2
s=$(date +%s%N); svcp "{\"call\":\"app.revoke\",\"app\":$m}"; wait; e=$(( ($(date +%s%N) - s) / 1000000 )); echo "the tunnel ended after $e ms"; cat $G/slow; echo
i=0; until rsince $m0 closed | grep -q .; do i=$((i+1)); [ $i -lt 10 ] || exit 1; sleep 0.5; done; rsince $m0 closed
[ $e -lt 5000 ] && ! grep -q '<nil>' $G/slow && [ ! -e $(sock ra net) ] && [ "$(units ra net)" = "active active active " ] && get http://127.0.0.1:$(aport ra net)/ | grep -qx 'probe ok' || exit 1
i=0; until [ "$(arec DENY $m | grep -c $id)" = 2 ]; do i=$((i+1)); [ $i -lt 20 ] || exit 1; sleep 1; done; arec DENY $m | grep $id; e=$(( $(date +%s) - t0 )); echo "$e s after the first refusal"
[ $e -lt 60 ] && arec DENY $m | grep $id | tail -1 | grep -q '"count": 3' && ! hello ra net && t=$(tnew ra) && op ra $t app.start '{"app":"net"}' && grep -q '"ok":true' $G/rep && hello ra net
EOF
  vcheck "egress: a third agent, re, for an app that its removal takes down" <<'EOF'
[ "$(sq "select count(*) from ids where kind='agent' and name='re' and state='active'")" = 1 ] || $B agent add --name re > /dev/null
EOF
  rdeploy re out '"reg.gate.test:443"'
  vcheck "egress: agent remove re, while its task restarts its app again and again, ends the app's egress too: no socket, run dir or list is left, its last line in the proxy's journal is its revoke, and no unit failed" <<'EOF'
m=$(app re out m) t=$(tnew re) && [ -n "$t" ] && [ -S $(sock re out) ] && [ "$(elist re out)" = reg.gate.test:443 ] && touch $G/spin || exit 1
{ while [ -e $G/spin ]; do op re $t app.restart '{"app":"out"}' $G/spin.rep; done & }
sleep 5; $B agent remove --name re > /dev/null; r=$?; rm -f $G/spin; wait; [ $r = 0 ] && ! getent passwd app-$m || exit 1
i=0; while [ -e /run/agentbox-apps/$m ] || [ -e $E/app-$m.list ]; do i=$((i+1)); [ $i -lt 15 ] || { ls -laR /run/agentbox-apps/$m $E; exit 1; }; sleep 1; done
l=$(journalctl -b -u agentbox-proxy.service -o cat --no-pager | grep " app-$m \(of .* registered: \|revoked\$\)" | tail -4); echo "$l"; case $l in *" app-$m revoked") ;; *) false ;; esac && [ -z "$(systemctl --failed --no-legend --plain)" ]
EOF
  vcheck "egress: ra's app.stop with a tunnel open revokes the app's egress before its pod stops, and leaves no socket, run dir, list or connection at the registry" <<'EOF'
m=$(app ra net m) u=$(auid ra net) t=$(tnew ra) && m0=$(rmark) && s0=$(date +%s) || exit 1
fetch ra net /slow > $G/slow 2>&1 & i=0; until rsince $m0 req | grep -q /slow; do i=$((i+1)); [ $i -lt 30 ] || exit 1; sleep 0.5; done
op ra $t app.stop '{"app":"net"}' && grep -q '"ok":true' $G/rep; r=$?; wait; i=0; until rsince $m0 closed | grep -q .; do i=$((i+1)); [ $i -lt 20 ] || exit 1; sleep 0.5; done; rsince $m0 closed
[ $r = 0 ] && [ "$(app ra net state)" = stopped ] && down ra net && [ ! -e /run/agentbox-apps/$m ] && [ ! -e $E/app-$m.list ] || exit 1
a=$(journalctl --since @$s0 -u agentbox-proxy.service -o short-unix --no-pager | grep " app-$m revoked\$" | head -1) b=$(journalctl --since @$s0 _UID=$u -o short-unix --no-pager | grep "Stopping app-$m-" | head -1); echo "$a"; echo "$b"
[ -n "$a" ] && [ -n "$b" ] && awk "BEGIN {exit !(${a%% *} < ${b%% *})}"
EOF
  vcheck "  ... and app.start brings its egress back; no unit failed, and the chain verifies" <<'EOF'
t=$(tnew ra) && op ra $t app.start '{"app":"net"}' && grep -q '"ok":true' $G/rep && hello ra net && [ -z "$(systemctl --failed --no-legend --plain)" ] && $B audit verify
EOF
  failed && exit 1
  log "app gate egress: all checks passed" ;;
boot)
  esetup
  [ -n "$(box '[ -e $E/app-$(app ra net m).list ] && echo set')" ] || edeploy
  vcheck "boot: ra's net runs and goes out, and the gate's tasks stop" <<'EOF'
m=$(app ra net m) && install -o app-$m -g app-$m -m 0600 $W/ca.pem /srv/app-$m/ca.pem && hello ra net || exit 1
live="select task from task_registry where ended_at is null and agent='ra' limit 1"
n=0; while t=$(sq "$live") && [ -n "$t" ] && [ $n -lt 100 ]; do $B task stop --task $t > /dev/null; n=$((n+1)); done; [ -z "$(sq "$live")" ]
EOF
  failed && die "net does not run before the reboot; see $OUT and $LOG"
  reboot_vm
  copylib
  vcheck "boot: after a reboot ra's net runs, with its dir, socket and list as before; the proxy bound the socket, from task.list_live, before its pod started, with no task on the box" <<'EOF'
m=$(app ra net m) u=$(auid ra net) i=0; until get http://127.0.0.1:$(aport ra net)/ 2>/dev/null | grep -qx 'probe ok'; do i=$((i+1)); [ $i -lt 180 ] || { echo "row $(app ra net state), units $(units ra net)"; exit 1; }; sleep 1; done
s=$(sock ra net) && stat -c '%U %G %a %n' ${s%/*} $s && [ "$(stat -c '%U %G %a' ${s%/*} $s | tr '\n' ' ')" = "agentbox-proxy app-$m 2750 agentbox-proxy app-$m 660 " ] && [ "$(elist ra net)" = reg.gate.test:443 ] &&
  [ "$(app ra net state) $(units ra net)" = "running active active active " ] && $B sockets check || exit 1
a=$(journalctl -b -u agentbox-proxy.service -o short-unix --no-pager | grep "app-$m of ra#[0-9]* registered: $s\$" | head -1) b=$(journalctl -b _UID=$u -o short-unix --no-pager | grep "Starting app-$m-pod" | head -1); echo "$a"; echo "$b"
[ -n "$a" ] && [ -n "$b" ] && awk "BEGIN {exit !(${a%% *} < ${b%% *})}" && [ "$(journalctl -b -u agentbox-proxy.service -o cat --no-pager | grep -c ' task task_.* registered: ')" = 0 ]
EOF
  vcheck "  ... podman's own program, in the page cache since this boot, counts in no app's part (#926)" <<'EOF'
podmanout
EOF
  vcheck "  ... and it goes out again, TLS end to end, with its CONNECT record, once this boot's resolver and route to the registry are back" <<'EOF'
m=$(app ra net m) && c0=$(arec CONNECT $m | wc -l) && enet && touch $G/enet && m0=$(rmark) && i=0 || exit 1; until hello ra net; do i=$((i+1)); [ $i -lt 30 ] || exit 1; sleep 1; done
rsince $m0 req | grep ' host=reg.gate.test GET /hello' && [ "$(arec CONNECT $m | wc -l)" -gt "$c0" ] && [ "$(con ra net common.gate.test:443)" = "403 EGRESS_NOT_ALLOWLISTED app fix" ] && [ -z "$(systemctl --failed --no-legend --plain)" ]
EOF
  failed && exit 1
  log "app gate boot: all checks passed" ;;
exposure)
  up
  copylib
  rsetup
  chrome
  laptop
  standin
  guestbin front
  guestbin authn
  U=https://agentbox.tail1234.ts.net
  xcheck "setup: the stand-in tailscale runs with no tag, and the stand-in front serves what it reports; rootd runs the test file.write effect; phone setup makes the phone path ready" <<'EOF'
no_health_timer; E=$M/gate-effect; install -d -m 0700 $E && rm -f "${E:?}"/* && rm -rf $G/xk && install -d -o agentbox-approve -g agentbox-approve -m 0700 $G/xk &&
  install -m 0755 /tmp/authn $G/authn && printf '[Service]\nEnvironment=AGENTBOX_TEST_GATE_EFFECT=%s\n' $E > $RS/agentbox-rootd.service.d/60-app-exposure.conf &&
  systemctl daemon-reload && systemctl restart agentbox-rootd.service agentboxd.service && systemctl is-active -q agentbox-rootd.service && systemctl is-active -q agentboxd.service &&
  date +%s > $G/x0 && front_up && [ "$(state)" = "off " ] && psetup && [ "$(state)" = "ready " ] && front https://$BOX/ | grep -q '<title>agentbox approval</title>'
EOF
  failed && die "the box setup failed; see $OUT and $LOG"

  # --- a deploy's serve write ---
  xcheck "exposure: ra's first deploy of web, with exposure tailnet, asks: P binds it, with no reused Service, and nothing is written before the approval" <<'EOF'
: > $TS/calls; ectx ra web w1 tailnet && deploy ra web w1 && id=$(pnd $G/rep) && [ -n "$id" ] && echo $id > $G/w1.id && echo $t > $G/w1.task &&
  [ "$(bnd $id exposure)|$(bnd $id serviceReused)" = "tailnet|" ] && [ ! -s $TS/calls ]
EOF
  approve "  ... a human approves it" "$(rowid w1)"
  xcheck "  ... it builds and runs, and rootd ran exactly one write, serve --bg --yes --https=<10000+M> http://127.0.0.1:<45000+M>: the tailnet reaches the app there, and the phone path stays ready" <<'EOF'
id=$(cat $G/w1.id) && waitst $id executed 900 && m=$(app ra web m) && app ra web image_digest > $G/web.img && cat $TS/calls && srows &&
  [ "$(cat $TS/calls)" = "serve --bg --yes --https=$((10000 + m)) http://127.0.0.1:$((45000 + m))" ] && [ "$(srows)" = "$m tailnet - live" ] &&
  [ "$(app ra web state) $(app ra web exposure)" = "running tailnet" ] && answers https://$BOX:$((10000 + m))/ && [ "$(state)" = "ready " ]
EOF
  xcheck "  ... what ra's task reads of it, app.status and the deploy's ask.status, names no port, URL, Service or app number, and a human finds its address in rootd's journal" <<'EOF'
m=$(app ra web m) && t=$(cat $G/w1.task) && op ra $t app.status '{"app":"web"}' $G/st1 && op ra $t ask.status "{\"id\":\"$(cat $G/w1.id)\"}" $G/st2 &&
  grep -q '"exposure":"tailnet"' $G/st1 && grep -q "$(cat $G/web.img)" $G/st2 && nameless $G/st1 $m && nameless $G/st2 $m && logged "ra's app web (app-$m) is served at https://$BOX:$((10000 + m))"
EOF
  xcheck "§5.4 Origin isolation item 3: a manifest of tailnet:443, and a Service on a box that has its name, are FLOOR_NEVER{exposure_443}, with no P" <<'EOF'
n=$(rows) r=0; cp $TS/status.json $G/status.keep
ectx ra web w2 tailnet:443 && deploy ra web w2 && [ "$(code $G/rep) $(what $G/rep)" = "FLOOR_NEVER exposure_443" ] || r=1
tsed status.json 'm["Self"]["DNSName"] = "ra-web.tail1234.ts.net."; m["CertDomains"] = ["ra-web.tail1234.ts.net"]'
ectx ra web w3 service && deploy ra web w3 && [ "$(code $G/rep) $(what $G/rep)" = "FLOOR_NEVER exposure_443" ] || r=1
cp $G/status.keep $TS/status.json; [ $r = 0 ] && [ "$(rows)" = "$n" ] && [ "$(state)" = "ready " ]
EOF
  xcheck "exposure: ra's redeploy of web as a Service asks" <<'EOF'
: > $TS/calls; ectx ra web w4 service two && deploy ra web w4 && id=$(pnd $G/rep) && [ -n "$id" ] && echo $id > $G/w4.id && echo $t > $G/w4.task && [ "$(bnd $id exposure)" = service ]
EOF
  approve "  ... a human approves it" "$(rowid w4)"
  xcheck "  ... the box has no tag, so the one write fails: the deploy is EFFECT_FAILED, agentbox audit denial says why and ra's ask.status doesn't, and web keeps its image, its port and its entry, and runs" <<'EOF'
id=$(cat $G/w4.id) m=$(app ra web m) && f=$(final $id 900) && echo "$f $(rsn $id)" && cat $TS/calls && srows && [ "$f $(rsn $id)" = "failed EFFECT_FAILED" ] &&
  denied $id "" "ra's app web (app-$m) is not served: tailscale $(cat $TS/calls): exit status 1" 2> $G/den && cat $G/den && grep -q 'service hosts must be tagged nodes' $G/den &&
  op ra "$(cat $G/w4.task)" ask.status "{\"id\":\"$id\"}" $G/st4 && grep -q EFFECT_FAILED $G/st4 && ! grep -q 'tagged' $G/st4 && nameless $G/st4 $m &&
  [ "$(cat $TS/calls)" = "serve --bg --yes --service=svc:ra-web --https=443 http://127.0.0.1:$((45000 + m))" ] && [ "$(srows)" = "$m tailnet - live; $m service svc:ra-web removed" ] &&
  [ "$(app ra web image_digest)" = "$(cat $G/web.img)" ] && [ "$(app ra web state) $(app ra web exposure)" = "running tailnet" ] && [ "$(units ra web)" = "active active active " ] &&
  answers https://$BOX:$((10000 + m))/ && [ "$(state)" = "ready " ]
EOF
  xcheck "exposure: on the box with a tag, rb's first deploy of two as a Service asks" <<'EOF'
: > $TS/calls; tsed status.json 'm["Self"]["Tags"] = ["tag:agentbox"]' && ectx rb two t1 service && deploy rb two t1 && id=$(pnd $G/rep) && [ -n "$id" ] && echo $id > $G/t1.id &&
  [ "$(bnd $id exposure)|$(bnd $id serviceReused)" = "service|" ]
EOF
  approve "  ... a human approves it" "$(rowid t1)"
  xcheck "  ... rootd ran exactly one write, serve --bg --yes --service=svc:rb-two --https=443 http://127.0.0.1:<45000+M>: the tailnet reaches two under its Service's name, web on its port still, and the phone path stays ready" <<'EOF'
id=$(cat $G/t1.id) && waitst $id executed 900 && m=$(app rb two m) w=$(app ra web m) && cat $TS/calls && srows &&
  [ "$(cat $TS/calls)" = "serve --bg --yes --service=svc:rb-two --https=443 http://127.0.0.1:$((45000 + m))" ] && [ "$(srows)" = "$w tailnet - live; $w service svc:ra-web removed; $m service svc:rb-two live" ] &&
  answers https://rb-two.tail1234.ts.net/ && answers https://$BOX:$((10000 + w))/ && [ "$(state)" = "ready " ]
EOF
  failed && exit 1

  # --- §5.4 Origin isolation item 2: a passkey's assertion from an app's origin ---
  WP=$(box 'echo $((10000 + $(app ra web m)))')
  browser "$(box 'cat $G/spki')" "agentbox.tail1234.ts.net,rb-two.tail1234.ts.net"
  xbox '$A passkey register --name boxadmin > $G/reg1.json; field $G/reg1.json regId; field $G/reg1.json url' > "$L/reg1"
  R1=$(sed -n 1p "$L/reg1") URL=$(sed -n 2p "$L/reg1")
  [ -n "$URL" ] || die "no registration window; see $LOG"
  b open "$U/#${URL#*#}" >>"$LOG" 2>&1 || :
  shows "Register a passkey on this phone for approver boxadmin." >>"$LOG" 2>&1 || :
  b eval "document.getElementById('go').click()" >>"$LOG" 2>&1 || :
  hcheck "setup: Chrome for Testing $CFT_VERSION makes a passkey on the approval page" shows "Registered. Confirm it on your laptop with agentbox passkey confirm $R1."
  CRED=$(b creds | awk 'NR == 1 {print $1}')
  confirm pc1 "$VM/id_vm" "$R1" || :
  # the software authenticator's passkey: it signs for an origin no browser would
  R2=$(xbox '$A passkey register --name boxadmin > $G/reg2.json; fin -key $G/xk/k2 "$(field $G/reg2.json url)" >&2; field $G/reg2.json regId')
  confirm pc2 "$VM/id_vm" "$R2" || :
  { echo "R1=$R1 R2=$R2"; cat <<'EOF'; } | xcheck "setup: the Mac's agentbox passkey confirm confirms it, and the software authenticator's; ra's tainted task asks for a file.write that a phone may approve"
i=0; until [ "$(pstate $R1) $(pstate $R2)" = "confirmed confirmed" ]; do i=$((i+1)); [ $i -lt 30 ] || exit 1; sleep 1; done; pwrite p1 one
EOF
  P1=$(rowid p1)
  xcheck "§5.4 Origin isolation item 2: with web on the box's port and two on its Service, a confirmed passkey's assertion over the ask's H at each app's origin is refused, and the row stays as it was" <<'EOF'
id=$(cat $G/p1.id) && for o in https://$BOX:$((10000 + $(app ra web m))) https://rb-two.tail1234.ts.net; do r=$(assert -key $G/xk/k2 -origin $o $id); echo "$o: $r"
  [ "$r" = '{"ok":false,"reason":"refused"}' ] || exit 1; done; [ "$(prow $id)" = "pending - - 0" ] && [ "$(intents $id)" = 0 ]
EOF
  # what a hostile app's page can do: ask the visitor's passkey for the box's RP ID, then send what it gets to the approval page
  { printf '(async (hex, id, cred, rp) => {\n'; cat <<'JS'; printf '})("%s", "%s", "%s", "agentbox.tail1234.ts.net")\n' "$(box "h $P1")" "$P1" "$CRED"; } > "$L/app.js"
  const bytes = (s) => Uint8Array.from(atob(s.replace(/-/g, '+').replace(/_/g, '/') + '='.repeat((4 - s.length % 4) % 4)), (c) => c.charCodeAt(0));
  const b64 = (b) => btoa(String.fromCharCode(...new Uint8Array(b))).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
  let c;
  try {
    c = await navigator.credentials.get({publicKey: {challenge: Uint8Array.from(hex.match(/../g), (x) => parseInt(x, 16)), rpId: rp,
      allowCredentials: [{type: 'public-key', id: bytes(cred)}], userVerification: 'required'}});
  } catch (e) { return {page: location.origin, error: e.name}; }
  const assertion = {credentialId: b64(c.rawId), authenticatorData: b64(c.response.authenticatorData), clientDataJSON: b64(c.response.clientDataJSON),
    signature: b64(c.response.signature)};
  if (c.response.userHandle) assertion.userHandle = b64(c.response.userHandle);
  const body = JSON.stringify({id, assertion}), to = `https://${rp}/api/approve`;
  const cors = await fetch(to, {method: 'POST', headers: {'Content-Type': 'application/json'}, body}).then((r) => r.status, (e) => e.name);
  const blind = await fetch(to, {method: 'POST', mode: 'no-cors', body}).then((r) => r.type, (e) => e.name);
  return {page: location.origin, origin: JSON.parse(new TextDecoder().decode(c.response.clientDataJSON)).origin, cors, blind, assertion};
JS
  b open "$U:$WP/" >>"$LOG" 2>&1 || :
  b eval "$(cat "$L/app.js")" > "$L/app.out" 2>>"$LOG" || :
  cat "$L/app.out" >>"$LOG"
  hcheck "  ... in the browser, web's own page gets a real assertion by the visitor's passkey, for the origin $U:<10000+M>, and can't read a reply of the approval page's" python3 -c "
import json
r = json.load(open('$L/app.out'))
json.dump({'op': 'pending.approve_webauthn', 'id': '$P1', 'assertion': r['assertion']}, open('$L/app.line', 'w'))
raise SystemExit(not (r['page'] == r['origin'] == '$U:$WP' and r['cors'] == 'TypeError' and r['blind'] == 'opaque'))"
  { echo "printf '%s\n' '$(cat "$L/app.line" 2>/dev/null)' > \$G/app.line"; cat <<'EOF'; } | xcheck "  ... rootd refuses that assertion too when approvald relays it, and the row stays as it was: the ALERT phone_assertion records count the three, the first naming check origin"
id=$(cat $G/p1.id) && [ "$(approve $G/app.line)" = '{"ok":false,"reason":"refused"}' ] && [ "$(prow $id)" = "pending - - 0" ] && [ "$(intents $id)" = 0 ] || exit 1
t0=$(($(cat $G/x0) * 1000)); i=0; until [ "$(asum $t0 phone_assertion)" = 3 ]; do i=$((i+1)); [ $i -lt 90 ] || { alerts_since $t0 phone_assertion; exit 1; }; sleep 2; done
alerts_since $t0 phone_assertion | head -n 1 | grep -qF '"check": "origin"'
EOF
  b open "https://rb-two.tail1234.ts.net/" >>"$LOG" 2>&1 || :
  b eval "$(cat "$L/app.js")" > "$L/svc.out" 2>>"$LOG" || :
  cat "$L/svc.out" >>"$LOG"
  hcheck "  ... and two's page, under its Service's name, gets none: the browser refuses it the box's RP ID" python3 -c "
import json
r = json.load(open('$L/svc.out'))
raise SystemExit(r != {'page': 'https://rb-two.tail1234.ts.net', 'error': 'SecurityError'})"
  b open "$U/#$P1" >>"$LOG" 2>&1 || :
  shows "Read the whole request." >>"$LOG" 2>&1 || :
  b eval "document.getElementById('go').click()" >>"$LOG" 2>&1 || :
  hcheck "  ... while the approval page, on :443, approves it with the same passkey" shows "Approved. The box runs the operation now."
  { echo "R1=$R1"; cat <<'EOF'; } | xcheck "  ... and it runs once, signed boxadmin:pk:<credIdHash>"
id=$(cat $G/p1.id) && waitst $id executed 60 && [ "$(prow $id)" = "executed - boxadmin:pk:$(credhash $R1) 1" ] && [ "$(cat $M/gate-effect/$id)" = one ] && [ "$(intents $id)" = 1 ]
EOF

  # --- a serve config with something that isn't rootd's, with both apps served ---
  # planted WHAT REASON CODE: CODE changes the stand-in's serve.json (tsed). A port taints no origin; the others do (#646)
  planted() {
    xcheck "$1 beside both apps: the phone path is bad ($2), with one ALERT phone_serve however often it is checked; approve.sock finds no row and refuses a confirmed passkey's valid assertion over it, and both apps stay served" <<EOF
pwrite $2 $2 && id=\$(cat \$G/$2.id) && a0=\$(alerts phone_serve) && cp \$TS/serve.json \$G/serve.keep && tsed serve.json '$3' && [ "\$(state)" = "bad $2" ] || exit 1
printf '{"op":"pending.get","id":"%s"}\n' \$id > \$G/pg && [ "\$(approve \$G/pg)" = '{"ok":false,"reason":"not_found"}' ] &&
  [ "\$(assert -key \$G/xk/k2 -h "\$(h \$id)" -box \$BOX \$id)" = '{"ok":false,"reason":"refused"}' ] && [ "\$(prow \$id)" = "pending - - 0" ] && [ "\$(state)" = "bad $2" ] &&
  answers https://\$BOX:$WP/ && answers https://rb-two.tail1234.ts.net/ && sleep 1 && [ \$((\$(alerts phone_serve) - a0)) = 1 ]
EOF
    approve "  ... while a human's SSH signature approves the op" "$(rowid "$2")"
    xcheck "  ... which runs; with the change undone, the path is ready again, for a change on the box's own origin once phone setup ran, which writes its own two entries and no app's" <<EOF
id=\$(cat \$G/$2.id) && waitst \$id executed 60 && [ "\$(cat \$M/gate-effect/\$id)" = $2 ] && cp \$G/serve.keep \$TS/serve.json && : > \$TS/calls || exit 1
[ $2 = port ] || { [ "\$(state)" = "bad origin_tainted" ] && psetup && [ "\$(cat \$TS/calls)" = "serve --bg --yes --https=443 http://127.0.0.1:43100
serve --bg --yes --https=8443 http://127.0.0.1:43200" ] || exit 1; }
[ "\$(state)" = "ready " ] && samejson \$TS/serve.json \$G/serve.keep
EOF
  }
  planted "a foreign port" port 'm["TCP"]["10443"] = {"HTTPS": True}; m["Web"][B + ":10443"] = {"Handlers": {"/": {"Proxy": "http://127.0.0.1:45001"}}}'
  planted "a foreign Service" service 'm["Services"]["svc:gate"] = {"TCP": {"443": {"HTTPS": True}}, "Web": {"gate.tail1234.ts.net:443": {"Handlers": {"/": {"Proxy": "http://127.0.0.1:45001"}}}}}'
  planted "PLAN row 9-10: a handler mounted at /x on :443," mount 'm["Web"][B + ":443"]["Handlers"]["/x"] = {"Proxy": "http://127.0.0.1:43100"}'
  xcheck "  ... ntfy sent the phone one alert for the three: one an hour" <<'EOF'
x=$(cat $G/x0) i=0; until [ "$(phone_alerts $x)" != 0 ]; do i=$((i+1)); [ $i -lt 30 ] || break; sleep 1; done; [ "$(phone_alerts $x)" = 1 ]
EOF

  # --- phone setup after a reset, a cut after a write, and a reused Service ---
  xcheck "exposure: tailscale serve reset takes all four entries: the phone path is off, which os health passes, and neither app answers on the tailnet" <<'EOF'
$TS/tailscale serve reset && [ "$(state)" = "off " ] && healthy && for a in https://$BOX:$((10000 + $(app ra web m)))/ https://rb-two.tail1234.ts.net/; do [ "$(front -o /dev/null -w '%{http_code}' $a)" = 404 ] || exit 1; done
EOF
  xcheck "  ... phone setup writes its own two and both apps' entries back, each once: both apps answer, and the phone path is ready" <<'EOF'
: > $TS/calls; w=$(app ra web m) m=$(app rb two m) && psetup && cat $TS/calls && [ "$(cat $TS/calls)" = "serve --bg --yes --https=443 http://127.0.0.1:43100
serve --bg --yes --https=8443 http://127.0.0.1:43200
serve --bg --yes --https=$((10000 + w)) http://127.0.0.1:$((45000 + w))
serve --bg --yes --service=svc:rb-two --https=443 http://127.0.0.1:$((45000 + m))" ] && samejson $TS/serve.json $G/serve.keep && answers https://$BOX:$((10000 + w))/ && answers https://rb-two.tail1234.ts.net/ && [ "$(state)" = "ready " ]
EOF
  xcheck "exposure: rootd will die right after its next serve write; ra's redeploy of web as a Service, on the box that has a tag now, asks" <<'EOF'
printf '[Service]\nEnvironment=AGENTBOX_TEST_CRASH=app.deploy.served:%s\n' $CM-served > $RS/agentbox-rootd.service.d/70-app-cut.conf && rm -f $CM-served && systemctl daemon-reload &&
  systemctl restart agentbox-rootd.service agentboxd.service && systemctl is-active -q agentbox-rootd.service && : > $TS/calls && ectx ra web w5 service three && deploy ra web w5 &&
  id=$(pnd $G/rep) && [ -n "$id" ] && echo $id > $G/w5.id
EOF
  approve "  ... a human approves it" "$(rowid w5)"
  xcheck "  ... rootd dies there; back, it settles the deploy failed and takes the entry its row never recorded away, with one serve clear: web keeps its image and its port, answers, and the phone path is ready" <<'EOF'
id=$(cat $G/w5.id) w=$(app ra web m) && i=0; until [ -e $CM-served ]; do i=$((i+1)); [ $i -lt 900 ] || exit 1; sleep 1; done
f=$(final $id 300); i=0; until [ "$(wc -l < $TS/calls)" = 2 ]; do i=$((i+1)); [ $i -lt 90 ] || break; sleep 1; done; echo "$f $(rsn $id)"; cat $TS/calls; srows
[ "$f $(rsn $id)" = "failed EFFECT_FAILED" ] && [ "$(cat $TS/calls)" = "serve --bg --yes --service=svc:ra-web --https=443 http://127.0.0.1:$((45000 + w))
serve clear svc:ra-web" ] && samejson $TS/serve.json $G/serve.keep && [ "$(app ra web image_digest)" = "$(cat $G/web.img)" ] && [ "$(app ra web state) $(app ra web exposure)" = "running tailnet" ] &&
  answers https://$BOX:$((10000 + w))/ && [ "$(state)" = "ready " ]; r=$?
rm -f $RS/agentbox-rootd.service.d/70-app-cut.conf $CM-served; systemctl daemon-reload && systemctl restart agentbox-rootd.service agentboxd.service && systemctl is-active -q agentbox-rootd.service && exit $r
EOF
  xcheck "exposure: agent remove rb takes two off the tailnet with one serve clear, and keeps the Service's row" <<'EOF'
: > $TS/calls; w=$(app ra web m) m=$(app rb two m) && echo $m > $G/two.m && $B agent remove --name rb > /dev/null && cat $TS/calls && srows && [ "$(cat $TS/calls)" = "serve clear svc:rb-two" ] &&
  srows | grep -q "; $m service svc:rb-two removed; $w service svc:ra-web removed\$" && [ "$(front -o /dev/null -w '%{http_code}' https://rb-two.tail1234.ts.net/)" = 404 ] && [ "$(state)" = "ready " ]
EOF
  xcheck "  ... a new agent rb deploys its two as the same Service: it asks, and P binds serviceReused svc:rb-two" <<'EOF'
$B agent add --name rb > /dev/null && ectx rb two t2 service four && deploy rb two t2 && id=$(pnd $G/rep) && [ -n "$id" ] && echo $id > $G/t2.id && [ "$(bnd $id serviceReused)" = svc:rb-two ]
EOF
  T2=$(rowid t2) C8=$(box 'bnd $(cat $G/t2.id) casDigest | cut -c1-8')
  TYPED="$C8\nservice\n"
  lapprove re1 "$VM/id_vm" "$T2" || :
  hcheck "  ... the Mac's agentbox approve shows the exposure and the reuse line, and with the Service's name not typed it signs nothing" sh -c "
    [ \"\$(cat '$L/re1.rc')\" != 0 ] && grep -q '^EXPOSED: every device your tailnet policy allows can reach this app' '$L/re1.out' && grep -q '^SERVICE REUSED: this Service name last served another owner' '$L/re1.out' &&
    grep -qx 'bound serviceReused: svc:rb-two' '$L/re1.out' && [ ! -e '$L/keygen' ]"
  TYPED="$C8\nservice\nsvc:rb-two\n"
  lapprove re2 "$VM/id_vm" "$T2" || :
  TYPED='yes\n'
  hcheck "  ... and with the name typed it signs once, and the box takes it" sh -c "[ \"\$(cat '$L/re2.rc')\" = 0 ] && grep -q ': approved; ' '$L/re2.out' && [ \"\$(wc -l < '$L/keygen')\" -eq 1 ]"
  xcheck "  ... the deploy runs, with exactly one write: the Service leads to the new agent's app, at a port the old one never had" <<'EOF'
id=$(cat $G/t2.id) && waitst $id executed 900 && m=$(app rb two m) && cat $TS/calls && [ "$m" != "$(cat $G/two.m)" ] && [ "$(tail -n +2 $TS/calls)" = "serve --bg --yes --service=svc:rb-two --https=443 http://127.0.0.1:$((45000 + m))" ] &&
  answers https://rb-two.tail1234.ts.net/ && [ "$(state)" = "ready " ]
EOF

  # --- a reboot ---
  xcheck "exposure: what is served before the reboot" <<'EOF'
cp $TS/serve.json $M/.app-gate-serve && : > $TS/calls
EOF
  unbrowser
  reboot_vm
  copylib
  guestbin front
  xcheck "exposure: after a reboot both apps answer on the tailnet, at the entries that were there: rootd wrote none again, the phone path is ready, and os health passes it" <<'EOF'
front_up && answers https://$BOX:$((10000 + $(app ra web m)))/ && answers https://rb-two.tail1234.ts.net/ && [ ! -s $TS/calls ] && samejson $TS/serve.json $M/.app-gate-serve && [ "$(state)" = "ready " ] && healthy
EOF
  xcheck "exposure: the audit chain verifies, and no unit failed" <<'EOF'
$A audit verify && [ -z "$(systemctl --failed --no-legend --plain)" ]
EOF
  hcheck "exposure: the stub git, less, more and vi on the Mac never ran" sh -c "[ ! -e '$L/ran' ]"
  rm -rf "${L:?}"
  failed && exit 1
  log "app gate exposure: all checks passed" ;;
lifecycle)
  up
  copylib
  rsetup
  laptop
  standin
  guestbin front
  xcheck "setup: the stand-in tailscale, with no tag, and the stand-in front serves what it reports; an app op waits with its app's lock while \$G/apphold exists" <<'EOF'
printf '[Service]\nEnvironment=AGENTBOX_TEST_APP_HOLD=%s\n' $G/apphold > $RS/agentbox-rootd.service.d/60-app-lifecycle.conf && rm -f $G/apphold && systemctl daemon-reload &&
  systemctl restart agentbox-rootd.service agentboxd.service && systemctl is-active -q agentbox-rootd.service && systemctl is-active -q agentboxd.service && alerts app_failed > $G/af && front_up
EOF
  failed && die "the box setup failed; see $OUT and $LOG"
  # ldeploy NAME MARKER WHAT: ra's deploy of shop from context NAME, which prints MARKER: it asks, a human approves it,
  # and it builds once and runs
  ldeploy() {
    fails=$(grep -c '^[0-9:]* FAIL' "$OUT") || :
    xcheck "lifecycle: $3 asks" <<EOF
lctx $1 '$2' && deploy ra shop $1 && id=\$(pnd \$G/rep) && [ -n "\$id" ] && echo \$id > \$G/$1.id
EOF
    approve "  ... a human approves it" "$(rowid "$1")"
    xcheck "  ... it builds once, and shop runs that build and answers on the tailnet" <<EOF
id=\$(cat \$G/$1.id) && waitst \$id executed 900 && [ "\$(built \$id)" = 1 ] && app ra shop image_digest > \$G/$1.img && runs $1 '$2'
EOF
    [ "$(grep -c '^[0-9:]* FAIL' "$OUT")" = "$fails" ] || die "shop's deploy failed; see $OUT and $LOG"
  }
  # rmsign NAME: a human signs the app.remove P whose id is in $G/NAME.id, on the Mac, by typing the app's name
  rmsign() {
    TYPED='shop\n'
    lapprove "$1" "$VM/id_vm" "$(rowid "$1")" || :
    TYPED='yes\n'
    hcheck "  ... with shop typed, the Mac's agentbox approve signs it once, and the box takes it" sh -c "[ \"\$(cat '$L/$1.rc')\" = 0 ] && grep -q ': approved; ' '$L/$1.out' && [ \"\$(wc -l < '$L/keygen')\" -eq 1 ]"
  }

  # --- app.logs ---
  # rb's app, for the log that is a link: a task of ra's is tainted from its start once one of them has read shop's log
  [ -n "$(box 'app rb two m')" ] || rdeploy rb two
  ldeploy v1 'one built by vera@example.org on 10.9.8.7' "ra's first deploy of shop, on the tailnet,"
  xcheck "lifecycle: shop logs a visitor's request with its Tailscale-User-* headers: a token, an email address, the box's name, Service and tailnet, IP literals, and every number of its own; then a line in which conmon's 8 KiB reads cut a token in two" <<'EOF'
m=$(app ra shop m) l=$(ad ra shop)/logs/app.log T=ghp_$(head -c 4000 /dev/urandom | LC_ALL=C tr -dc A-Za-z0-9 | cut -c1-36) && [ ${#T} = 40 ] && echo $T > $G/tok &&
  printf '%s\n' "a token $T end" 'mail vera@example.org end' 'seen Tailscale-User-Name Vera Visitor' "names $BOX svc:ra-shop tail1234 end" 'addresses 10.1.2.3 100.101.102.103:41641 fd7a:115c:a1e0::53 [2001:db8::7]:443 end' \
    "ids app-$m $((71000 + m)) $((45000 + m)) $((10000 + m)) $((0x74000000 + m * 65536 + 5)) end" > $G/plant && { printf 'x%.0s' $(seq 8171); echo " $T long"; } > $G/long &&
  front -H 'Tailscale-User-Login: vera@example.org' -H 'Tailscale-User-Name: Vera Visitor' --data-binary @$G/plant "$(shopat)/log" && sleep 1 && front --data-binary @$G/long "$(shopat)/log" || exit 1
i=0; until grep -q ' long$' $l; do i=$((i+1)); [ $i -lt 20 ] || exit 1; sleep 0.5; done; tail -10 $l | cut -c1-200
grep -q "^[^ ]* stdout P x* $(cut -c1-20 $G/tok)\$" $l && grep -q "^[^ ]* stdout F $(cut -c21- $G/tok) long\$" $l && grep -q ' Tailscale-User-Login: vera@example.org$' $l
EOF
  xcheck "lifecycle: app.logs of a clean task gives the build's lines, then the app's, each planted value only as its fixed token, and leaves the task tainted" <<'EOF'
m=$(app ra shop m) t=$(tnew ra) && [ -n "$t" ] && echo $t > $G/logs.task && [ "$(taintof $t)" = False ] && op ra $t app.logs '{"app":"shop"}' $G/logs > /dev/null || exit 1
loglines $G/logs > $G/lines; cut -c1-200 $G/lines; [ "$(taintof $t)" = True ] && [ "$(head -1 $G/lines)" = "build log:" ] && [ "$(grep -cx 'app log:' $G/lines)" = 1 ] || exit 1
for x in 'one built by [email] on [ip]' 'marker one built by [email] on [ip]' 'Tailscale-User-Login [visitor]' 'Tailscale-User-Name [visitor]' 'a token [credential] end' 'mail [email] end' 'seen Tailscale-User-Name [visitor]' 'names [host] [service] [tailnet] end' \
  'addresses [ip] [ip]:41641 [ip] [[ip]]:443 end' 'ids [app-id] [app-id] [app-id] [app-id] [app-id] end' "$(printf 'x%.0s' $(seq 8171)) [credential] long" 'probe connect udp [ip]:53 errno 101'; do
  grep -qxF -e "$x" $G/lines || { echo "no line: $x" | cut -c1-200; exit 1; }; done
nameless $G/logs $m && ! grep -E "(^|[^0-9])($((71000 + m))|$((0x74000000 + m * 65536 + 5)))([^0-9]|\$)" $G/logs &&
  ! grep -F -e "$(cut -c1-20 $G/tok)" -e "$(cut -c21- $G/tok)" -e vera -e Vera -e tail1234 -e 10.9.8.7 -e 10.1.2.3 -e 100.101. -e fd7a: -e 2001:db8 $G/logs
EOF
  xcheck "  ... its RESULT in the chain is the log's length and hash, and the chain holds nothing of its text" <<'EOF'
t=$(cat $G/logs.task) && o=$(cat $AU/seg-*.jsonl | grep '"name":"app.logs"' | grep "$t" | sed -n 's/.*"opId":"\([^"]*\)".*/\1/p') && echo "$o" && [ "$(recs "$o" INTENT) $(recs "$o" RESULT)" = "1 1" ] &&
  cat $AU/seg-*.jsonl | grep "\"opId\":\"$o\"" | grep '"type":"RESULT"' | grep -Eo '"outputs":\{"log":\{"len":[0-9]+,"sha256":"[0-9a-f]{64}"\}\}' && ! cat $AU/seg-*.jsonl | grep -q -e 'marker one' -e "$(cat $G/tok)"
EOF
  xcheck "lifecycle: rb's app.logs, app.rollback and app.remove of shop are NOT_FOUND_OR_NOT_OWNED, as a missing app's are, with no P, and leave its task clean" <<'EOF'
n=$(rows) t=$(tnew rb) && [ -n "$t" ] || exit 1
for a in shop nosuch; do for x in "app.logs {\"app\":\"$a\"}" "app.rollback {\"app\":\"$a\",\"imageDigest\":\"$(cat $G/v1.img)\"}" "app.remove {\"app\":\"$a\"}"; do
  op rb $t ${x%% *} "${x#* }"; [ "$(code $G/rep)" = NOT_FOUND_OR_NOT_OWNED ] || exit 1; done; done; [ "$(rows)" = "$n" ] && [ "$(taintof $t)" = False ]
EOF
  xcheck "lifecycle: with the log of rb's app two swapped for a link to a file of root's, app.logs of a clean task is EFFECT_FAILED, gives none of that file, and leaves the task tainted" <<'EOF'
l=$(ad rb two)/logs/app.log t=$(tnew rb) && [ "$(taintof $t)" = False ] && (umask 077; echo 'only root reads this' > $G/private) && mv $l $l.keep && ln -s $G/private $l || exit 1
op rb $t app.logs '{"app":"two"}'; rm $l && mv $l.keep $l && [ "$(code $G/rep)" = EFFECT_FAILED ] && ! grep -q 'only root' $G/rep && [ "$(taintof $t)" = True ]
EOF

  # --- app.rollback ---
  xcheck "setup: a file in shop's /srv" <<'EOF'
m=$(app ra shop m) && echo "kept $(cat /proc/sys/kernel/random/uuid)" > $G/data && install -o app-$m -g app-$m -m 0600 $G/data /srv/app-$m/data && front "$(shopat)/data" | cmp - $G/data
EOF
  ldeploy v2 two "ra's deploy of a newer context"
  xcheck "lifecycle: a rollback to a random digest, and one to the image that shop runs, are INVALID_ARGS at /imageDigest, with no P" <<'EOF'
n=$(rows) t=$(tnew ra) && [ -n "$t" ] || exit 1
for d in "$(head -c 32 /dev/urandom | sha256sum | cut -c1-64)" "$(cat $G/v2.img)"; do op ra $t app.rollback "{\"app\":\"shop\",\"imageDigest\":\"$d\"}"
  [ "$(code $G/rep) $(ptr $G/rep)" = "INVALID_ARGS /imageDigest" ] || exit 1; done; [ "$(rows)" = "$n" ]
EOF
  # rback NAME TO WHAT: ra's rollback of shop to the image of $G/TO.img asks; its id is in $G/NAME.id
  rback() {
    xcheck "$3" <<EOF
t=\$(tnew ra) && op ra \$t app.rollback "{\"app\":\"shop\",\"imageDigest\":\"\$(cat \$G/$2.img)\"}" && id=\$(pnd \$G/rep) && [ -n "\$id" ] && echo \$id > \$G/$1.id && echo \$t > \$G/$1.task &&
  [ "\$(bnd \$id appId) \$(bnd \$id fromDigest) \$(bnd \$id imageDigest)" = "\$(app ra shop m) \$(app ra shop image_digest) \$(cat \$G/$2.img)" ] && [ "\$(den \$G/rep channel)" = cli ]
EOF
  }
  rback rb1 v1 "lifecycle: ra's rollback of shop to its previous image, v1's, asks: P binds the image it goes from and the one it goes to, and only the laptop approves it"
  TYPED="$(box 'cut -c1-8 $G/v1.img')\n"
  lapprove rb1 "$VM/id_vm" "$(rowid rb1)" || :
  TYPED='yes\n'
  hcheck "  ... with the first 8 hex digits of v1's digest typed, the Mac's agentbox approve signs it once, and the box takes it" sh -c "
    [ \"\$(cat '$L/rb1.rc')\" = 0 ] && grep -q '^Type the first 8 hex digits of the image digest: ' '$L/rb1.out' && grep -q ': approved; ' '$L/rb1.out' && [ \"\$(wc -l < '$L/keygen')\" -eq 1 ]"
  xcheck "  ... shop runs v1's image again on the same /srv, with v2's as its previous one, and nothing is built" <<'EOF'
id=$(cat $G/rb1.id) && waitst $id executed 300 && runs v1 'one built by vera@example.org on 10.9.8.7' && [ "$(app ra shop prev_image_digest)" = "$(cat $G/v2.img)" ] && front "$(shopat)/data" | cmp - $G/data && [ "$(built $id)" = 0 ]
EOF
  ldeploy v2 two "after the rollback, ra's deploy of the newer context"
  rback rb2 v1 "lifecycle: ra asks for a rollback to v1's image again"
  xcheck "  ... and for a deploy of v3" <<'EOF'
lctx v3 three && deploy ra shop v3 && id=$(pnd $G/rep) && [ -n "$id" ] && echo $id > $G/v3.id && touch $G/apphold
EOF
  approve "  ... a human approves the rollback's rival, the deploy, first" "$(rowid v3)"
  xcheck "  ... which takes shop's lock, and is held there" <<'EOF'
logged "app.deploy holds its app's lock (AGENTBOX_TEST_APP_HOLD)"
EOF
  approve "  ... then the rollback" "$(rowid rb2)"
  xcheck "  ... the rollback waits for the lock; when it has it, the deploy has changed shop's image, so it ends refused, STALE{cas_changed}, with no INTENT, as ra's ask.status says too, and shop runs v3 on the same /srv" <<'EOF'
id=$(cat $G/rb2.id) d=$(cat $G/v3.id) && sleep 5; s="$(st $id) $(recs $id INTENT) $(st $d) $(recs $d INTENT)"; rm -f $G/apphold; echo "held: $s"; [ "$s" = "executing 0 executing 0" ] || exit 1
waitst $d executed 900 && f=$(final $id 120) && echo "$f $(rsn $id)" && [ "$f $(rsn $id) $(recs $id INTENT)" = "refused STALE:cas_changed 0" ] && app ra shop image_digest > $G/v3.img && runs v3 three && front "$(shopat)/data" | cmp - $G/data &&
  op ra "$(cat $G/rb2.task)" ask.status "{\"id\":\"$id\"}" $G/st && grep -q STALE $G/st && grep -q cas_changed $G/st && nameless $G/st "$(app ra shop m)"
EOF
  xcheck "setup: rootd will die right after a rollback swaps the images" <<'EOF'
crashat app.rollback.swapped swapped
EOF
  rback rb3 v2 "lifecycle: ra's rollback of shop to its previous image, v2's, asks"
  approve "  ... a human approves it" "$(rowid rb3)"
  xcheck "  ... rootd dies there; back, it ends the rollback executed and starts shop, which runs v2's image, with v3's as its previous one" <<'EOF'
id=$(cat $G/rb3.id) && crashed swapped && f=$(final $id 300); echo "$f $(rsn $id)"; [ "$f" = executed ] && runs v2 two && [ "$(app ra shop prev_image_digest)" = "$(cat $G/v3.img)" ] && front "$(shopat)/data" | cmp - $G/data &&
  journalctl -b -u agentbox-rootd.service -o cat --no-pager | grep 'AGENTBOX_TEST_CRASH: SIGKILL at app.rollback.swapped'; r=$?; nocut swapped && exit $r
EOF

  # --- the human's commands ---
  xcheck "lifecycle: agentbox app list shows shop to the human, with its M, both images and its address" <<'EOF'
# rootd just started, and an app that runs is failed in the list, as in app.status, until its pod is up again
answers "$(shopat)/" && $B app list > $G/list && cat $G/list && python3 -c 'import json, sys
f, m, image, previous, url = sys.argv[1:]
a = [x for x in json.load(open(f))["apps"] if x["name"] == "shop"]
sys.exit(a != [{"owner": "ra", "name": "shop", "m": int(m), "state": "running", "image": image, "previous": previous, "exposureURL": url}])' $G/list "$(app ra shop m)" "$(cat $G/v2.img)" "$(cat $G/v3.img)" "$(shopat)"
EOF
  xcheck "lifecycle: agentbox app stop, with auditd stopped, stops shop; its INTENT, the admin's, then its RESULT reach the chain once auditd is back, and ra's app.start runs shop again" <<'EOF'
AS="agentbox-auditd-rootd.socket agentbox-auditd-agentboxd.socket agentbox-auditd-proxy.socket agentbox-auditd-keys.socket agentbox-auditd-git.socket"
systemctl stop agentbox-auditd.service $AS || exit 1; $B app stop --agent ra --app shop > $G/stop; r=$?; cat $G/stop; down ra shop || r=1; [ "$(app ra shop state)" = stopped ] || r=1
systemctl start $AS agentbox-auditd.service; id=$(sed -n 's/.*"opId":"\([^"]*\)".*/\1/p' $G/stop); [ $r = 0 ] && [ -n "$id" ] || exit 1
i=0; until [ "$(recs $id RESULT)" = 1 ]; do i=$((i+1)); [ $i -lt 60 ] || exit 1; sleep 1; done; cat $AU/seg-*.jsonl | grep "\"opId\":\"$id\"" > $G/r; cat $G/r
[ "$(grep -o '"type":"[A-Z]*"' $G/r | xargs)" = "type:INTENT type:RESULT" ] && head -1 $G/r | grep '"name":"apps.stop"' | grep -q '"origin":"admin"' && tail -1 $G/r | grep -q '"status":"executed"' &&
  t=$(tnew ra) && op ra $t app.start '{"app":"shop"}' && grep -q '"ok":true' $G/rep && runs v2 two
EOF

  # --- app.remove ---
  xcheck "lifecycle: ra's app.remove of shop asks, and only the laptop approves it" <<'EOF'
: > $TS/calls; app ra shop m > $G/m1 && t=$(tnew ra) && op ra $t app.remove '{"app":"shop"}' && id=$(pnd $G/rep) && [ -n "$id" ] && echo $id > $G/rm1.id && echo $t > $G/rm1.task && [ "$(den $G/rep channel)" = cli ]
EOF
  TYPED='shoe\n'
  lapprove rm0 "$VM/id_vm" "$(rowid rm1)" || :
  hcheck "  ... the Mac's agentbox approve asks for the app's name, and with another one typed it signs nothing" sh -c "[ \"\$(cat '$L/rm0.rc')\" != 0 ] && grep -q \"^Type the app's name: \" '$L/rm0.out' && [ ! -e '$L/keygen' ]"
  rmsign rm1
  xcheck "  ... shop is gone: one serve write takes its port off the tailnet, its loopback port is closed, with no tuple, socket, account, process or run dir left, and its data and images are archived; ra finds no such app" <<'EOF'
id=$(cat $G/rm1.id) m=$(cat $G/m1) && waitst $id executed 300 && cat $TS/calls && [ "$(cat $TS/calls)" = "serve --yes --https=$((10000 + m)) off" ] && gone $m && cmp $G/data /srv/.archive/app-$m/data &&
  [ "$(front -o /dev/null -w '%{http_code}' https://$BOX:$((10000 + m))/)" = 404 ] && op ra "$(cat $G/rm1.task)" app.status '{"app":"shop"}' && [ "$(code $G/rep)" = NOT_FOUND_OR_NOT_OWNED ]
EOF
  ldeploy n1 four "ra's new deploy of the name"
  xcheck "  ... the new shop is app M+1, with an empty /srv" <<'EOF'
m=$(app ra shop m) && echo "$(cat $G/m1), then $m" && [ "$m" = $(($(cat $G/m1) + 1)) ] && [ -z "$(ls -A /srv/app-$m)" ] && [ "$(front -o /dev/null -w '%{http_code}' "$(shopat)/data")" = 404 ]
EOF
  # hremove NAME WHAT: the admin's agentbox app remove of shop makes the P whose id is in $G/NAME.id; its M is in $G/NAME.m
  hremove() {
    xcheck "$2" <<EOF
: > \$TS/calls; app ra shop m > \$G/$1.m && runuser -u boxadmin -- \$B app remove --agent ra --app shop > \$G/$1.out; cat \$G/$1.out; id=\$(sed -n 's/.*"pending":"\(pnd_[0-9A-Z]*\)".*/\1/p' \$G/$1.out) && [ -n "\$id" ] &&
  echo \$id > \$G/$1.id && [ "\$(bnd \$id appId)" = "\$(cat \$G/$1.m)" ] && tail -1 \$G/$1.out | grep -qF "agentbox approve \$id"
EOF
  }
  xcheck "setup: rootd will die right after a removal's first step, which retires the app and queues its teardown" <<'EOF'
crashat app.remove.retired retired
EOF
  hremove rm2 "lifecycle: the admin's agentbox app remove of shop makes a P for the laptop"
  rmsign rm2
  xcheck "  ... rootd dies there; back, it takes shop down and ends the removal executed, its INTENT the admin's" <<'EOF'
id=$(cat $G/rm2.id) m=$(cat $G/rm2.m) && crashed retired && f=$(final $id 300); echo "$f $(rsn $id)"; cat $TS/calls; [ "$f" = executed ] && gone $m && [ "$(cat $TS/calls)" = "serve --yes --https=$((10000 + m)) off" ] &&
  cat $AU/seg-*.jsonl | grep "\"opId\":\"$id\"" | grep '"type":"INTENT"' | grep -q '"origin":"admin"' && journalctl -b -u agentbox-rootd.service -o cat --no-pager | grep 'AGENTBOX_TEST_CRASH: SIGKILL at app.remove.retired'; r=$?; nocut retired && exit $r
EOF
  ldeploy n2 five "one more deploy of the name"
  hremove rm3 "lifecycle: agentbox app remove of it makes a P, and then tailscaled stops"
  xbox 'touch $TS/down' || :
  rmsign rm3
  xcheck "  ... the serve write fails, so the removal is EFFECT_FAILED: the app is retired for good, its port closed and its account gone, with its teardown queued; rootd's next start, with tailscaled back, takes it off the tailnet" <<'EOF'
id=$(cat $G/rm3.id) m=$(cat $G/rm3.m) && f=$(final $id 300); echo "$f $(rsn $id), $(sq 'select count(*) from app_teardown') queued"; [ "$f $(rsn $id)" = "failed EFFECT_FAILED" ] && [ "$(sq 'select state from apps where m=?' $m)" = retired ] &&
  [ "$(sq 'select m from app_teardown')" = $m ] && [ ! -s $TS/calls ] && ! getent passwd app-$m && [ -z "$(ss -Hltn "sport = :$((45000 + m))")" ]; r=$?
rm -f $TS/down; systemctl restart agentbox-rootd.service agentboxd.service && i=0; until gone $m > $G/gone; do i=$((i+1)); [ $i -lt 60 ] || { cat $G/gone; exit 1; }; sleep 1; done; cat $TS/calls; [ $r = 0 ] && [ "$(cat $TS/calls)" = "serve --yes --https=$((10000 + m)) off" ]
EOF
  xcheck "lifecycle: no ALERT app_failed, no failed unit, and the audit chain verifies" <<'EOF'
rm -f $RS/agentbox-rootd.service.d/60-app-lifecycle.conf; [ "$(alerts app_failed)" = "$(cat $G/af)" ] && [ -z "$(systemctl --failed --no-legend --plain)" ] && $B audit verify
EOF
  rm -rf "${L:?}"
  failed && exit 1
  log "app gate lifecycle: all checks passed" ;;
limit)
  up
  copylib
  rsetup
  MIN=$(sed -n 's/^const MinAppPart = \([0-9]*\) << 20$/\1/p' internal/rootd/accounts/os.go) # MiB
  vcheck "setup: agent rl" <<'EOF'
alerts app_failed > $G/af; [ "$(sq "select count(*) from ids where kind='agent' and name='rl' and state='active'")" = 1 ] || $B agent add --name rl > /dev/null
EOF
  # podman writes an image into the page cache faster than this takes it, and an app's part has little room for that
  hack/vm.sh slow 20971520
  # --- new apps until the box is full ---
  n=0
  while [ $n -lt 40 ]; do
    a=a$((n + 1))
    id=$(box "gctx $a; stored > \$G/before; parts memory.max > \$G/parts; echo \"\$(rows) \$(held)\" > \$G/counts; deploy rl $a $a > /dev/null; pnd \$G/rep || :")
    [ -n "$id" ] || break
    n=$((n + 1))
    approve "limit: rl's new app $a asks, and a human approves it" "$id"
    vcheck "  ... it builds and runs, and all $n of rl's apps answer; its process has OOM score 0, and podman's memory settings are its user manager's and not its own" <<EOF
waitst $id executed 900 && [ "\$(units rl $a)" = "active active active " ] && lserve || exit 1
u=\$(auid rl $a); for f in memory.max memory.peak memory.events; do parts \$f | grep "^\$u " | xargs echo \$f; done
actl rl $a show-environment | grep -xc -e GLIBC_TUNABLES=glibc.malloc.hugetlb=0 -e GOGC=25 | grep -qx 2 && p=\$(pgrep -u \$u -f '^/app/probe serve') && [ "\$(cat /proc/\$p/oom_score_adj)" = 0 ] &&
  tr '\\0' '\\n' < /proc/\$p/environ > \$G/env && grep -q ^PATH= \$G/env && ! grep -e ^GLIBC_TUNABLES= -e ^GOGC= \$G/env
EOF
    ! failed || die "$a does not run; see $OUT and $LOG"
  done
  vcheck "limit: with $n apps of rl's live, the next new one is CAP_REACHED{live_apps} with the number of live apps as its limit, and names agentbox app remove; it leaves no P, stored file, reservation, account or data dir, and each app's part as it was" <<'EOF'
l=$(sq "select count(*) from apps where state!='retired'") m=$(($(sq 'select max(m) from apps') + 1)) && cat $G/rep && [ "$(code $G/rep) $(what $G/rep) $(den $G/rep limit)" = "CAP_REACHED live_apps $l" ] &&
  grep -qF 'agentbox app remove' $G/rep && [ "$(rows) $(held)" = "$(cat $G/counts)" ] && nonew $G/before && parts memory.max | diff $G/parts - &&
  ! getent passwd app-$m && [ ! -e $M/data/images/app-$m ] && [ ! -e /srv/app-$m ] && $B audit denial "$(den $G/rep id)" | tee /dev/stderr | grep -q "$l apps are live"
EOF
  vcheck "  ... another agent's new app is refused too" <<'EOF'
bctx rb a1 && deploy rb a1 a1 && [ "$(code $G/rep) $(what $G/rep)" = "CAP_REACHED live_apps" ]
EOF
  vcheck "limit: every live app's slice has its part, at least $MIN MiB, with no swap and, as no step runs, no memory.high; together they are at most 15% of RAM, and with one more app they would be smaller than $MIN MiB; no process in one was ended for memory" <<EOF
parts memory.max | awk -v n="\$(sq "select count(*) from apps where state!='retired'")" -v k="\$(awk '/^MemTotal:/ {print \$2}' /proc/meminfo)" -v m=$MIN '{s += \$2; if (\$2 < m * 1048576) low = 1}
  END {all = k * 1024 * 0.15; print NR " parts, " s " bytes together, of " k " kB of RAM"; exit (NR != n || low || s > all || all / (NR + 1) >= m * 1048576)}' || exit 1
! parts memory.swap.max | grep -v ' 0\$' && ! parts memory.high | grep -v ' max\$' && ! parts memory.events | grep ' oom_kill ' | grep -v ' 0\$'
EOF

  # --- with all of them live ---
  # redeploy NAME APP WHAT CONTEXT [THEN]: rl's redeploy of APP from the context that the command CONTEXT makes asks, THEN runs, and
  # a human approves it; its id is in $G/NAME.id, its task in $G/NAME.task, and APP's image and every app's process in $G/img and $G/pids
  redeploy() {
    vcheck "limit: with all of them live, $3 asks" <<EOF
$4 && app rl $2 image_digest > \$G/img && lpids > \$G/pids && deploy rl $2 $2 > /dev/null && id=\$(pnd \$G/rep) && [ -n "\$id" ] && echo \$id > \$G/$1.id && echo \$t > \$G/$1.task && ${5:-:}
EOF
    approve "  ... a human approves it" "$(rowid "$1")"
  }
  # ended NAME APP: that deploy ends as the kernel ended podman, and everything runs on
  ended() {
    vcheck "  ... the kernel ends its podman call: EFFECT_FAILED{memory}, as rl's task reads it; rootd's journal and agentbox audit denial say why; $2 keeps its image, and its process runs on, as every other app's does" <<EOF
id=\$(cat \$G/$1.id); final \$id 600; partfull \$id && denied \$id memory "\$(head -1 \$G/why)" && op rl "\$(cat \$G/$1.task)" ask.status "{\"id\":\"\$id\"}" &&
  grep -q '"code":"EFFECT_FAILED"' \$G/rep && grep -q '"what":"memory"' \$G/rep && [ "\$(app rl $2 image_digest)" = "\$(cat \$G/img)" ] && lpids | diff \$G/pids - && lserve
EOF
  }
  # ran NAME APP: that deploy runs APP's new image
  ran() {
    vcheck "  ... it builds once and runs the new image, and no other app restarted" <<EOF
id=\$(cat \$G/$1.id) && waitst \$id executed 900 && [ "\$(built \$id)" = 1 ] && [ "\$(app rl $2 image_digest)" != "\$(cat \$G/img)" ] && lserve &&
  grep -v '^$2 ' \$G/pids > \$G/others && lpids | grep -v '^$2 ' | diff \$G/others -
EOF
  }
  redeploy r1 a2 "a redeploy of a2 with another marker, which is to start with nothing in the page cache," "gctx a2 marker=two" "sync && echo 3 > /proc/sys/vm/drop_caches"
  ran r1 a2
  vcheck "  ... podman's own program, in the page cache again since that deploy, counts in no app's part" <<'EOF'
podmanout
EOF
  redeploy r2 a2 "a redeploy of a2 whose RUN takes 200 MiB" 'gctx a2 "Containerfile=$(cf "COPY . /app" "RUN perl -e '"'"'\$x = q(x) x 209715200'"'"'" "CMD [\"/app/run\"]")"'
  ended r2 a2
  redeploy r3 a1 "a redeploy of a1 whose RUN sleeps" 'gctx a1 "Containerfile=$(cf "COPY . /app" "RUN sleep 286" "CMD [\"/app/run\"]")" && echo $(($(room a1) - 12)) > $G/grow'
  vcheck "  ... while its RUN sleeps, with OOM score 1000, its unit's own limit below the part and a memory.high under each of the two, the a1 that runs takes all but some 10 MiB of what its part had left before the build" <<'EOF'
u=$(auid rl a1) && i=0; until p=$(pgrep -u $u -xf 'sleep 286' | head -1) && [ -n "$p" ]; do i=$((i+1)); [ $i -lt 600 ] || exit 1; sleep 1; done
c=/sys/fs/cgroup$(sed -n 's|^0::\(.*/agentbox-build-[^/]*\).*|\1|p' /proc/$p/cgroup) && own=$(cat "$c/memory.max") ohigh=$(cat "$c/memory.high") && d=/sys/fs/cgroup/user.slice/user-$u.slice && part=$(cat $d/memory.max) high=$(cat $d/memory.high)
echo "$(cat $G/grow) MiB; $c has $own bytes, memory.high $ohigh, of the part's $part, memory.high $high"
[ "$(cat /proc/$p/oom_score_adj)" = 1000 ] && [ "$own" -lt "$part" ] && [ "$ohigh" -lt "$own" ] && [ "$high" = $(((part - part / 16) / 4096 * 4096)) ]; r=$?; cp $G/grow /srv/app-$(app rl a1 m)/grow; exit $r
EOF
  ended r3 a1
  redeploy r4 a1 "a redeploy of a1, whose part is nearly full now," "gctx a1 marker=two"
  ended r4 a1
  vcheck "limit: a1 still holds what it took, no part has a memory.high, no ALERT app_failed came, fwcheck passes, and no unit failed" <<'EOF'
p=$(pgrep -u $(auid rl a1) -x perl) && echo "$(room a1) MiB left" && grep VmRSS /proc/$p/status && [ "$(awk '/^VmRSS:/ {print $2}' /proc/$p/status)" -gt $(($(cat $G/grow) * 1024)) ] && ! parts memory.high | grep -v ' max$' &&
  [ "$(alerts app_failed)" = "$(cat $G/af)" ] && $B fwcheck && [ -z "$(systemctl --failed --no-legend --plain)" ] && rm /srv/app-$(app rl a1 m)/grow
EOF

  redeploy r5 a1 "the same deploy, once rl has stopped a1 as the answer says," 't=$(tnew rl) && op rl "$t" app.stop "{\"app\":\"a1\"}" > /dev/null && grep -q "\"ok\":true" $G/rep && gctx a1 marker=two'
  ran r5 a1

  # --- room again, a reboot, and the end ---
  vcheck "limit: the admin's agentbox app remove of a2 makes a P" <<'EOF'
runuser -u boxadmin -- $B app remove --agent rl --app a2 > $G/rm; cat $G/rm; id=$(sed -n 's/.*"pending":"\(pnd_[0-9A-Z]*\)".*/\1/p' $G/rm) && [ -n "$id" ] && echo $id > $G/rm.id
EOF
  approve "  ... a human approves it" "$(rowid rm)"
  vcheck "  ... then there is room for one new app, which asks" <<'EOF'
waitst $(cat $G/rm.id) executed 300 && gctx b1 && deploy rl b1 b1 && id=$(pnd $G/rep) && [ -n "$id" ] && echo $id > $G/b1.id
EOF
  approve "  ... a human approves it" "$(rowid b1)"
  vcheck "  ... it builds and runs, and all $n of rl's apps answer" <<EOF
waitst \$(cat \$G/b1.id) executed 900 && lserve && [ "\$(lapps | wc -w)" = $n ]
EOF
  af=$(box 'cat $G/af')
  hack/vm.sh slow 0
  reboot_vm
  copylib
  vcheck "limit: after a reboot all $n of them run again and answer, with no ALERT app_failed and no failed unit" <<EOF
lserve 180 && [ "\$(lapps | wc -w)" = $n ] && [ "\$(alerts app_failed)" = "$af" ] && [ -z "\$(systemctl --failed --no-legend --plain)" ]
EOF
  vcheck "limit: agent remove rl takes all of them, and leaves no process and no failed unit" <<'EOF'
u=$(for a in $(lapps); do auid rl $a; done | paste -sd, -) && [ -n "$u" ] && $B agent remove --name rl > /dev/null && [ -z "$(lapps)" ] && ! pgrep -U $u && [ -z "$(systemctl --failed --no-legend --plain)" ]
EOF
  failed && exit 1
  log "app gate limit: all checks passed" ;;
*) die "unknown stage $s" ;;
esac; done
