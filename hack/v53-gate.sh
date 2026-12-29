#!/bin/sh
# The cross-cutting ask gates (PLAN.md rows 9-10, 11-12 and 13-14; ARCHITECTURE.md §4.2, §5.2-§5.6, §7-§10; issues #26,
# #32, #966) on the local QEMU VM, none mode, through the real rootd, agentboxd, auditd, agentbox-git, apps and decide, on
# the merged head and with no other VM up: what a task sees of its asks, of another agent and of its own denials.
#   hack/v53-gate.sh [install|release|setup|asks|isolation|oracle|latency|slowwriter|decode|apps|applatency|decide|deploy ...]
#   default: install setup asks isolation oracle latency slowwriter decode apps applatency decide deploy
# install    hack/gate.sh none: the unattended install and the release pipeline.
# release    installs this checkout as a new release on the running VM with its own install.sh, for iterating on a box
#            that install made.
# setup      hack/git-gate.sh's stub GitHub on the host (127.0.0.1:7900+ID, forwarded to the guest for this boot),
#            readied on the box by hack/git-gate/checks.sh setup, and the Mac's laptop CLI, built from this checkout,
#            for every approval (approver #1, the VM key), and hack/phone-gate's stand-in for the tailscale CLI. Then
#            hack/v53-gate/checks.sh setup: tasks that rootd starts with no launch (AGENTBOX_TEST_NO_LAUNCH), rootd's own
#            file.write, the app other missing for agentboxd's Cedar pass, so a write there asks for want of a Run permit
#            (AGENTBOX_TEST_MISSING_APPS), rootd's and agentboxd's pad logs (AGENTBOX_TEST_PAD_LOG), ntfy stopped, the
#            agents va (A) and vb (B) and their remotes, a commit in each local repo, and room for many asks. Each agent
#            deploys the apps its writes name, and B two apps with canary names, one a Service and one on its tailnet
#            port, all on the release's own base, which rootd pulls from Docker Hub; B takes two snapshots of its
#            workspace. A task of B sends vt a task, which gives a status, an artifact and a message to B, and writes a
#            fact to its own scope and one to a project, which waits in quarantine, all with canaries. Every in-task
#            call runs as the in-task probe, hack/v53-gate/probe.py: as the agent's uid, with the task's gate, egress and
#            git sockets, its witness and a home at their in-task paths, in a mount namespace of its own, through the real
#            agentbox mcp. Every later stage needs setup in the same run. No model is installed before the decide stage:
#            where a stage needs decide's answer, hack/v53-gate/relay gives the chosen one on decide's own socket.
# asks       C-G5 on the VM: asks from the floor's own rule, a custom policy, a missing push policy, budget-ask,
#            risk-ask (a risk of 4 from decide, and a reply with no digit) and a missing Run permit are byte-identical per
#            op but for the id and expiry, each 2 s or more after its request, and decide's label is in the row alone;
#            ask.status shows the task's own row pending, approved (AGENTBOX_TEST_CLAIM_HOLD), executing (the stub holds a
#            comment), executed, refused (STALE{policy_changed}), failed (the stub's 422), indeterminate (its 502, which
#            nothing finds), denied and expired; an executed gh.pr.create shows only remote and headOid, and agentbox task
#            show prints the PR's URL;
#            a resubmission of the executed push and PR returns its result, with no new row and no second PR; a
#            net.allow_domain denied, then asked with its reason reworded, is ASK_DENIED with the denied row's id; a new
#            body for a denied comment is one new ask, related, its header naming the denial; one new ask after an expiry
#            and one after its approver's removal; the 4th open ask is ASK_CAP{task_open} with the 3 ids, no row and no
#            alert; a custom ask policy on repo.create, signed on the Mac, creates the repo once and a resubmission
#            returns it. D-G3: with the agent's 24 h cap hit, a clean task's ask.quote and ask.status are the no-cap
#            bytes; a custom ask policy and the plain floor quote signed alike; with and without a standing push policy a
#            push quotes signed alike. X-G1: ask.quote, ask.status and NEEDS_SIGNATURE carry one taint object, clean and
#            tainted, and with auditd down ask.status says {true, false}.
# isolation  C-G5's isolation runs: two tasks ask the same gh.pr.comment, file.write and push+pr batch; the second first
#            gets denials of requests carrying ESC/CSI, U+009B, U+202E, U+2066-U+2069, U+0336, U+3164 and
#            <img src=x onerror=alert(1)>, writes lines carrying them to its witness and reports denials carrying them
#            at its stop. pending.get, P, H, the box CLI's rendered approval and the ntfy texts are byte-identical once
#            ids, nonces, expiry and auditHead are masked. C-G7: each task writes a fact too, and once the chain has the
#            DENY, WITNESS and GATE_MISMATCH records of the second task, a new task's memory.read gives those two facts as
#            they were written and nothing else, with the words of the records as the query nothing, and view: ops is
#            INVALID_ARGS.
# oracle     C-G7: B differs from A in egress lists, remotes, apps, workspaces, taint, asks, spend, bus tasks, messages and
#            facts, with canaries in its host, remote id, app names, task, trace, pending, snapshot, message and fact ids,
#            the texts of its bus tasks, messages and facts, ref, an approver's name, its CONNECT host, a custom @id and
#            decide's label for its asks; B itself reads each one that a reply can hold. A's own work (asks, quotes,
#            ask.status, a fetch, a CONNECT, its app's status, a snapshot, a file, and each op of the bus and memory, which
#            has to succeed) shows none of them, no IP literal and no app's number, uid or port; A's probes that name each
#            of B's items get the bytes they get for a missing one, for a fetch and a CONNECT the reply's head too, and so
#            does a task that vc sent A and that names the task A sent vc: each time the answer that is due, with nothing
#            of B's in it, no IP literal and no app's number. agentboxd's pad log has each of the 18 misses of the bus and
#            memory at 200 ms or more, and B reads the same bytes before and after them.
# latency    C-G7: 50 concurrent tasks of A send 10,000 probes of each of repo.push{remote}, ask.status{id}, a git fetch,
#            memory.forget{factId} and bus.task.get{taskId}, each naming B's live item or a missing one at random: every
#            miss leaves 200-215 ms after its request and the pad log of rootd or agentboxd has it 200-205 ms after
#            receipt; per op, a two-sample KS test (hack/v53-gate/ks.py) of the two kinds gives p > 0.01; B reads its task
#            and its fact before and after. 102 NEEDS_SIGNATURE each from risk-ask, a missing permit and budget-ask, in two
#            rounds, the second in the first's reverse order, leave at 2 s or more, 2000-2005 ms in the pad log, KS
#            p > 0.01 of risk-ask against each; and 0 PAD_OVERRUN. Here and in the two stages below, a KS test that fails
#            is run once more, with all its set's samples, and passes only if the second run does (the gate's eleven tests
#            at p > 0.01 fail an honest run about 10% of the time), and a SCHED_IDLE loop on each VM CPU keeps it from
#            idling: an idle VM CPU on a Mac host wakes late, by up to 15 ms, which would put the host's timing in every
#            floor.
# slowwriter #623: each commit to rootd.db takes 50 ms more, as on a slow disk (AGENTBOX_TEST_COMMIT_DELAY). The latency
#            stage's 10,000 probes of each op keep their bounds, with 0 PAD_OVERRUN, though a commit for each miss would
#            take the one writer over four times as long as the misses take to come.
# decode     X-G2: each outcome X-G2 names reaches a task through agentbox mcp as isError: true with its own code (the
#            ask budget, the 3 open asks, the agent's asks and ops in 24 h, the task's and the trace's quote items, the
#            batch refusals, the strike list's ASK_DENIED and the daemon pool's BUSY), an aborted batch member shows
#            BATCH_ABORTED in ask.status, and the tasks' witnesses have no malformed line.
# apps       C-G7: every op that names an app or a snapshot (app.status, start, stop, restart, logs, remove, rollback and
#            deploy, file.write, workspace.restore), as a submit and as an ask.quote item, gives A for each of B's apps
#            and snapshots the bytes it gives for a missing one, but for the ids: a miss, or for app.deploy an ask, with
#            nothing of B's in it, no IP literal and no app's number.
# applatency C-G7: the latency stage's 10,000 probes from 50 tasks, its bounds and its KS test, for app.status, app.restart
#            and workspace.restore naming B's app or snapshot or a missing one; decide is asked about none of them.
# decide     C-G7 on the real agentbox-llm@decide, with the pinned model the Mac staged (hack/llm-gate/model.sh): 102
#            file.writes that only decide makes ask and 102 that only a missing Run permit does, in random order, 1 s or
#            more apart, each leave at 2 s or more, 2000-2005 ms in the pad log, KS p > 0.01, 0 PAD_OVERRUN; and C-G5's
#            byte comparison of the two causes, for file.write and gh.pr.comment. A box that is too slow for the model
#            (#983) has decide off and no ask from it: there the write that decide would make ask runs, and an ask from a
#            missing permit has no label.
# deploy     C-G7: A's app.deploy of the name of B's Service app asks for a new app and creates A's own; no output of A's,
#            its app's log included, shows an app's number, uid or port, or an id of B's; A's app.remove takes A's app
#            alone. It runs last: reading that log taints A's workspace, and the timing stages need A's asks clean.
# PASS/FAIL lines go to .vm/v53-gate.txt, command output to .vm/v53-gate.log; exit 1 on any FAIL.
# AGENTBOX_VM_ID and AGENTBOX_ISO_DIR pass through to vm.sh and gate.sh. Test VMs only (password "x").
set -eu
ROOT=$(cd "$(dirname "$0")/.." && pwd)
cd "$ROOT"
VM="$ROOT/.vm"
[ $# -gt 0 ] || set -- install setup asks isolation oracle latency slowwriter decode apps applatency decide deploy
OUT="$VM/v53-gate.txt" LOG="$VM/v53-gate.log"
UP_PORT=$((7900 + ${AGENTBOX_VM_ID:-0})) SSH_PORT=$((2222 + ${AGENTBOX_VM_ID:-0}))
A=/var/lib/agentbox/current/bin/agentbox
# the box's live apps share 15% of its RAM in equal parts of at least 72 MiB (#926): 4 GiB hold eight at most, and this
# gate has nine
export AGENTBOX_VM_MEM="${AGENTBOX_VM_MEM:-8192}"
mkdir -p "$VM"
: > "$OUT"
! command -v caffeinate >/dev/null || { caffeinate -i -w $$ & }
log() { printf '%s %s\n' "$(date +%H:%M:%S)" "$*" | tee -a "$OUT"; }
die() { log "ABORT $*"; exit 1; }
root() { { echo x; cat; } | hack/vm.sh ssh 'sudo -S -p "" sh -s'; } # stdin: a script run as root on the VM
# shellcheck source=hack/phone-gate/host.sh
. hack/phone-gate/host.sh # standin; its laptop gives way to this gate's own, below
# shellcheck source=hack/llm-gate/model.sh
. hack/llm-gate/model.sh
bootid() { hack/vm.sh ssh cat /proc/sys/kernel/random/boot_id 2>/dev/null || :; }
running() { [ -f "$VM/qemu.pid" ] && kill -0 "$(cat "$VM/qemu.pid")" 2>/dev/null; }
wait_boot() {
  end=$(( $(date +%s) + $2 ))
  while :; do b=$(bootid); [ -n "$b" ] && [ "$b" != "$1" ] && return 0; [ "$(date +%s)" -lt $end ] || return 1; sleep 5; done
}
vm_off() { echo 'systemctl poweroff' | root >/dev/null 2>&1 || :; i=0
  while running; do i=$((i+1)); [ $i -lt 60 ] || kill "$(cat "$VM/qemu.pid")"; sleep 2; done; }
# up: a boot with the stub's port forwarded; a VM already up with it stays
up() { [ -f "$VM/v53-gate.fwd" ] && running && return 0; ! running || vm_off; rm -f "$VM/v53-gate.fwd"
  { AGENTBOX_VM_FWD=$UP_PORT hack/vm.sh boot >>"$LOG" 2>&1 & }; wait_boot none 900 || die "no SSH (see $VM/boot-*.log)"
  echo '[ "$(timeout 600 systemctl is-system-running --wait)" = running ] || systemctl --failed --no-pager' | root >>"$LOG" 2>&1 || :
  touch "$VM/v53-gate.fwd"; }
# guest SCRIPT PHASE: run the box half SCRIPT's PHASE as root, with the stub's port and token: /run/gg/checks.sh,
# hack/git-gate's, or /run/v53/checks.sh, beside the probe and the KS helper
guest() {
  { printf 'mkdir -p /run/v53 /run/gg\n'
    for f in hack/v53-gate/probe.py hack/v53-gate/ks.py hack/v53-gate/checks.sh; do
      printf 'cat > /run/v53/%s <<"V53EOF"\n' "${f##*/}"; cat "$f"; printf 'V53EOF\n'; done
    printf 'cat > /run/gg/checks.sh <<"V53EOF"\n'; cat hack/git-gate/checks.sh; printf 'V53EOF\n'
    printf 'cd / && UP=%s TOKEN=%s sh %s %s\n' "$UP_PORT" "$TOKEN" "$1" "$2"; } |
    root >"$VM/guest.out" 2>>"$LOG" || :
  while IFS= read -r l; do case $l in PASS*|FAIL*) log "$l" ;; *) printf '%s\n' "$l" >>"$LOG" ;; esac; done <"$VM/guest.out"
  grep -q '^fails=' "$VM/guest.out" || log "FAIL the $2 block on the VM did not finish (see $LOG)"
}
# signer, laptop: hack/git-gate.sh's, for the box half's approvals (approve in hack/git-gate/checks.sh): a watcher
# session lists each request once, which the Mac's own agentbox approve signs with the VM key, or ssh-keygen -Y sign
# under the namespace the request names; the exit code and the output go back to the box
signer() {
  set +e
  hack/vm.sh ssh 'pkill -u boxadmin -f "[c]d /run/gg/sign" || :'
  hack/vm.sh ssh 'cd /run/gg/sign || exit 1; while echo; do for f in *.req; do
    [ -e "$f" ] || continue; i=${f%.req}; mv "$f" "$i.taken" && echo "$i $(cat "$i.taken")"; done; sleep 0.2; done' |
  while read -r id mode key h typed; do
    [ -n "$id" ] || continue
    case $key in vm) k=$VM/id_vm ;; *) k=$L/$key ;; esac
    if [ "$mode" = cli ]; then
      printf '%s\n' "$typed" | tr , '\n' | env -i PATH=/usr/bin:/bin HOME="$L/home" TERM=dumb "$L/agentbox" approve --box ggbox --ssh-config "$L/ssh.conf" \
        --key "$k" "$id" > "$L/$id.out" 2>&1
    else
      printf %s "$h" | ssh-keygen -q -Y sign -n "$mode" -f "$k" > "$L/$id.sig" 2>"$L/$id.out" && hack/vm.sh ssh "$A pending approve --id $id" < "$L/$id.sig" > "$L/$id.out" 2>&1
    fi
    rc=$?
    { echo "laptop $id $mode $key: exit $rc"; cat "$L/$id.out"; } >>"$LOG"
    { echo $rc; cat "$L/$id.out"; } | hack/vm.sh ssh "cat > /run/gg/sign/$id.rc.tmp && mv /run/gg/sign/$id.rc.tmp /run/gg/sign/$id.rc"
  done
}
# put FILE MODE: FILE on the VM, in /run/gg, root's
put() { { echo x; cat "$1"; } | hack/vm.sh ssh "sudo -S -p '' sh -c 'cd /run/gg && cat > ${1##*/}.new && chmod $2 ${1##*/}.new && mv ${1##*/}.new ${1##*/}'" || die "copy ${1##*/}"; }
laptop() {
  mkdir -p "$L/home"
  go build -o "$L/agentbox" ./cmd/agentbox || die "build the Mac's agentbox"
  { printf 'Host ggbox\n  HostName 127.0.0.1\n  Port %s\n  User boxadmin\n  IdentityFile %s\n  IdentitiesOnly yes\n' "$SSH_PORT" "$VM/id_vm"
    printf '  StrictHostKeyChecking no\n  UserKnownHostsFile /dev/null\n  GlobalKnownHostsFile /dev/null\n  LogLevel ERROR\n  ConnectTimeout 10\n'; } > "$L/ssh.conf"
  ssh-keygen -q -t ed25519 -N "" -C "v53-gate-second" -f "$L/second" < /dev/null
}

for s; do case $s in
install)
  rm -f "$VM/v53-gate.fwd"
  hack/gate.sh none >>"$LOG" 2>&1 || die "hack/gate.sh none failed; see $VM/gate-none.txt"
  log "PASS install: hack/gate.sh none (install, release pipeline, firstboot, no failed units)" ;;
release)
  up
  V=0.0.2-dev$(date +%s)
  R=$(mktemp -d "$VM/rel.XXXXXX")
  make -s release VERSION="$V" MINISIGN_KEY="$VM/keys/minisign.key" DIST="$R" >/dev/null
  hack/vm.sh ssh 'rm -rf /tmp/rel && mkdir /tmp/rel && tar -xz -C /tmp/rel' < "$R/agentbox-$V.tgz"
  rm -rf "$R"
  echo 'sh /tmp/rel/install.sh --from-firstboot && chown agentbox-git:agentbox-git /var/lib/agentbox/git && chmod 0700 /var/lib/agentbox/git &&
    systemctl restart agentbox-rootd.service agentboxd.service && systemctl start agentbox-git-svc.socket && systemctl restart agentbox-git.service' |
    root >>"$LOG" 2>&1 || die "install.sh $V failed; see $LOG"
  log "installed release $V" ;;
setup)
  K="$VM/v53-gate"
  rm -rf "$K" && mkdir -p "$K/stub"
  TOKEN=gatetoken-$(od -An -N16 -tx1 /dev/urandom | tr -d ' \n')
  go build -o "$K/stub-bin" ./hack/git-gate/stub || die "build the stub"
  GOOS=linux GOARCH="$(cat "$VM/arch" 2>/dev/null || echo arm64)" CGO_ENABLED=0 go build -o "$K/" ./hack/gate-dns ./hack/v53-gate/relay || die "build gate-dns and the relay"
  GOOS=linux GOARCH="$(cat "$VM/arch" 2>/dev/null || echo arm64)" CGO_ENABLED=0 go build -o "$K/app-probe" ./hack/app-gate/probe || die "build the apps' probe"
  "$K/stub-bin" -listen "127.0.0.1:$UP_PORT" -dir "$K/stub" -token "$TOKEN" >"$K/stub.log" 2>&1 &
  SPID=$!
  L=$(mktemp -d /tmp/agentbox-v53-gate.XXXXXX)
  trap '[ -z "${WPID:-}" ] || pkill -P "$WPID" 2>/dev/null || :; kill $SPID ${WPID:-} 2>/dev/null || :; rm -rf "$L"' EXIT
  laptop
  i=0; until [ -f "$K/stub/ca.pem" ]; do i=$((i+1)); [ $i -lt 50 ] || die "the stub did not start (see $K/stub.log)"; sleep 0.2; done
  up
  echo 'mkdir -p /run/gg' | root || die "make /run/gg"
  for f in gate-dns relay app-probe; do put "$K/$f" 0755; done; put "$K/stub/ca.pem" 0644; put "$L/second.pub" 0644
  standin
  CHECKED=1
  guest /run/gg/checks.sh setup
  ! grep -q '^[0-9:]* FAIL' "$OUT" || die "the git gate's box setup failed; see $OUT"
  signer >>"$LOG" 2>&1 &
  WPID=$!
  guest /run/v53/checks.sh setup
  ! grep -q '^[0-9:]* FAIL' "$OUT" || die "the box setup failed; see $OUT" ;;
asks|isolation|oracle|latency|slowwriter|decode|apps|applatency|decide|deploy)
  [ -n "${WPID:-}" ] || die "$s needs setup earlier in the same run"
  [ "$s" != decide ] || { model_cache && model_stage || die "stage decide's pinned model on the VM"; }
  guest /run/v53/checks.sh "$s"
  # every sample so far
  case $s in latency|slowwriter|applatency|decide)
    echo 'cd /run/v53 && tar -cz lat-*.all pad-*.log refills-* na-*.ms took-* 2>/dev/null' | root > "$VM/v53-gate-latency.tgz" || : ;; esac
  echo "journalctl -b -u agentbox-rootd -u agentboxd -u agentbox-git -o short-precise --no-pager | tail -800; cat /run/v53/check.log" |
    root > "$VM/v53-gate-$s-journal.txt" 2>&1 || : ;;
*) die "unknown stage $s (install, release, setup, asks, isolation, oracle, latency, slowwriter, decode, apps, applatency, decide, deploy)" ;;
esac; done
[ -n "${CHECKED:-}" ] || exit 0
pkill -P "${WPID:-0}" 2>/dev/null || :; kill "${WPID:-0}" 2>/dev/null || :
cp "$VM/v53-gate/stub.log" "$VM/v53-gate-stub.txt" 2>/dev/null || :
vm_off # a gate run next on this disk must not find the box still shutting down
! grep -q '^[0-9:]* FAIL' "$OUT" || die "v53 gate failed; see $OUT and $LOG"
log "v53 gate: all checks passed"
